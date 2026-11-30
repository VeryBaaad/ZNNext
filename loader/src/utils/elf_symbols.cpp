/*
 * SPDX-License-Identifier: GPL-3.0-or-later AND LicenseRef-DCLPL-2.0
 *
 * This file is part of ZNNext.
 *
 * ZNNext is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * ZNNext is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with ZNNext. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (C) 2026 VeryBaaad <verybaaad@outlook.com>
 */

#include <dlfcn.h>
#include <string.h>

#include <mutex>
#include <unordered_set>

#include "debugdata.h"
#include "elf_internal.h"

namespace znn {
namespace elf_detail {

void* ScopedLoadedHandle::get(const std::string& path, uintptr_t header_base) {
  if (probed) return handle;
  probed = true;
  if (header_base == 0) return nullptr;
  const std::string dlpi_name = findDlpiNameByBase(header_base);
  if (!dlpi_name.empty()) {
    handle = dlopen(dlpi_name.c_str(), RTLD_NOW | RTLD_NOLOAD);
    if (!handle) (void)dlerror();
  }
  if (!handle && !path.empty()) {
    handle = dlopen(path.c_str(), RTLD_NOW | RTLD_NOLOAD);
    if (!handle) (void)dlerror();
  }
  return handle;
}

ScopedLoadedHandle::~ScopedLoadedHandle() {
  if (handle) dlclose(handle);
}

uintptr_t resolveLoadedIfuncWithHandle(void* handle, uintptr_t header_base,
                                       const ElfW(Phdr) * phdrs, size_t phnum,
                                       uintptr_t load_bias,
                                       const char* sym_name) {
  if (!handle || header_base == 0 || !sym_name || !sym_name[0]) return 0;
  void* resolved = dlsym(handle, sym_name);
  if (!resolved) {
    (void)dlerror();
    return 0;
  }

  const uintptr_t addr = reinterpret_cast<uintptr_t>(resolved);
  Dl_info info{};
  if (dladdr(resolved, &info) != 0 && info.dli_fbase) {
    if (reinterpret_cast<uintptr_t>(info.dli_fbase) == header_base) return addr;
  }
  if (phdrs) {
    for (size_t i = 0; i < phnum; ++i) {
      if (phdrs[i].p_type != PT_LOAD) continue;
      const uintptr_t seg_start = load_bias + phdrs[i].p_vaddr;
      uintptr_t seg_end = 0;
      if (!__builtin_add_overflow(seg_start, phdrs[i].p_memsz, &seg_end) &&
          addr >= seg_start && addr < seg_end) {
        return addr;
      }
    }
  }
  return 0;
}

uintptr_t resolveLoadedIfunc(const std::string& path, uintptr_t header_base,
                             const ElfW(Phdr) * phdrs, size_t phnum,
                             uintptr_t load_bias, const char* sym_name) {
  ScopedLoadedHandle scoped;
  return resolveLoadedIfuncWithHandle(scoped.get(path, header_base),
                                      header_base, phdrs, phnum, load_bias,
                                      sym_name);
}

}  // namespace elf_detail

void ElfImage::parseSymbols(const ElfW(Shdr) * str_sh, const char* strtab,
                            const ElfW(Sym) * symtab, size_t count,
                            uintptr_t bias,
                            std::vector<SymbolInfo>& out_symbols,
                            const ElfW(Phdr) * runtime_phdrs,
                            size_t runtime_phnum) const {
  if (!strtab || !symtab) return;
  const ElfW(Phdr)* phdrs =
      runtime_phdrs
          ? runtime_phdrs
          : ((file_ && ehdr_ && ehdr_->e_phnum > 0)
                 ? reinterpret_cast<const ElfW(Phdr)*>(file_ + ehdr_->e_phoff)
                 : nullptr);
  const size_t phnum =
      runtime_phdrs ? runtime_phnum : (ehdr_ ? ehdr_->e_phnum : 0);

  elf_detail::ScopedLoadedHandle ifunc_handle;
  for (size_t i = 0; i < count; ++i) {
    const ElfW(Sym) & s = symtab[i];
    if (s.st_shndx == SHN_UNDEF) continue;
    if (s.st_shndx >= SHN_LORESERVE && s.st_shndx != SHN_ABS) continue;
    if (s.st_value == 0) continue;
    const unsigned char st_type = static_cast<unsigned char>(s.st_info & 0xf);
    if (st_type == STT_TLS || st_type == STT_SECTION || st_type == STT_FILE ||
        st_type == STT_COMMON) {
      continue;
    }
    if (s.st_name == 0) continue;
    if (s.st_name >= str_sh->sh_size) continue;
    const char* name = strtab + s.st_name;
    const size_t name_bytes = str_sh->sh_size - s.st_name;
    if (!memchr(name, '\0', name_bytes)) continue;
    if (!name[0]) continue;

    uintptr_t resolved_addr = 0;
    if (s.st_shndx == SHN_ABS) {
      resolved_addr = static_cast<uintptr_t>(s.st_value);
    } else if (st_type == STT_GNU_IFUNC) {
      resolved_addr = elf_detail::resolveLoadedIfuncWithHandle(
          ifunc_handle.get(path_, base_), base_, phdrs, phnum, bias, name);
      if (resolved_addr == 0) continue;
    } else {
      resolved_addr = bias + static_cast<uintptr_t>(s.st_value);
      if (resolved_addr == 0) continue;
    }

    SymbolInfo info;
    info.name = name;
    info.addr = resolved_addr;
    info.size = s.st_size;
    out_symbols.push_back(std::move(info));
  }
}

bool ElfImage::parseGnuDebugData(const uint8_t* data, size_t size) const {
  for (size_t off : {static_cast<size_t>(0), static_cast<size_t>(4)}) {
    if (size <= off) continue;
    std::vector<uint8_t> out;
    if (!debugdata::decompress(data + off, size - off, out)) continue;
    if (out.size() < sizeof(ElfW(Ehdr))) continue;
    if (!elf_detail::isElf(out.data(), out.size())) continue;

    debugdata_ = std::move(out);
    debugdata_ehdr_ = reinterpret_cast<const ElfW(Ehdr)*>(debugdata_.data());
    return true;
  }
  return false;
}

void ElfImage::ensureParsed() const {
  if (!valid_) return;
  std::lock_guard<std::mutex> lock(parse_mutex_);
  if (parsed_) return;

  std::vector<SymbolInfo> parsed_syms;

  if (ehdr_ && ehdr_->e_shnum > 0 && ehdr_->e_shoff != 0) {
    const uintptr_t bias = is_dyn_ ? load_bias_ : 0;
    const ElfW(Shdr)* shdrs =
        reinterpret_cast<const ElfW(Shdr)*>(file_ + ehdr_->e_shoff);
    const size_t shnum = ehdr_->e_shnum;
    const size_t shstr_size =
        (ehdr_->e_shstrndx != SHN_UNDEF && ehdr_->e_shstrndx < shnum)
            ? shdrs[ehdr_->e_shstrndx].sh_size
            : 0;

    auto sec_name = [&](const ElfW(Shdr) & sh) -> const char* {
      if (!section_names_ || sh.sh_name >= shstr_size) return "";
      const char* candidate = section_names_ + sh.sh_name;
      if (!memchr(candidate, '\0', shstr_size - sh.sh_name)) return "";
      return candidate;
    };

    for (size_t i = 0; i < shnum; ++i) {
      const ElfW(Shdr) & sh = shdrs[i];

      if (sh.sh_type == SHT_SYMTAB || sh.sh_type == SHT_DYNSYM) {
        if (sh.sh_link >= shnum) continue;
        const ElfW(Shdr) & str_sh = shdrs[sh.sh_link];
        if (!elf_detail::sectionInFile(sh, file_size_) ||
            !elf_detail::sectionInFile(str_sh, file_size_)) {
          continue;
        }
        if (sh.sh_offset % alignof(ElfW(Sym)) != 0) continue;
        const char* strtab =
            reinterpret_cast<const char*>(file_ + str_sh.sh_offset);
        const ElfW(Sym)* symtab =
            reinterpret_cast<const ElfW(Sym)*>(file_ + sh.sh_offset);
        if (sh.sh_entsize != sizeof(ElfW(Sym))) continue;
        const size_t count = (sh.sh_entsize) ? sh.sh_size / sh.sh_entsize : 0;
        parseSymbols(&str_sh, strtab, symtab, count, bias, parsed_syms);
      } else if (sh.sh_type == SHT_PROGBITS &&
                 strcmp(sec_name(sh), ".gnu_debugdata") == 0 &&
                 elf_detail::sectionInFile(sh, file_size_)) {
        if (!debugdata_ehdr_) {
          parseGnuDebugData(file_ + sh.sh_offset, sh.sh_size);
        }
      }
    }

    if (debugdata_ehdr_ && debugdata_ehdr_->e_shnum > 0 &&
        debugdata_ehdr_->e_shoff != 0 &&
        elf_detail::sectionTableInFile(debugdata_ehdr_, debugdata_.size())) {
      const ElfW(Ehdr)* deh = debugdata_ehdr_;
      const ElfW(Shdr)* dshdrs =
          reinterpret_cast<const ElfW(Shdr)*>(debugdata_.data() + deh->e_shoff);
      const size_t dshnum = deh->e_shnum;
      for (size_t i = 0; i < dshnum; ++i) {
        const ElfW(Shdr) & sh = dshdrs[i];
        if (sh.sh_type != SHT_SYMTAB) continue;
        if (sh.sh_link >= dshnum) continue;
        const ElfW(Shdr) & str_sh = dshdrs[sh.sh_link];
        if (!elf_detail::sectionInFile(sh, debugdata_.size()) ||
            !elf_detail::sectionInFile(str_sh, debugdata_.size())) {
          continue;
        }
        if (sh.sh_offset % alignof(ElfW(Sym)) != 0) continue;
        const char* strtab =
            reinterpret_cast<const char*>(debugdata_.data() + str_sh.sh_offset);
        const ElfW(Sym)* symtab = reinterpret_cast<const ElfW(Sym)*>(
            debugdata_.data() + sh.sh_offset);
        if (sh.sh_entsize != sizeof(ElfW(Sym))) continue;
        const size_t count = (sh.sh_entsize) ? sh.sh_size / sh.sh_entsize : 0;
        parseSymbols(&str_sh, strtab, symtab, count, bias, parsed_syms);
      }
    }
  }

  if ((runtime_only_ || parsed_syms.empty()) && isBaseStillMapped()) {
    parseRuntimeDynSymbols(parsed_syms);
  }

  std::unordered_set<std::string> seen;
  std::vector<SymbolInfo> unique;
  unique.reserve(parsed_syms.size());
  for (auto& s : parsed_syms) {
    std::string key = s.name;
    key += '\0';
    key += std::to_string(s.addr);
    if (seen.insert(std::move(key)).second) unique.push_back(std::move(s));
  }
  symbols_ = std::move(unique);
  parsed_ = true;
}

const SymbolInfo* ElfImage::lookup(const char* name, bool prefix) const {
  if (!valid_ || !name || !name[0] || !isBaseStillMapped()) return nullptr;
  ensureParsed();
  if (prefix) {
    size_t n = strlen(name);
    for (const auto& s : symbols_) {
      if (s.name.compare(0, n, name) == 0) return &s;
    }
  } else {
    for (const auto& s : symbols_) {
      if (s.name == name) return &s;
    }
  }
  return nullptr;
}

void ElfImage::forEach(
    const std::function<bool(const char*, uintptr_t, size_t)>& cb) const {
  if (!valid_ || !cb || !isBaseStillMapped()) return;
  ensureParsed();
  for (const auto& s : symbols_) {
    if (!cb(s.name.c_str(), s.addr, s.size)) break;
  }
}

uintptr_t resolveLibrarySymbol(const char* lib_name, const char* symbol,
                               size_t* size) {
  if (!lib_name || !lib_name[0] || !symbol || !symbol[0]) return 0;
  ElfImage img(lib_name, 0);
  if (!img.valid()) return 0;
  if (uintptr_t addr = img.runtimeLookup(symbol, size)) return addr;
  if (const SymbolInfo* s = img.lookup(symbol, false)) {
    if (size) *size = s->size;
    return s->addr;
  }
  return 0;
}

}  // namespace znn
