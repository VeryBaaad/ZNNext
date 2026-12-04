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

#include "hook/plt_elf_scan.h"

#include <string.h>
#include <sys/mman.h>

#include <algorithm>

namespace znn::hook::elfscan {
namespace {

uint32_t relocSymIndex(uint64_t r_info) {
#if defined(__LP64__)
  return static_cast<uint32_t>(r_info >> 32);
#else
  return static_cast<uint32_t>((r_info & 0xffffffffu) >> 8);
#endif
}

uint32_t relocType(uint64_t r_info) {
#if defined(__LP64__)
  return static_cast<uint32_t>(r_info & 0xffffffffu);
#else
  return static_cast<uint32_t>(r_info & 0xffu);
#endif
}

bool isSupportedPltGotRelocType(uint32_t type, bool from_jmprel,
                                bool has_addend, int64_t addend) {
  if (has_addend && addend != 0) return false;
#if defined(__aarch64__)
  if (from_jmprel) return type == 1026u;
  return type == 1026u || type == 1025u || type == 257u;
#elif defined(__arm__)
  if (from_jmprel) return type == 22u;
  return type == 22u || type == 21u || type == 2u;
#elif defined(__x86_64__)
  if (from_jmprel) return type == 7u;
  return type == 7u || type == 6u || type == 1u;
#elif defined(__i386__)
  if (from_jmprel) return type == 7u;
  return type == 7u || type == 6u || type == 1u;
#elif defined(__riscv)
  if (from_jmprel) return type == 5u;
  return type == 5u || type == 2u;
#else
  (void)type;
  (void)from_jmprel;
  return false;
#endif
}

struct RelocRecordCtx {
  const std::vector<process::MapEntry>* maps;
  const ElfW(Ehdr) * eh;
  const ElfW(Phdr) * phdrs;
  uintptr_t bias;
  uintptr_t symtab_addr;
  uintptr_t symtab_fast_end;
  const ElfW(Sym) * syms;
  const char* strs;
  size_t strsz;
  const char* symbol;
  size_t query_base_len;
  detail::GnuVersionTables version_tables;
  ImageScanResult* res;
};

bool inLoadVaddr(const ElfW(Ehdr) * eh, const ElfW(Phdr) * phdrs,
                 uintptr_t vaddr) {
  for (int i = 0; i < eh->e_phnum; ++i) {
    if (phdrs[i].p_type != PT_LOAD) continue;
    uintptr_t end_v = 0;
    if (!__builtin_add_overflow(static_cast<uintptr_t>(phdrs[i].p_vaddr),
                                static_cast<uintptr_t>(phdrs[i].p_memsz),
                                &end_v) &&
        vaddr >= phdrs[i].p_vaddr && vaddr < end_v) {
      return true;
    }
  }
  return false;
}

bool inMappedLoad(const ElfW(Ehdr) * eh, const ElfW(Phdr) * phdrs,
                  uintptr_t bias, uintptr_t addr, bool exec_only = false) {
  for (int i = 0; i < eh->e_phnum; ++i) {
    if (phdrs[i].p_type != PT_LOAD) continue;
    if (exec_only && (phdrs[i].p_flags & PF_X) == 0) continue;
    const uintptr_t seg_start = bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
    uintptr_t seg_end = 0;
    if (!__builtin_add_overflow(
            seg_start, static_cast<uintptr_t>(phdrs[i].p_memsz), &seg_end) &&
        addr >= seg_start && addr < seg_end) {
      return true;
    }
  }
  return false;
}

void recordRelocEntry(RelocRecordCtx* ctx, uintptr_t r_offset, uint64_t r_info,
                      bool from_jmprel, bool has_addend, int64_t addend,
                      bool is_packed) {
  const uint32_t rtype = relocType(r_info);
  const bool is_nonzero_addend_slot =
      has_addend && addend != 0 &&
      isSupportedPltGotRelocType(rtype, from_jmprel, false, 0);
  if (!is_nonzero_addend_slot &&
      !isSupportedPltGotRelocType(rtype, from_jmprel, has_addend, addend)) {
    return;
  }
  if (!inLoadVaddr(ctx->eh, ctx->phdrs, r_offset)) return;

  const uint32_t sym_idx = relocSymIndex(r_info);
  if (sym_idx == 0) return;
  size_t sym_off = 0;
  uintptr_t sym_entry_addr = 0;
  if (__builtin_mul_overflow(static_cast<size_t>(sym_idx), sizeof(ElfW(Sym)),
                             &sym_off) ||
      __builtin_add_overflow(ctx->symtab_addr, sym_off, &sym_entry_addr)) {
    return;
  }
  uintptr_t sym_entry_end = 0;
  if (__builtin_add_overflow(sym_entry_addr, sizeof(ElfW(Sym)),
                             &sym_entry_end)) {
    return;
  }
  if (!inMappedLoad(ctx->eh, ctx->phdrs, ctx->bias, sym_entry_addr)) return;
  if (sym_entry_end > ctx->symtab_fast_end) {
    int sp = 0;
    if (!findProtInMaps(*ctx->maps, sym_entry_addr, sizeof(ElfW(Sym)), &sp,
                        nullptr, false, true)) {
      return;
    }
  }
  const ElfW(Sym) & s = ctx->syms[sym_idx];
  const unsigned char st_type = static_cast<unsigned char>(s.st_info & 0xfu);
  if (st_type == STT_OBJECT || st_type == STT_TLS || st_type == STT_SECTION ||
      st_type == STT_FILE) {
    return;
  }
  if (s.st_name == 0 || s.st_name >= ctx->strsz ||
      ctx->strsz - s.st_name <= ctx->query_base_len) {
    return;
  }
  const char* sname = ctx->strs + s.st_name;
  if (memchr(sname, '\0', ctx->strsz - s.st_name) == nullptr) return;
  if (strncmp(sname, ctx->symbol, ctx->query_base_len) != 0 ||
      (sname[ctx->query_base_len] != '\0' &&
       sname[ctx->query_base_len] != '@')) {
    return;
  }
  if (ctx->version_tables.query_ver_ptr != nullptr) {
    if (sname[ctx->query_base_len] == '@') {
      const char* sv = sname + ctx->query_base_len + 1;
      if (*sv == '@') ++sv;
      if (strlen(sv) != ctx->version_tables.query_ver_len ||
          memcmp(sv, ctx->version_tables.query_ver_ptr,
                 ctx->version_tables.query_ver_len) != 0) {
        return;
      }
    } else if (!detail::matchesGnuVersion(*ctx->maps, ctx->version_tables,
                                          sym_idx)) {
      return;
    }
  }
  const uintptr_t slot_addr = ctx->bias + r_offset;
  bool slot_compat_exec = false;
  bool slot_anon_vma = false;
  if (!isReadableDataSlotInMaps(*ctx->maps, slot_addr, nullptr, true,
                                &slot_compat_exec, &slot_anon_vma)) {
    return;
  }

  ImageScanResult& res = *ctx->res;
  if (is_nonzero_addend_slot) {
    for (const auto& existing : res.nonzero_addend_slots) {
      if (existing.first == slot_addr) return;
    }
    void* val =
        __atomic_load_n(reinterpret_cast<void**>(slot_addr), __ATOMIC_ACQUIRE);
    res.nonzero_addend_slots.emplace_back(slot_addr, val);
    return;
  }

  void* val =
      __atomic_load_n(reinterpret_cast<void**>(slot_addr), __ATOMIC_ACQUIRE);
  if (from_jmprel && s.st_shndx == SHN_UNDEF &&
      inMappedLoad(ctx->eh, ctx->phdrs, ctx->bias,
                   reinterpret_cast<uintptr_t>(val), true)) {
    res.has_unresolved_plt_slots = true;
  }

  if (slot_compat_exec) res.has_compat_exec_slots = true;
  if (slot_anon_vma) res.has_anon_slot_vma = true;
  if (!from_jmprel) res.has_non_jmprel_slots = true;

  auto& source_list =
      is_packed ? res.android_packed_slots : res.uncompressed_slots;
  bool in_source = false;
  for (uintptr_t existing : source_list) {
    if (existing == slot_addr) {
      in_source = true;
      break;
    }
  }
  if (!in_source) source_list.push_back(slot_addr);

  for (uintptr_t existing : res.slots) {
    if (existing == slot_addr) return;
  }
  res.slots.push_back(slot_addr);
  res.values.push_back(val);
}

void packedRelocBridge(void* raw_ctx, uintptr_t r_offset, uint64_t r_info,
                       bool is_rela, int64_t addend) {
  recordRelocEntry(static_cast<RelocRecordCtx*>(raw_ctx), r_offset, r_info,
                   false, is_rela, addend, true);
}

}  // namespace

ImageScanResult inspectSymbolSlotsLen(uintptr_t base, uintptr_t load_bias,
                                      const char* symbol, size_t sym_len) {
  ImageScanResult res{};
  if (base == 0) return res;

  const auto maps = process::parseMaps("self");
  int prot = 0;
  if (base % alignof(ElfW(Ehdr)) != 0 ||
      !findProtInMaps(maps, base, sizeof(ElfW(Ehdr)), &prot, nullptr, false,
                      true) ||
      (prot & PROT_READ) == 0) {
    return res;
  }
  const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(base);
  constexpr unsigned char kExpectedClass =
      sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32;
  if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
      eh->e_ident[EI_CLASS] != kExpectedClass ||
      eh->e_ident[EI_DATA] != ELFDATA2LSB || eh->e_phnum == 0 ||
      eh->e_phentsize != sizeof(ElfW(Phdr))) {
    return res;
  }

  size_t ph_bytes = 0;
  uintptr_t ph_addr = 0;
  if (__builtin_mul_overflow(static_cast<size_t>(eh->e_phnum),
                             sizeof(ElfW(Phdr)), &ph_bytes) ||
      __builtin_add_overflow(base, static_cast<uintptr_t>(eh->e_phoff),
                             &ph_addr) ||
      ph_addr % alignof(ElfW(Phdr)) != 0 ||
      !findProtInMaps(maps, ph_addr, ph_bytes, &prot, nullptr, false, true) ||
      (prot & PROT_READ) == 0) {
    return res;
  }

  const auto* phdrs = reinterpret_cast<const ElfW(Phdr)*>(ph_addr);
  uintptr_t bias = load_bias;
  bool have_bias = (load_bias != 0);
  if (!have_bias && eh->e_type == ET_DYN) {
    uintptr_t first_vaddr = 0;
    bool have_first = false;
    for (int i = 0; i < eh->e_phnum; ++i) {
      if (phdrs[i].p_type == PT_LOAD) {
        if (!have_first) {
          first_vaddr = static_cast<uintptr_t>(phdrs[i].p_vaddr);
          have_first = true;
        }
        if (phdrs[i].p_offset == 0) {
          first_vaddr = static_cast<uintptr_t>(phdrs[i].p_vaddr);
          break;
        }
      }
    }
    bias = base - first_vaddr;
    have_bias = true;
  }

  uintptr_t dyn_addr = 0;
  size_t dyn_bytes = 0;
  for (int i = 0; i < eh->e_phnum; ++i) {
    if (phdrs[i].p_type == PT_DYNAMIC) {
      dyn_addr = bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
      dyn_bytes = static_cast<size_t>(phdrs[i].p_memsz);
      break;
    }
  }
  if (dyn_addr == 0 || dyn_bytes < sizeof(ElfW(Dyn)) ||
      dyn_addr % alignof(ElfW(Dyn)) != 0 ||
      !findProtInMaps(maps, dyn_addr, dyn_bytes, &prot, nullptr, false, true) ||
      (prot & PROT_READ) == 0) {
    return res;
  }

  auto resolvePtr = [&](uintptr_t raw) -> uintptr_t {
    if (raw == 0) return 0;
    if (have_bias && inLoadVaddr(eh, phdrs, raw)) {
      const uintptr_t cand = bias + raw;
      int p = 0;
      if (findProtInMaps(maps, cand, 1, &p, nullptr, false) &&
          (p & PROT_READ) != 0) {
        return cand;
      }
    }
    if (inMappedLoad(eh, phdrs, bias, raw)) {
      int p = 0;
      if (findProtInMaps(maps, raw, 1, &p, nullptr, false) &&
          (p & PROT_READ) != 0) {
        return raw;
      }
    }
    return 0;
  };

  uintptr_t symtab_addr = 0;
  size_t syment = sizeof(ElfW(Sym));
  uintptr_t strtab_addr = 0;
  size_t strsz = 0;
  uintptr_t jmprel_addr = 0;
  size_t jmprel_sz = 0;
  uint64_t pltrel_kind = 0;
  uintptr_t rel_addr = 0;
  size_t rel_sz = 0;
  size_t relent = sizeof(ElfW(Rel));
  bool saw_relent = false;
  uintptr_t rela_addr = 0;
  size_t rela_sz = 0;
  size_t relaent = sizeof(ElfW(Rela));
  bool saw_relaent = false;
  uintptr_t android_rel_addr = 0;
  size_t android_rel_sz = 0;
  bool saw_android_rel = false;
  uintptr_t android_rela_addr = 0;
  size_t android_rela_sz = 0;
  bool saw_android_rela = false;
  detail::GnuVersionTables version_tables{};

  const auto* dyn = reinterpret_cast<const ElfW(Dyn)*>(dyn_addr);
  const size_t max_dyn = dyn_bytes / sizeof(ElfW(Dyn));
  for (size_t i = 0; i < max_dyn; ++i) {
    if (dyn[i].d_tag == DT_NULL) break;
    switch (dyn[i].d_tag) {
      case DT_ANDROID_REL:
        res.has_android_packed_relocs = true;
        saw_android_rel = true;
        android_rel_addr =
            resolvePtr(static_cast<uintptr_t>(dyn[i].d_un.d_ptr));
        break;
      case DT_ANDROID_RELSZ:
        android_rel_sz = static_cast<size_t>(dyn[i].d_un.d_val);
        break;
      case DT_ANDROID_RELA:
        res.has_android_packed_relocs = true;
        saw_android_rela = true;
        android_rela_addr =
            resolvePtr(static_cast<uintptr_t>(dyn[i].d_un.d_ptr));
        break;
      case DT_ANDROID_RELASZ:
        android_rela_sz = static_cast<size_t>(dyn[i].d_un.d_val);
        break;
      case DT_SYMTAB:
        symtab_addr = resolvePtr(static_cast<uintptr_t>(dyn[i].d_un.d_ptr));
        break;
      case DT_SYMENT:
        syment = static_cast<size_t>(dyn[i].d_un.d_val);
        break;
      case DT_STRTAB:
        strtab_addr = resolvePtr(static_cast<uintptr_t>(dyn[i].d_un.d_ptr));
        break;
      case DT_STRSZ:
        strsz = static_cast<size_t>(dyn[i].d_un.d_val);
        break;
      case DT_JMPREL:
        jmprel_addr = resolvePtr(static_cast<uintptr_t>(dyn[i].d_un.d_ptr));
        break;
      case DT_PLTRELSZ:
        jmprel_sz = static_cast<size_t>(dyn[i].d_un.d_val);
        break;
      case DT_PLTREL:
        pltrel_kind = static_cast<uint64_t>(dyn[i].d_un.d_val);
        res.has_pltrel = true;
        break;
      case DT_REL:
        rel_addr = resolvePtr(static_cast<uintptr_t>(dyn[i].d_un.d_ptr));
        break;
      case DT_RELSZ:
        rel_sz = static_cast<size_t>(dyn[i].d_un.d_val);
        break;
      case DT_RELENT:
        relent = static_cast<size_t>(dyn[i].d_un.d_val);
        saw_relent = true;
        break;
      case DT_RELA:
        rela_addr = resolvePtr(static_cast<uintptr_t>(dyn[i].d_un.d_ptr));
        res.has_rela = true;
        break;
      case DT_RELASZ:
        rela_sz = static_cast<size_t>(dyn[i].d_un.d_val);
        break;
      case DT_RELAENT:
        relaent = static_cast<size_t>(dyn[i].d_un.d_val);
        saw_relaent = true;
        break;
      case DT_VERSYM:
        version_tables.versym_addr =
            resolvePtr(static_cast<uintptr_t>(dyn[i].d_un.d_ptr));
        break;
      case DT_VERNEED:
        version_tables.verneed_addr =
            resolvePtr(static_cast<uintptr_t>(dyn[i].d_un.d_ptr));
        break;
      case DT_VERNEEDNUM:
        version_tables.verneed_num = static_cast<size_t>(dyn[i].d_un.d_val);
        break;
      case DT_VERDEF:
        version_tables.verdef_addr =
            resolvePtr(static_cast<uintptr_t>(dyn[i].d_un.d_ptr));
        break;
      case DT_VERDEFNUM:
        version_tables.verdef_num = static_cast<size_t>(dyn[i].d_un.d_val);
        break;
      default:
        break;
    }
  }

  if (res.has_pltrel && pltrel_kind != DT_REL && pltrel_kind != DT_RELA) {
    res.has_invalid_relent = true;
    return res;
  }
  if ((saw_relent && relent != sizeof(ElfW(Rel))) ||
      (saw_relaent && relaent != sizeof(ElfW(Rela)))) {
    res.has_invalid_relent = true;
    return res;
  }

  res.valid_elf = true;

  size_t query_base_len = sym_len;
  if (symbol && sym_len > 0) {
    if (const void* at_raw = memchr(symbol, '@', sym_len)) {
      const char* at = static_cast<const char*>(at_raw);
      query_base_len = static_cast<size_t>(at - symbol);
      const char* vp = at + 1;
      size_t vl = sym_len - query_base_len - 1;
      if (vl > 0 && *vp == '@') {
        ++vp;
        --vl;
      }
      if (query_base_len == 0 || vl == 0 || memchr(vp, '@', vl) != nullptr) {
        return res;
      }
      version_tables.query_ver_ptr = vp;
      version_tables.query_ver_len = vl;
    }
  }

  if (!symbol || query_base_len == 0 || symtab_addr == 0 ||
      syment != sizeof(ElfW(Sym)) || strtab_addr == 0 || strsz == 0 ||
      symtab_addr % alignof(ElfW(Sym)) != 0 ||
      !findProtInMaps(maps, strtab_addr, strsz, &prot, nullptr, false, true)) {
    return res;
  }

  uintptr_t symtab_fast_end = 0;
  {
    auto sym_it =
        std::upper_bound(maps.begin(), maps.end(), symtab_addr,
                         [](uintptr_t target, const process::MapEntry& m) {
                           return target < m.end;
                         });
    if (sym_it != maps.end() && sym_it->start <= symtab_addr &&
        sym_it->is_private && (sym_it->perms & PROT_READ) != 0) {
      symtab_fast_end = sym_it->end;
    }
  }

  version_tables.strs = reinterpret_cast<const char*>(strtab_addr);
  version_tables.strsz = strsz;

  RelocRecordCtx rctx{&maps,
                      eh,
                      phdrs,
                      bias,
                      symtab_addr,
                      symtab_fast_end,
                      reinterpret_cast<const ElfW(Sym)*>(symtab_addr),
                      reinterpret_cast<const char*>(strtab_addr),
                      strsz,
                      symbol,
                      query_base_len,
                      version_tables,
                      &res};

  auto scanRel = [&](uintptr_t addr, size_t bytes, bool from_jmprel) {
    if (addr == 0 || bytes < sizeof(ElfW(Rel)) || relent != sizeof(ElfW(Rel)) ||
        addr % alignof(ElfW(Rel)) != 0 ||
        !findProtInMaps(maps, addr, bytes, &prot, nullptr, false, true)) {
      return;
    }
    const auto* entries = reinterpret_cast<const ElfW(Rel)*>(addr);
    const size_t n = bytes / sizeof(ElfW(Rel));
    for (size_t i = 0; i < n; ++i) {
      recordRelocEntry(&rctx, static_cast<uintptr_t>(entries[i].r_offset),
                       static_cast<uint64_t>(entries[i].r_info), from_jmprel,
                       false, 0, false);
    }
  };

  auto scanRela = [&](uintptr_t addr, size_t bytes, bool from_jmprel) {
    if (addr == 0 || bytes < sizeof(ElfW(Rela)) ||
        relaent != sizeof(ElfW(Rela)) || addr % alignof(ElfW(Rela)) != 0 ||
        !findProtInMaps(maps, addr, bytes, &prot, nullptr, false, true)) {
      return;
    }
    const auto* entries = reinterpret_cast<const ElfW(Rela)*>(addr);
    const size_t n = bytes / sizeof(ElfW(Rela));
    for (size_t i = 0; i < n; ++i) {
      recordRelocEntry(&rctx, static_cast<uintptr_t>(entries[i].r_offset),
                       static_cast<uint64_t>(entries[i].r_info), from_jmprel,
                       true, static_cast<int64_t>(entries[i].r_addend), false);
    }
  };

  const bool jmprel_is_rela =
      (jmprel_addr != 0 && jmprel_sz != 0) &&
      (pltrel_kind == DT_RELA || (!res.has_pltrel && sizeof(void*) == 8));
  const bool jmprel_is_rel =
      (jmprel_addr != 0 && jmprel_sz != 0) &&
      (pltrel_kind == DT_REL || (!res.has_pltrel && sizeof(void*) == 4));
  if (jmprel_is_rela) {
    scanRela(jmprel_addr, jmprel_sz, true);
  } else if (jmprel_is_rel) {
    scanRel(jmprel_addr, jmprel_sz, true);
  }
  scanRel(rel_addr, rel_sz, false);
  scanRela(rela_addr, rela_sz, false);
  if (saw_android_rel && (android_rel_addr == 0 || android_rel_sz == 0)) {
    res.android_packed_error = true;
  } else if (!detail::decodeAndroidPackedRelocs(maps, android_rel_addr,
                                                android_rel_sz, false,
                                                packedRelocBridge, &rctx)) {
    res.android_packed_error = true;
  }
  if (saw_android_rela && (android_rela_addr == 0 || android_rela_sz == 0)) {
    res.android_packed_error = true;
  } else if (!detail::decodeAndroidPackedRelocs(maps, android_rela_addr,
                                                android_rela_sz, true,
                                                packedRelocBridge, &rctx)) {
    res.android_packed_error = true;
  }
  return res;
}

ImageScanResult inspectSymbolSlots(uintptr_t base, uintptr_t load_bias,
                                   const char* symbol) {
  if (!symbol || !symbol[0]) {
    return inspectSymbolSlotsLen(base, load_bias, "", 0);
  }
  return inspectSymbolSlotsLen(base, load_bias, symbol, strlen(symbol));
}

}  // namespace znn::hook::elfscan
