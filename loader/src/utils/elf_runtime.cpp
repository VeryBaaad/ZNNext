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

#include <string.h>
#include <sys/mman.h>

#include "elf_internal.h"

namespace znn {
namespace elf_detail {

namespace {

uint32_t gnuHash(const char* name) {
  uint32_t h = 5381u;
  for (const auto* p = reinterpret_cast<const unsigned char*>(name); *p; ++p) {
    h = (h << 5) + h + *p;
  }
  return h;
}

uint32_t elfHash(const char* name) {
  uint32_t h = 0;
  for (const auto* p = reinterpret_cast<const unsigned char*>(name); *p; ++p) {
    h = (h << 4) + *p;
    const uint32_t g = h & 0xf0000000u;
    if (g != 0) h ^= g >> 24;
    h &= ~g;
  }
  return h;
}

struct RuntimeDynTables {
  std::vector<MapEntry> maps;
  const ElfW(Phdr) * ph = nullptr;
  size_t phnum = 0;
  uintptr_t runtime_bias = 0;
  uintptr_t image_max_end = 0;
  const ElfW(Sym) * symtab = nullptr;
  size_t max_mapped_syms = 0;
  const char* strtab = nullptr;
  size_t strsz = 0;
  const ElfW(Half) * versym = nullptr;
  size_t max_versyms = 0;
  uintptr_t gnu_hash_addr = 0;
  uintptr_t sysv_hash_addr = 0;

  uintptr_t readableEnd(uintptr_t address) const {
    if (image_max_end != 0 && address >= image_max_end) return 0;
    for (size_t i = 0; i < maps.size(); ++i) {
      if (address < maps[i].start || address >= maps[i].end) continue;
      if ((maps[i].perms & PROT_READ) == 0) return 0;
      uintptr_t end = maps[i].end;
      for (size_t j = i + 1; j < maps.size(); ++j) {
        if (maps[j].start != end || (maps[j].perms & PROT_READ) == 0) break;
        if (image_max_end != 0 && maps[j].start >= image_max_end) break;
        end = maps[j].end;
      }
      if (image_max_end != 0 && end > image_max_end) end = image_max_end;
      return end;
    }
    return 0;
  }

  bool rangeReadable(uintptr_t address, size_t len) const {
    if (address == 0) return false;
    uintptr_t end = 0;
    if (__builtin_add_overflow(address, len, &end)) return false;
    uintptr_t cursor = address;
    while (cursor < end) {
      const uintptr_t seg_end = readableEnd(cursor);
      if (seg_end == 0 || seg_end <= cursor) return false;
      cursor = seg_end;
    }
    return true;
  }

  bool isHiddenVersion(size_t idx) const {
    return versym != nullptr && idx < max_versyms &&
           (versym[idx] & 0x8000u) != 0;
  }
};

bool openRuntimeDynTables(uintptr_t base, RuntimeDynTables* out) {
  if (!base || !out || (base % alignof(ElfW(Ehdr))) != 0) return false;
  out->maps = parseMaps("self");
  if (!out->rangeReadable(base, sizeof(ElfW(Ehdr)))) return false;

  const ElfW(Ehdr)* eh = reinterpret_cast<const ElfW(Ehdr)*>(base);
  if (!isElf(reinterpret_cast<const uint8_t*>(eh), sizeof(ElfW(Ehdr)))) {
    return false;
  }
  if (eh->e_phnum == 0 || eh->e_phentsize != sizeof(ElfW(Phdr))) return false;

  size_t ph_size = 0;
  if (__builtin_mul_overflow(static_cast<size_t>(eh->e_phnum),
                             sizeof(ElfW(Phdr)), &ph_size)) {
    return false;
  }
  uintptr_t ph_address = 0;
  if (__builtin_add_overflow(base, static_cast<uintptr_t>(eh->e_phoff),
                             &ph_address) ||
      ph_address % alignof(ElfW(Phdr)) != 0 ||
      !out->rangeReadable(ph_address, ph_size)) {
    return false;
  }

  const ElfW(Phdr)* ph = reinterpret_cast<const ElfW(Phdr)*>(ph_address);
  out->ph = ph;
  out->phnum = eh->e_phnum;
  const uintptr_t first_vaddr = computeFirstLoadVaddr(eh, ph, eh->e_phnum);
  out->runtime_bias = (eh->e_type == ET_DYN) ? (base - first_vaddr) : 0;

  uintptr_t max_end = 0;
  for (int i = 0; i < eh->e_phnum; ++i) {
    if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
    const uintptr_t seg_start =
        out->runtime_bias + static_cast<uintptr_t>(ph[i].p_vaddr);
    uintptr_t seg_end = 0;
    if (!__builtin_add_overflow(
            seg_start, static_cast<uintptr_t>(ph[i].p_memsz), &seg_end) &&
        seg_end > max_end) {
      max_end = seg_end;
    }
  }
  out->image_max_end = max_end;

  const ElfW(Dyn)* dyn = nullptr;
  size_t dyn_memsz = 0;
  for (int i = 0; i < eh->e_phnum; ++i) {
    if (ph[i].p_type == PT_DYNAMIC) {
      const uintptr_t dyn_addr =
          out->runtime_bias + static_cast<uintptr_t>(ph[i].p_vaddr);
      if (dyn_addr == 0 || dyn_addr % alignof(ElfW(Dyn)) != 0) return false;
      dyn = reinterpret_cast<const ElfW(Dyn)*>(dyn_addr);
      dyn_memsz = static_cast<size_t>(ph[i].p_memsz);
      break;
    }
  }
  if (!dyn) return false;

  const uintptr_t dyn_start = reinterpret_cast<uintptr_t>(dyn);
  const uintptr_t dyn_map_end = out->readableEnd(dyn_start);
  if (dyn_map_end == 0) return false;
  uintptr_t dyn_end = dyn_map_end;
  if (dyn_memsz > 0) {
    uintptr_t ph_dyn_end = 0;
    if (!__builtin_add_overflow(dyn_start, dyn_memsz, &ph_dyn_end) &&
        ph_dyn_end < dyn_end) {
      dyn_end = ph_dyn_end;
    }
  }

  const auto inLoadVaddr = [ph, phnum = eh->e_phnum](uintptr_t vaddr) -> bool {
    for (int i = 0; i < phnum; ++i) {
      if (ph[i].p_type != PT_LOAD) continue;
      uintptr_t seg_end = 0;
      if (__builtin_add_overflow(static_cast<uintptr_t>(ph[i].p_vaddr),
                                 static_cast<uintptr_t>(ph[i].p_memsz),
                                 &seg_end)) {
        continue;
      }
      if (vaddr >= ph[i].p_vaddr && vaddr < seg_end) return true;
    }
    return false;
  };

  const auto resolveDynPtr = [&](uintptr_t val) -> uintptr_t {
    if (val == 0) return 0;
    if (out->runtime_bias != 0) {
      const uintptr_t relocated = out->runtime_bias + val;
      if (inLoadVaddr(val) && out->readableEnd(relocated) != 0) {
        return relocated;
      }
    }
    if (out->readableEnd(val) != 0) return val;
    if (out->runtime_bias != 0) {
      const uintptr_t relocated = out->runtime_bias + val;
      if (out->readableEnd(relocated) != 0) return relocated;
    }
    return 0;
  };

  size_t syment = sizeof(ElfW(Sym));
  uintptr_t versym_addr = 0;
  bool dyn_terminated = false;
  for (const ElfW(Dyn)* d = dyn;
       static_cast<size_t>(dyn_end - reinterpret_cast<uintptr_t>(d)) >=
       sizeof(ElfW(Dyn));
       ++d) {
    if (d->d_tag == DT_NULL) {
      dyn_terminated = true;
      break;
    }
    switch (d->d_tag) {
      case DT_SYMTAB:
        out->symtab = reinterpret_cast<const ElfW(Sym)*>(
            resolveDynPtr(static_cast<uintptr_t>(d->d_un.d_ptr)));
        break;
      case DT_STRTAB:
        out->strtab = reinterpret_cast<const char*>(
            resolveDynPtr(static_cast<uintptr_t>(d->d_un.d_ptr)));
        break;
      case DT_STRSZ:
        out->strsz = static_cast<size_t>(d->d_un.d_val);
        break;
      case DT_SYMENT:
        syment = static_cast<size_t>(d->d_un.d_val);
        break;
      case DT_GNU_HASH:
        out->gnu_hash_addr =
            resolveDynPtr(static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_HASH:
        out->sysv_hash_addr =
            resolveDynPtr(static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_VERSYM:
        versym_addr = resolveDynPtr(static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      default:
        break;
    }
  }
  if (!dyn_terminated || !out->symtab || !out->strtab || out->strsz == 0 ||
      syment != sizeof(ElfW(Sym))) {
    return false;
  }

  const uintptr_t symtab_address = reinterpret_cast<uintptr_t>(out->symtab);
  if (symtab_address % alignof(ElfW(Sym)) != 0) return false;
  const uintptr_t symtab_end = out->readableEnd(symtab_address);
  if (symtab_end == 0) return false;
  out->max_mapped_syms =
      static_cast<size_t>(symtab_end - symtab_address) / sizeof(ElfW(Sym));
  if (out->max_mapped_syms == 0) return false;

  const uintptr_t strtab_address = reinterpret_cast<uintptr_t>(out->strtab);
  const uintptr_t strtab_end = out->readableEnd(strtab_address);
  if (strtab_end == 0) return false;
  const size_t strtab_size = static_cast<size_t>(strtab_end - strtab_address);
  if (out->strsz > strtab_size) out->strsz = strtab_size;
  if (out->strsz == 0) return false;

  if (versym_addr != 0 && versym_addr % alignof(ElfW(Half)) == 0) {
    const uintptr_t versym_end = out->readableEnd(versym_addr);
    if (versym_end > versym_addr) {
      out->versym = reinterpret_cast<const ElfW(Half)*>(versym_addr);
      out->max_versyms =
          static_cast<size_t>(versym_end - versym_addr) / sizeof(ElfW(Half));
    }
  }
  return true;
}

size_t estimateRuntimeSymCount(const RuntimeDynTables& rt) {
  if (rt.sysv_hash_addr != 0 && rt.sysv_hash_addr % alignof(uint32_t) == 0 &&
      rt.rangeReadable(rt.sysv_hash_addr, 2 * sizeof(uint32_t))) {
    const auto* header = reinterpret_cast<const uint32_t*>(rt.sysv_hash_addr);
    const uint32_t nchain = header[1];
    if (nchain > 0) {
      return nchain < rt.max_mapped_syms ? static_cast<size_t>(nchain)
                                         : rt.max_mapped_syms;
    }
  }

  if (rt.gnu_hash_addr != 0 && rt.gnu_hash_addr % alignof(ElfW(Addr)) == 0 &&
      rt.rangeReadable(rt.gnu_hash_addr, 4 * sizeof(uint32_t))) {
    const auto* header = reinterpret_cast<const uint32_t*>(rt.gnu_hash_addr);
    const uint32_t nbuckets = header[0];
    const uint32_t symoffset = header[1];
    const uint32_t bloom_size = header[2];
    const uint32_t bloom_shift = header[3];
    size_t bloom_bytes = 0;
    size_t buckets_bytes = 0;
    uintptr_t bloom_addr = 0;
    uintptr_t buckets_addr = 0;
    uintptr_t chains_addr = 0;
    if (nbuckets > 0 && bloom_size > 0 && bloom_shift < 32 &&
        (bloom_size & (bloom_size - 1)) == 0 &&
        !__builtin_mul_overflow(static_cast<size_t>(bloom_size),
                                sizeof(ElfW(Addr)), &bloom_bytes) &&
        !__builtin_mul_overflow(static_cast<size_t>(nbuckets), sizeof(uint32_t),
                                &buckets_bytes) &&
        !__builtin_add_overflow(rt.gnu_hash_addr, 4 * sizeof(uint32_t),
                                &bloom_addr) &&
        !__builtin_add_overflow(bloom_addr, bloom_bytes, &buckets_addr) &&
        !__builtin_add_overflow(buckets_addr, buckets_bytes, &chains_addr) &&
        rt.rangeReadable(bloom_addr, bloom_bytes) &&
        rt.rangeReadable(buckets_addr, buckets_bytes)) {
      const auto* buckets = reinterpret_cast<const uint32_t*>(buckets_addr);
      uint32_t max_bucket = 0;
      for (uint32_t i = 0; i < nbuckets; ++i) {
        if (buckets[i] > max_bucket) max_bucket = buckets[i];
      }
      if (max_bucket >= symoffset && max_bucket > 0) {
        const uintptr_t chains_end = rt.readableEnd(chains_addr);
        if (chains_end > chains_addr) {
          const auto* chains = reinterpret_cast<const uint32_t*>(chains_addr);
          const size_t max_chains =
              static_cast<size_t>(chains_end - chains_addr) / sizeof(uint32_t);
          uint32_t idx = max_bucket;
          while (idx < rt.max_mapped_syms) {
            const size_t chain_pos = static_cast<size_t>(idx - symoffset);
            if (chain_pos >= max_chains) break;
            if ((chains[chain_pos] & 1u) != 0) {
              ++idx;
              break;
            }
            ++idx;
          }
          return idx <= rt.max_mapped_syms ? static_cast<size_t>(idx)
                                           : rt.max_mapped_syms;
        }
      } else {
        return symoffset <= rt.max_mapped_syms ? static_cast<size_t>(symoffset)
                                               : rt.max_mapped_syms;
      }
    }
  }

  size_t max_syms = rt.max_mapped_syms;
  const uintptr_t symtab_addr = reinterpret_cast<uintptr_t>(rt.symtab);
  const uintptr_t strtab_addr = reinterpret_cast<uintptr_t>(rt.strtab);
  if (strtab_addr > symtab_addr) {
    const size_t distance =
        static_cast<size_t>(strtab_addr - symtab_addr) / sizeof(ElfW(Sym));
    if (distance < max_syms) max_syms = distance;
  }
  return max_syms;
}

}  // namespace

}  // namespace elf_detail

void ElfImage::parseRuntimeDynSymbols(
    std::vector<SymbolInfo>& out_symbols) const {
  elf_detail::RuntimeDynTables rt;
  if (!elf_detail::openRuntimeDynTables(base_, &rt)) return;
  const size_t count = elf_detail::estimateRuntimeSymCount(rt);
  if (count <= 1) return;

  ElfW(Shdr) fake_str_sh{};
  fake_str_sh.sh_size = rt.strsz;
  parseSymbols(&fake_str_sh, rt.strtab, rt.symtab, count, rt.runtime_bias,
               out_symbols, rt.ph, rt.phnum);
}

uintptr_t ElfImage::runtimeLookup(const char* name, size_t* size) const {
  if (!valid_ || !base_ || !name || !name[0] || !isBaseStillMapped()) return 0;

  elf_detail::RuntimeDynTables rt;
  if (!elf_detail::openRuntimeDynTables(base_, &rt)) return 0;

  const size_t name_len = strlen(name);
  const auto matchSymbol = [&](size_t idx, size_t* out_sym_size) -> uintptr_t {
    if (idx == 0 || idx >= rt.max_mapped_syms) return 0;
    const ElfW(Sym) & s = rt.symtab[idx];
    if (s.st_shndx == SHN_UNDEF || s.st_value == 0) return 0;
    if (s.st_shndx >= SHN_LORESERVE && s.st_shndx != SHN_ABS) return 0;
    const unsigned char st_type = static_cast<unsigned char>(s.st_info & 0xf);
    if (st_type == STT_TLS || st_type == STT_SECTION || st_type == STT_FILE ||
        st_type == STT_COMMON) {
      return 0;
    }
    if (s.st_name == 0 || s.st_name >= rt.strsz) return 0;
    if (rt.strsz - s.st_name <= name_len) return 0;
    if (memcmp(rt.strtab + s.st_name, name, name_len + 1) != 0) return 0;
    uintptr_t resolved_addr = 0;
    if (s.st_shndx == SHN_ABS) {
      resolved_addr = static_cast<uintptr_t>(s.st_value);
    } else if (st_type == STT_GNU_IFUNC) {
      resolved_addr = elf_detail::resolveLoadedIfunc(
          path_, base_, rt.ph, rt.phnum, rt.runtime_bias, name);
      if (resolved_addr == 0) return 0;
    } else {
      resolved_addr = rt.runtime_bias + static_cast<uintptr_t>(s.st_value);
      if (resolved_addr == 0) return 0;
    }
    if (out_sym_size) *out_sym_size = s.st_size;
    return resolved_addr;
  };

  auto checkCandidate = [&](size_t idx, uintptr_t* hidden_addr,
                            size_t* hidden_size) -> uintptr_t {
    size_t sym_sz = 0;
    const uintptr_t found = matchSymbol(idx, &sym_sz);
    if (found == 0) return 0;
    if (!rt.isHiddenVersion(idx)) {
      if (size) *size = sym_sz;
      return found;
    }
    if (*hidden_addr == 0) {
      *hidden_addr = found;
      *hidden_size = sym_sz;
    }
    return 0;
  };

  if (rt.gnu_hash_addr != 0 && rt.gnu_hash_addr % alignof(ElfW(Addr)) == 0 &&
      rt.rangeReadable(rt.gnu_hash_addr, 4 * sizeof(uint32_t))) {
    const auto* header = reinterpret_cast<const uint32_t*>(rt.gnu_hash_addr);
    const uint32_t nbuckets = header[0];
    const uint32_t symoffset = header[1];
    const uint32_t bloom_size = header[2];
    const uint32_t bloom_shift = header[3];
    if (nbuckets > 0 && bloom_size > 0 && bloom_shift < 32 &&
        (bloom_size & (bloom_size - 1)) == 0) {
      size_t bloom_bytes = 0;
      size_t buckets_bytes = 0;
      uintptr_t bloom_addr = 0;
      uintptr_t buckets_addr = 0;
      uintptr_t chains_addr = 0;
      if (!__builtin_mul_overflow(static_cast<size_t>(bloom_size),
                                  sizeof(ElfW(Addr)), &bloom_bytes) &&
          !__builtin_mul_overflow(static_cast<size_t>(nbuckets),
                                  sizeof(uint32_t), &buckets_bytes) &&
          !__builtin_add_overflow(rt.gnu_hash_addr, 4 * sizeof(uint32_t),
                                  &bloom_addr) &&
          !__builtin_add_overflow(bloom_addr, bloom_bytes, &buckets_addr) &&
          !__builtin_add_overflow(buckets_addr, buckets_bytes, &chains_addr) &&
          rt.rangeReadable(bloom_addr, bloom_bytes) &&
          rt.rangeReadable(buckets_addr, buckets_bytes)) {
        const uint32_t h = elf_detail::gnuHash(name);
        const auto* bloom = reinterpret_cast<const ElfW(Addr)*>(bloom_addr);
        constexpr size_t kWordBits = sizeof(ElfW(Addr)) * 8;
        const ElfW(Addr) word = bloom[(h / kWordBits) & (bloom_size - 1)];
        const ElfW(Addr) mask =
            (static_cast<ElfW(Addr)>(1) << (h % kWordBits)) |
            (static_cast<ElfW(Addr)>(1) << ((h >> bloom_shift) % kWordBits));
        if ((word & mask) != mask) return 0;

        const auto* buckets = reinterpret_cast<const uint32_t*>(buckets_addr);
        uint32_t sym_idx = buckets[h % nbuckets];
        if (sym_idx == 0 || sym_idx < symoffset) return 0;

        const uintptr_t chains_end = rt.readableEnd(chains_addr);
        if (chains_end > chains_addr) {
          const auto* chains = reinterpret_cast<const uint32_t*>(chains_addr);
          const size_t max_chains =
              static_cast<size_t>(chains_end - chains_addr) / sizeof(uint32_t);
          uintptr_t hidden_addr = 0;
          size_t hidden_size = 0;
          for (; sym_idx >= symoffset; ++sym_idx) {
            const size_t chain_pos = static_cast<size_t>(sym_idx - symoffset);
            if (chain_pos >= max_chains || sym_idx >= rt.max_mapped_syms) break;
            const uint32_t chain_val = chains[chain_pos];
            if ((chain_val | 1u) == (h | 1u)) {
              if (const uintptr_t hit =
                      checkCandidate(sym_idx, &hidden_addr, &hidden_size)) {
                return hit;
              }
            }
            if ((chain_val & 1u) != 0) break;
          }
          if (hidden_addr != 0 && size) *size = hidden_size;
          return hidden_addr;
        }
      }
    }
  }

  if (rt.sysv_hash_addr != 0 && rt.sysv_hash_addr % alignof(uint32_t) == 0 &&
      rt.rangeReadable(rt.sysv_hash_addr, 2 * sizeof(uint32_t))) {
    const auto* header = reinterpret_cast<const uint32_t*>(rt.sysv_hash_addr);
    const uint32_t nbucket = header[0];
    const uint32_t nchain = header[1];
    size_t buckets_bytes = 0;
    size_t chains_bytes = 0;
    uintptr_t buckets_addr = 0;
    uintptr_t chains_addr = 0;
    if (nbucket > 0 && nchain > 0 &&
        !__builtin_mul_overflow(static_cast<size_t>(nbucket), sizeof(uint32_t),
                                &buckets_bytes) &&
        !__builtin_mul_overflow(static_cast<size_t>(nchain), sizeof(uint32_t),
                                &chains_bytes) &&
        !__builtin_add_overflow(rt.sysv_hash_addr, 2 * sizeof(uint32_t),
                                &buckets_addr) &&
        !__builtin_add_overflow(buckets_addr, buckets_bytes, &chains_addr) &&
        rt.rangeReadable(buckets_addr, buckets_bytes) &&
        rt.rangeReadable(chains_addr, chains_bytes)) {
      const auto* buckets = reinterpret_cast<const uint32_t*>(buckets_addr);
      const auto* chains = reinterpret_cast<const uint32_t*>(chains_addr);
      const uint32_t h = elf_detail::elfHash(name);
      uint32_t sym_idx = buckets[h % nbucket];
      uint32_t steps = 0;
      uintptr_t hidden_addr = 0;
      size_t hidden_size = 0;
      while (sym_idx != 0 && sym_idx < nchain && steps < nchain) {
        if (const uintptr_t hit =
                checkCandidate(sym_idx, &hidden_addr, &hidden_size)) {
          return hit;
        }
        sym_idx = chains[sym_idx];
        ++steps;
      }
      if (hidden_addr != 0 && size) *size = hidden_size;
      return hidden_addr;
    }
  }

  const size_t max_syms = elf_detail::estimateRuntimeSymCount(rt);
  uintptr_t hidden_addr = 0;
  size_t hidden_size = 0;
  for (size_t i = 1; i < max_syms; ++i) {
    if (const uintptr_t hit = checkCandidate(i, &hidden_addr, &hidden_size)) {
      return hit;
    }
  }
  if (hidden_addr != 0 && size) *size = hidden_size;
  return hidden_addr;
}

}  // namespace znn
