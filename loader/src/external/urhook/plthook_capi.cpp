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

#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>
#include <ur/capi.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <new>
#include <string>
#include <vector>

#include "hook/plt_direct_patch.h"
#include "hook/plt_elf_scan.h"
#include "log.h"
#include "process/self.h"

namespace {

constexpr uint32_t kAArch64GlobDat = 1025;
constexpr uint32_t kAArch64JumpSlot = 1026;

#ifndef DT_ANDROID_REL
#define DT_ANDROID_REL (DT_LOOS + 2)
#endif
#ifndef DT_ANDROID_RELSZ
#define DT_ANDROID_RELSZ (DT_LOOS + 3)
#endif
#ifndef DT_ANDROID_RELA
#define DT_ANDROID_RELA (DT_LOOS + 4)
#endif
#ifndef DT_ANDROID_RELASZ
#define DT_ANDROID_RELASZ (DT_LOOS + 5)
#endif

constexpr uint64_t kRelocationGroupedByInfoFlag = 1;
constexpr uint64_t kRelocationGroupedByOffsetDeltaFlag = 2;
constexpr uint64_t kRelocationGroupedByAddendFlag = 4;
constexpr uint64_t kRelocationGroupHasAddendFlag = 8;
constexpr uint64_t kKnownGroupFlags =
    kRelocationGroupedByInfoFlag | kRelocationGroupedByOffsetDeltaFlag |
    kRelocationGroupedByAddendFlag | kRelocationGroupHasAddendFlag;

struct VmaEntry {
  uintptr_t start = 0;
  uintptr_t end = 0;
  int prot = 0;
  bool is_private = false;
};

std::vector<VmaEntry> parseSelfMaps() {
  const auto proc_maps = znn::process::parseMaps("self");
  std::vector<VmaEntry> maps;
  maps.reserve(proc_maps.size());
  for (const auto& m : proc_maps) {
    if (m.end <= m.start) continue;
    maps.push_back(
        VmaEntry{m.start, m.end, static_cast<int>(m.perms), m.is_private});
  }
  return maps;
}

uintptr_t readableEnd(const std::vector<VmaEntry>& maps, uintptr_t address) {
  for (size_t i = 0; i < maps.size(); ++i) {
    if (address < maps[i].start || address >= maps[i].end) continue;
    if ((maps[i].prot & PROT_READ) == 0) return 0;
    uintptr_t end = maps[i].end;
    for (size_t j = i + 1; j < maps.size(); ++j) {
      if (maps[j].start != end || (maps[j].prot & PROT_READ) == 0) break;
      end = maps[j].end;
    }
    return end;
  }
  return 0;
}

bool rangeReadable(const std::vector<VmaEntry>& maps, uintptr_t address,
                   size_t size) {
  if (address == 0 || size == 0) return false;
  uintptr_t end = 0;
  if (__builtin_add_overflow(address, size, &end)) return false;
  const uintptr_t mapped_end = readableEnd(maps, address);
  return mapped_end != 0 && mapped_end >= end;
}

struct LoadSegment {
  uintptr_t vaddr_begin = 0;
  uintptr_t vaddr_end = 0;
  uintptr_t runtime_begin = 0;
  uintptr_t runtime_end = 0;
  Elf64_Word flags = 0;
};

struct ImageInfo {
  uintptr_t header = 0;
  uintptr_t load_bias = 0;
  uintptr_t dynamic_addr = 0;
  size_t dynamic_memsz = 0;
  std::vector<LoadSegment> load_segments;
  bool found = false;
};

bool inLoadVaddr(const ImageInfo& image, uintptr_t vaddr) {
  for (const auto& seg : image.load_segments) {
    if (vaddr >= seg.vaddr_begin && vaddr < seg.vaddr_end) return true;
  }
  return false;
}

bool addrInWritableLoad(const ImageInfo& image, uintptr_t slot_addr) {
  if (slot_addr == 0 || (slot_addr % sizeof(void*)) != 0) return false;
  uintptr_t slot_end = 0;
  if (__builtin_add_overflow(slot_addr, sizeof(void*), &slot_end)) return false;
  for (const auto& seg : image.load_segments) {
    if ((seg.flags & PF_W) != 0 && slot_addr >= seg.runtime_begin &&
        slot_end <= seg.runtime_end) {
      return true;
    }
  }
  return false;
}

int matchByBase(dl_phdr_info* info, size_t, void* data) {
  auto* out = static_cast<ImageInfo*>(data);
  if (!info->dlpi_phdr || info->dlpi_phnum == 0) return 0;

  bool contains_target = false;
  uintptr_t header = 0;
  uintptr_t dynamic_addr = 0;
  size_t dynamic_memsz = 0;
  std::vector<LoadSegment> segments;
  segments.reserve(info->dlpi_phnum);

  for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
    const Elf64_Phdr& ph = info->dlpi_phdr[i];
    if (ph.p_type == PT_LOAD) {
      uintptr_t vaddr_end = 0;
      const uintptr_t runtime_begin = static_cast<uintptr_t>(info->dlpi_addr) +
                                      static_cast<uintptr_t>(ph.p_vaddr);
      uintptr_t runtime_end = 0;
      if (__builtin_add_overflow(static_cast<uintptr_t>(ph.p_vaddr),
                                 static_cast<uintptr_t>(ph.p_memsz),
                                 &vaddr_end) ||
          __builtin_add_overflow(runtime_begin,
                                 static_cast<uintptr_t>(ph.p_memsz),
                                 &runtime_end)) {
        return 0;
      }
      if (out->header >= runtime_begin && out->header < runtime_end) {
        contains_target = true;
      }
      if (ph.p_offset == 0 && header == 0) header = runtime_begin;
      if (runtime_end > runtime_begin) {
        segments.push_back(LoadSegment{static_cast<uintptr_t>(ph.p_vaddr),
                                       vaddr_end, runtime_begin, runtime_end,
                                       ph.p_flags});
      }
    } else if (ph.p_type == PT_DYNAMIC) {
      dynamic_addr = static_cast<uintptr_t>(info->dlpi_addr) +
                     static_cast<uintptr_t>(ph.p_vaddr);
      dynamic_memsz = static_cast<size_t>(ph.p_memsz);
    }
  }
  if (!contains_target || dynamic_addr == 0 ||
      dynamic_memsz < sizeof(Elf64_Dyn)) {
    return 0;
  }

  out->load_bias = static_cast<uintptr_t>(info->dlpi_addr);
  out->dynamic_addr = dynamic_addr;
  out->dynamic_memsz = dynamic_memsz;
  out->load_segments = std::move(segments);
  if (header != 0) out->header = header;
  out->found = true;
  return 1;
}

struct DynamicTables {
  const Elf64_Sym* symtab = nullptr;
  size_t max_sym_count = 0;
  const char* strtab = nullptr;
  size_t strsz = 0;
  uintptr_t jmprel = 0;
  size_t pltrelsz = 0;
  int pltrel_type = 0;
  uintptr_t rela = 0;
  size_t relasz = 0;
  uintptr_t rel = 0;
  size_t relsz = 0;
  uintptr_t android_rela = 0;
  size_t android_relasz = 0;
  uintptr_t android_rel = 0;
  size_t android_relsz = 0;
};

bool inMappedLoad(const ImageInfo& image, uintptr_t addr) {
  for (const auto& seg : image.load_segments) {
    if (addr >= seg.runtime_begin && addr < seg.runtime_end) return true;
  }
  return false;
}

uintptr_t resolveDynPtr(const ImageInfo& image,
                        const std::vector<VmaEntry>& maps, uintptr_t value) {
  if (value == 0) return 0;
  if (image.load_bias != 0 && inLoadVaddr(image, value)) {
    const uintptr_t relocated = image.load_bias + value;
    if (readableEnd(maps, relocated) != 0) return relocated;
  }
  if (inMappedLoad(image, value) && readableEnd(maps, value) != 0) return value;
  if (image.load_bias != 0) {
    const uintptr_t relocated = image.load_bias + value;
    if (inMappedLoad(image, relocated) && readableEnd(maps, relocated) != 0) {
      return relocated;
    }
  }
  return 0;
}

size_t computeSymtabBound(const std::vector<VmaEntry>& maps,
                          uintptr_t symtab_addr, uintptr_t strtab_addr,
                          uintptr_t sysv_hash_addr, uintptr_t gnu_hash_addr) {
  const uintptr_t symtab_end = readableEnd(maps, symtab_addr);
  if (symtab_end == 0 || symtab_end <= symtab_addr) return 0;
  const size_t max_mapped =
      static_cast<size_t>(symtab_end - symtab_addr) / sizeof(Elf64_Sym);
  if (max_mapped == 0) return 0;

  if (sysv_hash_addr != 0 &&
      rangeReadable(maps, sysv_hash_addr, 2 * sizeof(uint32_t))) {
    const auto* header = reinterpret_cast<const uint32_t*>(sysv_hash_addr);
    const uint32_t nchain = header[1];
    if (nchain > 0) {
      return std::min<size_t>(max_mapped, static_cast<size_t>(nchain));
    }
  }

  if (gnu_hash_addr != 0 &&
      rangeReadable(maps, gnu_hash_addr, 4 * sizeof(uint32_t))) {
    const auto* header = reinterpret_cast<const uint32_t*>(gnu_hash_addr);
    const uint32_t nbuckets = header[0];
    const uint32_t symoffset = header[1];
    const uint32_t bloom_size = header[2];
    size_t bloom_bytes = 0;
    size_t buckets_bytes = 0;
    uintptr_t bloom_addr = 0;
    uintptr_t buckets_addr = 0;
    uintptr_t chains_addr = 0;
    if (nbuckets > 0 && symoffset > 0 && bloom_size > 0 &&
        (bloom_size & (bloom_size - 1)) == 0 &&
        !__builtin_mul_overflow(static_cast<size_t>(bloom_size),
                                sizeof(Elf64_Addr), &bloom_bytes) &&
        !__builtin_mul_overflow(static_cast<size_t>(nbuckets), sizeof(uint32_t),
                                &buckets_bytes) &&
        !__builtin_add_overflow(gnu_hash_addr, 4 * sizeof(uint32_t),
                                &bloom_addr) &&
        !__builtin_add_overflow(bloom_addr, bloom_bytes, &buckets_addr) &&
        !__builtin_add_overflow(buckets_addr, buckets_bytes, &chains_addr) &&
        rangeReadable(maps, bloom_addr, bloom_bytes) &&
        rangeReadable(maps, buckets_addr, buckets_bytes)) {
      const auto* buckets = reinterpret_cast<const uint32_t*>(buckets_addr);
      uint32_t last_bucket = 0;
      for (uint32_t i = 0; i < nbuckets; ++i) {
        if (buckets[i] > last_bucket) last_bucket = buckets[i];
      }
      if (last_bucket >= symoffset) {
        const uintptr_t chains_end = readableEnd(maps, chains_addr);
        if (chains_end > chains_addr) {
          const auto* chains = reinterpret_cast<const uint32_t*>(chains_addr);
          const size_t max_chains =
              static_cast<size_t>(chains_end - chains_addr) / sizeof(uint32_t);
          size_t idx = last_bucket;
          while (idx < max_mapped) {
            const size_t chain_pos = idx - symoffset;
            if (chain_pos >= max_chains) break;
            const uint32_t chain_val = chains[chain_pos];
            ++idx;
            if ((chain_val & 1U) != 0) return idx;
          }
        }
      }
    }
  }

  size_t bound = max_mapped;
  if (strtab_addr > symtab_addr && strtab_addr <= symtab_end) {
    const size_t dist =
        static_cast<size_t>(strtab_addr - symtab_addr) / sizeof(Elf64_Sym);
    if (dist > 0 && dist < bound) bound = dist;
  }
  return bound;
}

bool parseDynamicTables(const ImageInfo& image,
                        const std::vector<VmaEntry>& maps, DynamicTables* out) {
  if (!image.found || image.dynamic_addr == 0 ||
      image.dynamic_memsz < sizeof(Elf64_Dyn) || !out) {
    return false;
  }
  *out = DynamicTables{};

  const uintptr_t dyn_map_end = readableEnd(maps, image.dynamic_addr);
  if (dyn_map_end == 0) return false;
  uintptr_t dyn_end = dyn_map_end;
  uintptr_t ph_dyn_end = 0;
  if (!__builtin_add_overflow(image.dynamic_addr, image.dynamic_memsz,
                              &ph_dyn_end) &&
      ph_dyn_end < dyn_end) {
    dyn_end = ph_dyn_end;
  }
  if (dyn_end < image.dynamic_addr + sizeof(Elf64_Dyn)) return false;

  size_t syment = sizeof(Elf64_Sym);
  size_t relaent = sizeof(Elf64_Rela);
  bool saw_relaent = false;
  size_t relent = sizeof(Elf64_Rel);
  bool saw_relent = false;
  bool saw_pltrel = false;
  uintptr_t symtab_addr = 0;
  uintptr_t strtab_addr = 0;
  uintptr_t sysv_hash_addr = 0;
  uintptr_t gnu_hash_addr = 0;
  bool found_null = false;

  if (image.dynamic_addr % alignof(Elf64_Dyn) != 0) return false;
  const auto* dyn = reinterpret_cast<const Elf64_Dyn*>(image.dynamic_addr);
  for (const Elf64_Dyn* d = dyn;
       reinterpret_cast<uintptr_t>(d) + sizeof(Elf64_Dyn) <= dyn_end; ++d) {
    if (d->d_tag == DT_NULL) {
      found_null = true;
      break;
    }
    switch (d->d_tag) {
      case DT_SYMTAB:
        symtab_addr =
            resolveDynPtr(image, maps, static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_SYMENT:
        syment = static_cast<size_t>(d->d_un.d_val);
        break;
      case DT_STRTAB:
        strtab_addr =
            resolveDynPtr(image, maps, static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_STRSZ:
        out->strsz = static_cast<size_t>(d->d_un.d_val);
        break;
      case DT_HASH:
        sysv_hash_addr =
            resolveDynPtr(image, maps, static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_GNU_HASH:
        gnu_hash_addr =
            resolveDynPtr(image, maps, static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_JMPREL:
        out->jmprel =
            resolveDynPtr(image, maps, static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_PLTRELSZ:
        out->pltrelsz = static_cast<size_t>(d->d_un.d_val);
        break;
      case DT_PLTREL:
        out->pltrel_type = static_cast<int>(d->d_un.d_val);
        saw_pltrel = true;
        break;
      case DT_RELA:
        out->rela =
            resolveDynPtr(image, maps, static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_RELASZ:
        out->relasz = static_cast<size_t>(d->d_un.d_val);
        break;
      case DT_RELAENT:
        relaent = static_cast<size_t>(d->d_un.d_val);
        saw_relaent = true;
        break;
      case DT_REL:
        out->rel =
            resolveDynPtr(image, maps, static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_RELSZ:
        out->relsz = static_cast<size_t>(d->d_un.d_val);
        break;
      case DT_RELENT:
        relent = static_cast<size_t>(d->d_un.d_val);
        saw_relent = true;
        break;
      case DT_ANDROID_RELA:
        out->android_rela =
            resolveDynPtr(image, maps, static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_ANDROID_RELASZ:
        out->android_relasz = static_cast<size_t>(d->d_un.d_val);
        break;
      case DT_ANDROID_REL:
        out->android_rel =
            resolveDynPtr(image, maps, static_cast<uintptr_t>(d->d_un.d_ptr));
        break;
      case DT_ANDROID_RELSZ:
        out->android_relsz = static_cast<size_t>(d->d_un.d_val);
        break;
      default:
        break;
    }
  }

  if (!found_null || symtab_addr == 0 || strtab_addr == 0 || out->strsz == 0 ||
      syment != sizeof(Elf64_Sym)) {
    return false;
  }
  if (saw_pltrel && out->pltrel_type != DT_REL && out->pltrel_type != DT_RELA) {
    return false;
  }
  if ((saw_relaent && relaent != sizeof(Elf64_Rela)) ||
      (saw_relent && relent != sizeof(Elf64_Rel))) {
    return false;
  }
  if (!rangeReadable(maps, strtab_addr, out->strsz)) return false;

  const size_t max_sym_count = computeSymtabBound(
      maps, symtab_addr, strtab_addr, sysv_hash_addr, gnu_hash_addr);
  if (max_sym_count == 0) return false;

  if (symtab_addr % alignof(Elf64_Sym) != 0) return false;
  out->symtab = reinterpret_cast<const Elf64_Sym*>(symtab_addr);
  out->max_sym_count = max_sym_count;
  out->strtab = reinterpret_cast<const char*>(strtab_addr);
  return true;
}

class Sleb128Reader {
 public:
  Sleb128Reader(const uint8_t* data, size_t size)
      : cursor_(data), end_(data + size) {}

  bool read(int64_t* out) {
    uint64_t result = 0;
    unsigned shift = 0;
    constexpr int kMaxBytes = 10;
    for (int i = 0; i < kMaxBytes; ++i) {
      if (cursor_ >= end_) return false;
      const uint8_t byte = *cursor_++;
      if (i == kMaxBytes - 1) {
        if (byte != 0x00U && byte != 0x7fU) return false;
        if (byte == 0x7fU) result |= uint64_t{1} << 63;
        *out = static_cast<int64_t>(result);
        return true;
      }
      result |= static_cast<uint64_t>(byte & 0x7fU) << shift;
      shift += 7;
      if ((byte & 0x80U) == 0) {
        if ((byte & 0x40U) != 0) {
          result |= (~uint64_t{0}) << shift;
        }
        *out = static_cast<int64_t>(result);
        return true;
      }
    }
    return false;
  }

 private:
  const uint8_t* cursor_;
  const uint8_t* end_;
};

bool relocMatchesSymbol(const DynamicTables& tables, uint32_t type,
                        uint32_t sym_idx, int64_t addend, bool from_jmprel,
                        const char* symbol) {
  if (addend != 0 || sym_idx == 0 || sym_idx >= tables.max_sym_count) {
    return false;
  }

  const Elf64_Sym& sym = tables.symtab[sym_idx];
  const uint8_t st_type = static_cast<uint8_t>(ELF64_ST_TYPE(sym.st_info));
  if (st_type == STT_OBJECT || st_type == STT_TLS || st_type == STT_SECTION) {
    return false;
  }
  if (type == kAArch64JumpSlot) {
    // Allow R_AARCH64_JUMP_SLOT in DT_JMPREL or DT_RELA/APS2.
  } else if (type == kAArch64GlobDat || type == 257u) {
    if (from_jmprel) return false;
  } else {
    return false;
  }

  if (sym.st_name == 0 || sym.st_name >= tables.strsz) return false;
  const char* name = tables.strtab + sym.st_name;
  const size_t max_len = tables.strsz - sym.st_name;
  const size_t sym_len = strlen(symbol);
  if (max_len <= sym_len || memchr(name, '\0', max_len) == nullptr) {
    return false;
  }
  return strncmp(name, symbol, sym_len) == 0 &&
         (name[sym_len] == '\0' || name[sym_len] == '@');
}

void pushUniqueSlot(const ImageInfo& image, uintptr_t r_offset,
                    std::vector<uintptr_t>& slots) {
  const uintptr_t slot_addr = image.load_bias + r_offset;
  if (!addrInWritableLoad(image, slot_addr)) return;
  if (std::find(slots.begin(), slots.end(), slot_addr) == slots.end()) {
    slots.push_back(slot_addr);
  }
}

void collectFromAndroidPacked(const ImageInfo& image,
                              const std::vector<VmaEntry>& maps,
                              const DynamicTables& tables,
                              uintptr_t packed_addr, size_t packed_size,
                              bool is_rela, const char* symbol,
                              std::vector<uintptr_t>& slots) {
  if (packed_addr == 0 || packed_size < 4 ||
      !rangeReadable(maps, packed_addr, packed_size)) {
    return;
  }
  const auto* bytes = reinterpret_cast<const uint8_t*>(packed_addr);
  if (memcmp(bytes, "APS2", 4) != 0) return;

  Sleb128Reader reader(bytes + 4, packed_size - 4);
  int64_t num_relocs = 0;
  int64_t raw_initial_offset = 0;
  constexpr int64_t kMaxPackedRelocs = 16 * 1024 * 1024;
  if (!reader.read(&num_relocs) || num_relocs <= 0 ||
      num_relocs > kMaxPackedRelocs) {
    return;
  }
  if (!reader.read(&raw_initial_offset)) return;
  uint64_t r_offset = static_cast<uint64_t>(raw_initial_offset);

  uint64_t r_addend = 0;
  int64_t remaining = num_relocs;
  while (remaining > 0) {
    int64_t group_size = 0;
    int64_t group_flags_signed = 0;
    if (!reader.read(&group_size) || group_size <= 0 || group_size > remaining)
      return;
    if (!reader.read(&group_flags_signed) || group_flags_signed < 0) return;
    const uint64_t group_flags = static_cast<uint64_t>(group_flags_signed);
    if ((group_flags & ~kKnownGroupFlags) != 0) return;

    const bool grouped_offset =
        (group_flags & kRelocationGroupedByOffsetDeltaFlag) != 0;
    const bool grouped_info = (group_flags & kRelocationGroupedByInfoFlag) != 0;
    const bool has_addend = (group_flags & kRelocationGroupHasAddendFlag) != 0;
    const bool grouped_addend =
        (group_flags & kRelocationGroupedByAddendFlag) != 0;
    if ((!is_rela && (has_addend || grouped_addend)) ||
        (grouped_addend && !has_addend)) {
      return;
    }

    int64_t group_offset_delta = 0;
    int64_t group_r_info = 0;

    if (grouped_offset && !reader.read(&group_offset_delta)) return;
    if (grouped_info && !reader.read(&group_r_info)) return;
    if (grouped_addend) {
      int64_t group_addend_delta = 0;
      if (!reader.read(&group_addend_delta)) return;
      r_addend += static_cast<uint64_t>(group_addend_delta);
    }

    for (int64_t i = 0; i < group_size; ++i) {
      int64_t offset_delta = group_offset_delta;
      int64_t r_info = group_r_info;

      if (!grouped_offset && !reader.read(&offset_delta)) return;
      r_offset += static_cast<uint64_t>(offset_delta);
      if (!grouped_info && !reader.read(&r_info)) return;
      if (has_addend && !grouped_addend) {
        int64_t addend_delta = 0;
        if (!reader.read(&addend_delta)) return;
        r_addend += static_cast<uint64_t>(addend_delta);
      }
      if (!has_addend) r_addend = 0;

      const uint64_t info_u64 = static_cast<uint64_t>(r_info);
      const uint32_t type = ELF64_R_TYPE(info_u64);
      const uint32_t sym = ELF64_R_SYM(info_u64);
      const int64_t effective_addend = static_cast<int64_t>(r_addend);
      if (inLoadVaddr(image, static_cast<uintptr_t>(r_offset)) &&
          relocMatchesSymbol(tables, type, sym, effective_addend, false,
                             symbol)) {
        pushUniqueSlot(image, static_cast<uintptr_t>(r_offset), slots);
      }
    }
    remaining -= group_size;
  }
}

void collectGotSlots(const ImageInfo& image, const std::vector<VmaEntry>& maps,
                     const DynamicTables& tables, const char* symbol,
                     std::vector<uintptr_t>& slots) {
  auto scanRela = [&](uintptr_t addr, size_t size, bool from_jmprel) {
    if (addr == 0 || size == 0 || addr % alignof(Elf64_Rela) != 0 ||
        !rangeReadable(maps, addr, size)) {
      return;
    }
    const auto* rela = reinterpret_cast<const Elf64_Rela*>(addr);
    const size_t count = size / sizeof(Elf64_Rela);
    for (size_t i = 0; i < count; ++i) {
      const uint32_t type = ELF64_R_TYPE(rela[i].r_info);
      const uint32_t sym = ELF64_R_SYM(rela[i].r_info);
      if (!relocMatchesSymbol(tables, type, sym, rela[i].r_addend, from_jmprel,
                              symbol)) {
        continue;
      }
      pushUniqueSlot(image, static_cast<uintptr_t>(rela[i].r_offset), slots);
    }
  };
  auto scanRel = [&](uintptr_t addr, size_t size, bool from_jmprel) {
    if (addr == 0 || size == 0 || addr % alignof(Elf64_Rel) != 0 ||
        !rangeReadable(maps, addr, size)) {
      return;
    }
    const auto* rel = reinterpret_cast<const Elf64_Rel*>(addr);
    const size_t count = size / sizeof(Elf64_Rel);
    for (size_t i = 0; i < count; ++i) {
      const uint32_t type = ELF64_R_TYPE(rel[i].r_info);
      const uint32_t sym = ELF64_R_SYM(rel[i].r_info);
      if (!relocMatchesSymbol(tables, type, sym, 0, from_jmprel, symbol)) {
        continue;
      }
      pushUniqueSlot(image, static_cast<uintptr_t>(rel[i].r_offset), slots);
    }
  };

  if (tables.pltrel_type == DT_RELA ||
      (tables.pltrel_type == 0 && sizeof(void*) == 8)) {
    scanRela(tables.jmprel, tables.pltrelsz, true);
  } else if (tables.pltrel_type == DT_REL || tables.pltrel_type == 0) {
    scanRel(tables.jmprel, tables.pltrelsz, true);
  }
  scanRela(tables.rela, tables.relasz, false);
  scanRel(tables.rel, tables.relsz, false);
  collectFromAndroidPacked(image, maps, tables, tables.android_rela,
                           tables.android_relasz, true, symbol, slots);
  collectFromAndroidPacked(image, maps, tables, tables.android_rel,
                           tables.android_relsz, false, symbol, slots);
}

struct Entry {
  std::vector<uintptr_t> slots;
  void* original = nullptr;
  void* replacement = nullptr;
};

}  // namespace

struct ur_plthook {
  ImageInfo image;
  DynamicTables tables;
  bool valid = false;
  std::mutex mutex;
  std::map<std::string, Entry> entries;
};

extern "C" {

ur_status_t ur_plthook_create_from_base(uintptr_t base, ur_plthook_t** out) {
  if (!out) return UR_STATUS_INVALID_ARG;
  *out = nullptr;
  if (base == 0) return UR_STATUS_INVALID_ARG;

  auto* hook = new (std::nothrow) ur_plthook_t;
  if (!hook) return UR_STATUS_ERROR;

  hook->image.header = base;
  dl_iterate_phdr(matchByBase, &hook->image);
  const std::vector<VmaEntry> maps = parseSelfMaps();
  if (!hook->image.found ||
      !parseDynamicTables(hook->image, maps, &hook->tables)) {
    delete hook;
    return UR_STATUS_ERROR;
  }
  hook->valid = true;
  *out = hook;
  return UR_STATUS_OK;
}

ur_status_t ur_plthook_create_from_path(const char* so_path,
                                        ur_plthook_t** out) {
  (void)so_path;
  if (out) *out = nullptr;
  return UR_STATUS_ERROR;
}

extern "C" void znn_ur_plthook_destroy_no_restore(ur_plthook_t* hook) {
  if (!hook) return;
  {
    std::lock_guard<std::mutex> lock(hook->mutex);
    hook->entries.clear();
  }
  delete hook;
}

void ur_plthook_destroy(ur_plthook_t* hook) {
  if (!hook) return;
  ImageInfo live_probe{};
  live_probe.header = hook->image.header;
  dl_iterate_phdr(matchByBase, &live_probe);
  {
    std::lock_guard<std::mutex> lock(hook->mutex);
    if (!hook->entries.empty()) {
      if (live_probe.found && live_probe.load_bias == hook->image.load_bias) {
        for (const auto& item : hook->entries) {
          if (znn::hook::plt_direct::allSlotsEqual(item.second.slots,
                                                   item.second.replacement)) {
            (void)znn::process::patchGotSlots(
                item.second.slots.data(), item.second.slots.size(),
                item.second.original, true, item.second.replacement, true,
                nullptr);
          }
        }
      }
      hook->entries.clear();
    }
  }
  delete hook;
}

int ur_plthook_is_valid(const ur_plthook_t* hook) {
  return hook && hook->valid ? 1 : 0;
}

ur_status_t ur_plthook_hook_symbol(ur_plthook_t* hook, const char* symbol,
                                   void* replacement, void** original_out) {
  if (!hook || !hook->valid || !symbol || !replacement) {
    return UR_STATUS_INVALID_ARG;
  }
  std::lock_guard<std::mutex> lock(hook->mutex);
  void* const prior_out =
      original_out ? __atomic_load_n(original_out, __ATOMIC_ACQUIRE) : nullptr;

  const auto existing = hook->entries.find(symbol);
  if (existing != hook->entries.end()) {
    void* prev = existing->second.replacement;
    if (original_out) {
      __atomic_store_n(original_out, prev, __ATOMIC_RELEASE);
    }
    if (!znn::process::patchGotSlots(existing->second.slots.data(),
                                     existing->second.slots.size(), replacement,
                                     true, prev, true, nullptr)) {
      if (original_out) {
        __atomic_store_n(original_out, prior_out, __ATOMIC_RELEASE);
      }
      return UR_STATUS_ERROR;
    }
    existing->second.replacement = replacement;
    return UR_STATUS_OK;
  }

  const auto proc_maps = znn::process::parseMaps("self");
  std::vector<VmaEntry> maps;
  maps.reserve(proc_maps.size());
  for (const auto& m : proc_maps) {
    if (m.end <= m.start) continue;
    maps.push_back(
        VmaEntry{m.start, m.end, static_cast<int>(m.perms), m.is_private});
  }

  std::vector<uintptr_t> slots;
  collectGotSlots(hook->image, maps, hook->tables, symbol, slots);
  if (slots.empty()) return UR_STATUS_ERROR;

  std::vector<void*> saved(slots.size(), nullptr);
  for (size_t i = 0; i < slots.size(); ++i) {
    if (!znn::hook::elfscan::isReadableDataSlotInMaps(proc_maps, slots[i],
                                                      nullptr, true)) {
      return UR_STATUS_ERROR;
    }
    saved[i] =
        __atomic_load_n(reinterpret_cast<void**>(slots[i]), __ATOMIC_ACQUIRE);
  }

  void* const first_orig = saved[0];
  if (!first_orig) return UR_STATUS_ERROR;
  for (void* orig : saved) {
    if (orig != first_orig) return UR_STATUS_ERROR;
  }

  if (original_out) {
    __atomic_store_n(original_out, first_orig, __ATOMIC_RELEASE);
  }

  if (!znn::process::patchGotSlots(slots.data(), slots.size(), replacement,
                                   true, first_orig, true, nullptr)) {
    if (original_out) {
      __atomic_store_n(original_out, prior_out, __ATOMIC_RELEASE);
    }
    return UR_STATUS_ERROR;
  }

  hook->entries.emplace(symbol,
                        Entry{std::move(slots), first_orig, replacement});
  return UR_STATUS_OK;
}

ur_status_t ur_plthook_unhook_symbol(ur_plthook_t* hook, const char* symbol) {
  if (!hook || !hook->valid || !symbol) return UR_STATUS_INVALID_ARG;
  ImageInfo live_probe{};
  live_probe.header = hook->image.header;
  dl_iterate_phdr(matchByBase, &live_probe);

  std::lock_guard<std::mutex> lock(hook->mutex);
  const auto it = hook->entries.find(symbol);
  if (it == hook->entries.end()) return UR_STATUS_ERROR;

  if (!live_probe.found || live_probe.load_bias != hook->image.load_bias) {
    hook->entries.erase(it);
    return UR_STATUS_OK;
  }

  if (!znn::hook::plt_direct::allSlotsEqual(it->second.slots,
                                            it->second.replacement)) {
    if (znn::hook::plt_direct::anySlotEquals(it->second.slots,
                                             it->second.replacement)) {
      return UR_STATUS_ERROR;
    }
    hook->entries.erase(it);
    return UR_STATUS_OK;
  }

  if (!znn::process::patchGotSlots(
          it->second.slots.data(), it->second.slots.size(), it->second.original,
          true, it->second.replacement, true, nullptr)) {
    return UR_STATUS_ERROR;
  }
  hook->entries.erase(it);
  return UR_STATUS_OK;
}

}  // extern "C"
