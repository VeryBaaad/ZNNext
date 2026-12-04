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
#include <unistd.h>

#include <algorithm>

#include "hook/plt_elf_scan.h"

namespace znn::hook::elfscan {
namespace {

int checkLiveImageCallback(struct dl_phdr_info* info, size_t, void* data) {
  auto* ctx = static_cast<LiveImageCheck*>(data);
  if (!info->dlpi_phdr) return 0;
  if (ctx->load_bias != 0 &&
      static_cast<uintptr_t>(info->dlpi_addr) != ctx->load_bias) {
    return 0;
  }
  const long raw_ps = sysconf(_SC_PAGESIZE);
  const uintptr_t page_mask = (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
                                  ? (static_cast<uintptr_t>(raw_ps) - 1)
                                  : static_cast<uintptr_t>(4095);
  uintptr_t header = 0;
  uintptr_t fallback = 0;
  uintptr_t min_vma = UINTPTR_MAX;
  uintptr_t max_vma = 0;
  bool have_fallback = false;
  for (int i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & ph = info->dlpi_phdr[i];
    if (ph.p_type != PT_LOAD) continue;
    const uintptr_t start = static_cast<uintptr_t>(info->dlpi_addr) +
                            static_cast<uintptr_t>(ph.p_vaddr);
    uintptr_t seg_end = 0;
    if (!__builtin_add_overflow(start, static_cast<uintptr_t>(ph.p_memsz),
                                &seg_end)) {
      const uintptr_t aligned_start = start & ~page_mask;
      uintptr_t padded_end = seg_end;
      if (!__builtin_add_overflow(seg_end, page_mask, &padded_end)) {
        padded_end &= ~page_mask;
      }
      if (aligned_start < min_vma) min_vma = aligned_start;
      if (padded_end > max_vma) max_vma = padded_end;
    }
    if (!have_fallback) {
      fallback = start;
      have_fallback = true;
    }
    if (ph.p_offset == 0 && header == 0) {
      header = start;
    }
  }
  if (header == 0) header = fallback;
  if (header == ctx->base) {
    ctx->actual_bias = static_cast<uintptr_t>(info->dlpi_addr);
    if (min_vma < max_vma) {
      ctx->vma_start = min_vma;
      ctx->vma_end = max_vma;
    }
    ctx->phdrs.assign(info->dlpi_phdr, info->dlpi_phdr + info->dlpi_phnum);
    ctx->alive = true;
    return 1;
  }
  return 0;
}

}  // namespace

bool deriveFileOffsetFromLoad(uintptr_t backing_start, uintptr_t backing_end,
                              uint64_t backing_offset, uintptr_t load_bias,
                              const ElfW(Phdr) & phdr,
                              uint64_t* out_file_offset) {
  if (phdr.p_type != PT_LOAD || phdr.p_filesz == 0 || !out_file_offset) {
    return false;
  }
  const uintptr_t seg_start = load_bias + static_cast<uintptr_t>(phdr.p_vaddr);
  uintptr_t seg_file_end = 0;
  if (__builtin_add_overflow(seg_start, static_cast<uintptr_t>(phdr.p_filesz),
                             &seg_file_end)) {
    return false;
  }
  if (backing_start >= seg_file_end || backing_end <= seg_start) {
    return false;
  }
  const uint64_t p_off = static_cast<uint64_t>(phdr.p_offset);
  if (backing_start >= seg_start) {
    const uint64_t seg_delta = static_cast<uint64_t>(backing_start - seg_start);
    uint64_t total_delta = 0;
    if (__builtin_add_overflow(p_off, seg_delta, &total_delta) ||
        backing_offset < total_delta) {
      return false;
    }
    *out_file_offset = backing_offset - total_delta;
    return true;
  }
  const uint64_t head_delta = static_cast<uint64_t>(seg_start - backing_start);
  uint64_t seg_file_off = 0;
  if (__builtin_add_overflow(backing_offset, head_delta, &seg_file_off) ||
      seg_file_off < p_off) {
    return false;
  }
  *out_file_offset = seg_file_off - p_off;
  return true;
}

bool deriveElfFileOffsetForMapping(const std::vector<ElfW(Phdr)>& phdrs,
                                   uintptr_t load_bias, uintptr_t header,
                                   const process::MapEntry& backing,
                                   bool is_header_mapping,
                                   uint64_t* out_file_offset) {
  if (!out_file_offset) return false;
  if (is_header_mapping && header >= backing.start && header < backing.end) {
    for (const ElfW(Phdr) & ph : phdrs) {
      if (ph.p_type != PT_LOAD || ph.p_filesz == 0) continue;
      const uintptr_t seg_start =
          load_bias + static_cast<uintptr_t>(ph.p_vaddr);
      uintptr_t seg_file_end = 0;
      if (__builtin_add_overflow(seg_start, static_cast<uintptr_t>(ph.p_filesz),
                                 &seg_file_end)) {
        continue;
      }
      if (header >= seg_start && header < seg_file_end) {
        const uint64_t header_file_off =
            backing.offset + static_cast<uint64_t>(header - backing.start);
        const uint64_t rel_in_seg = static_cast<uint64_t>(header - seg_start) +
                                    static_cast<uint64_t>(ph.p_offset);
        if (header_file_off >= rel_in_seg) {
          *out_file_offset = header_file_off - rel_in_seg;
          return true;
        }
      }
    }
    *out_file_offset =
        backing.offset + static_cast<uint64_t>(header - backing.start);
    return true;
  }
  for (const ElfW(Phdr) & ph : phdrs) {
    if (deriveFileOffsetFromLoad(backing.start, backing.end, backing.offset,
                                 load_bias, ph, out_file_offset)) {
      return true;
    }
  }
  return false;
}

bool isImageStillLive(uintptr_t base, uintptr_t load_bias, dev_t expected_dev,
                      uint64_t expected_inode, uint64_t expected_file_offset) {
  if (base == 0) return false;
  LiveImageCheck ctx{};
  ctx.base = base;
  ctx.load_bias = load_bias;
  dl_iterate_phdr(checkLiveImageCallback, &ctx);
  if (!ctx.alive) return false;
  const auto maps = process::parseMaps("self");
  for (const auto& m : maps) {
    if (base < m.start || base >= m.end) continue;
    if (!m.is_private || (m.perms & PROT_READ) == 0) return false;
    if (m.end - base < sizeof(ElfW(Ehdr))) return false;
    if (expected_inode == 0) {
      if (m.inode != 0) return false;
    } else if (m.inode != 0) {
      if (m.dev != expected_dev || m.inode != expected_inode) return false;
      if (expected_file_offset != UINT64_MAX) {
        uint64_t cur_offset = 0;
        if (!deriveElfFileOffsetForMapping(ctx.phdrs, ctx.actual_bias, base, m,
                                           true, &cur_offset) ||
            cur_offset != expected_file_offset) {
          return false;
        }
      }
    } else {
      bool matched_backing = false;
      for (const auto& bm : maps) {
        if (bm.inode == 0 || bm.dev != expected_dev ||
            bm.inode != expected_inode) {
          continue;
        }
        if (ctx.vma_end <= ctx.vma_start || bm.start < ctx.vma_start ||
            bm.end > ctx.vma_end) {
          continue;
        }
        if (expected_file_offset == UINT64_MAX) {
          matched_backing = true;
          break;
        }
        uint64_t derived_offset = 0;
        if (deriveElfFileOffsetForMapping(ctx.phdrs, ctx.actual_bias, base, bm,
                                          false, &derived_offset)) {
          if (derived_offset == expected_file_offset) {
            matched_backing = true;
            break;
          }
        } else if (bm.perms == 0 && bm.offset == expected_file_offset) {
          matched_backing = true;
          break;
        }
      }
      if (!matched_backing) return false;
    }
    return memcmp(reinterpret_cast<const void*>(base), ELFMAG, SELFMAG) == 0;
  }
  return false;
}

bool isAnonymousTransitionMap(dev_t dev, uint64_t inode,
                              const std::string& path) {
  if (dev != 0 || inode != 0) return false;
  return path.empty() || path == "[anon]" || path.rfind("[anon:", 0) == 0;
}

bool findProtInMaps(const std::vector<process::MapEntry>& maps, uintptr_t addr,
                    size_t len, int* out_prot, bool* out_exec,
                    bool require_uniform, bool allow_anon_transition) {
  if (addr == 0 || len == 0 || maps.empty()) return false;
  uintptr_t end_addr = 0;
  if (__builtin_add_overflow(addr, len, &end_addr)) return false;

  auto it = std::upper_bound(maps.begin(), maps.end(), addr,
                             [](uintptr_t target, const process::MapEntry& m) {
                               return target < m.end;
                             });

  uintptr_t cursor = addr;
  int combined_prot = 0;
  dev_t first_dev = 0;
  uint64_t first_inode = 0;
  const std::string* first_path = nullptr;
  bool first = true;
  bool all_exec = true;

  for (; it != maps.end(); ++it) {
    const auto& m = *it;
    if (m.end <= cursor) continue;
    if (m.start > cursor) return false;
    if (!m.is_private || (m.perms & PROT_READ) == 0) return false;
    if (first) {
      combined_prot = static_cast<int>(m.perms);
      first_dev = m.dev;
      first_inode = m.inode;
      first_path = &m.path;
      first = false;
    } else {
      const bool m_is_anon = isAnonymousTransitionMap(m.dev, m.inode, m.path);
      const bool first_is_anon =
          first_path &&
          isAnonymousTransitionMap(first_dev, first_inode, *first_path);
      if (m.dev != first_dev || m.inode != first_inode ||
          (first_inode == 0 && first_path && m.path != *first_path)) {
        if (!allow_anon_transition || (!m_is_anon && !first_is_anon)) {
          return false;
        }
        if (first_is_anon && m.inode != 0) {
          first_dev = m.dev;
          first_inode = m.inode;
          first_path = &m.path;
        }
      }
      if (require_uniform && static_cast<int>(m.perms) != combined_prot) {
        return false;
      }
      combined_prot &= static_cast<int>(m.perms);
    }
    if ((m.perms & PROT_EXEC) == 0) all_exec = false;
    if (m.end >= end_addr) {
      if (out_prot) *out_prot = combined_prot;
      if (out_exec) *out_exec = all_exec;
      return true;
    }
    cursor = m.end;
  }
  return false;
}

bool isCompat16kExecMap(const process::MapEntry& m) {
  if (!m.is_private || m.inode != 0) return false;
  if ((m.perms & PROT_READ) == 0 || (m.perms & PROT_EXEC) == 0) return false;
  return m.path == "[anon:page size compat]" ||
         m.path.rfind("[anon:16k:", 0) == 0;
}

bool isReadableDataSlotInMaps(const std::vector<process::MapEntry>& maps,
                              uintptr_t slot_addr, int* out_prot,
                              bool allow_compat_exec, bool* out_compat_exec,
                              bool* out_anon_vma) {
  if (slot_addr == 0 || slot_addr % alignof(void*) != 0) return false;
  if (out_compat_exec) *out_compat_exec = false;
  if (out_anon_vma) *out_anon_vma = false;
  int prot = 0;
  bool exec = false;
  if (!findProtInMaps(maps, slot_addr, sizeof(void*), &prot, &exec, true)) {
    return false;
  }
  if ((prot & PROT_READ) == 0) return false;
  auto it = std::upper_bound(maps.begin(), maps.end(), slot_addr,
                             [](uintptr_t target, const process::MapEntry& m) {
                               return target < m.end;
                             });
  const process::MapEntry* m = (it != maps.end() && slot_addr >= it->start &&
                                slot_addr + sizeof(void*) <= it->end)
                                   ? &(*it)
                                   : nullptr;
  if (exec) {
    if (!allow_compat_exec || !m || !isCompat16kExecMap(*m)) return false;
    if (out_compat_exec) *out_compat_exec = true;
  }
  if (out_anon_vma && m) {
    *out_anon_vma = (m->inode == 0 || m->path.empty() || m->path[0] == '[');
  }
  if (out_prot) *out_prot = prot;
  return true;
}

bool isReadableDataSlot(uintptr_t slot_addr, int* out_prot,
                        bool allow_compat_exec) {
  if (slot_addr == 0 || slot_addr % alignof(void*) != 0) return false;
  const auto maps = process::parseMaps("self");
  return isReadableDataSlotInMaps(maps, slot_addr, out_prot, allow_compat_exec);
}

}  // namespace znn::hook::elfscan
