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

#include <sys/mman.h>

#include <mutex>
#include <string>
#include <vector>

#include "process/internal.h"
#include "process/self.h"
#include "process/syscall.h"

namespace znn::process {
namespace {

constexpr int kMaxXomPromotionRetries = 4;

#if defined(__aarch64__)
bool tryResolveSpanBtiLocked(const std::vector<MapEntry>& maps, uintptr_t addr,
                             size_t len, bool* out_preserve) {
  if (!detail::cpuSupportsArm64Bti()) {
    *out_preserve = false;
    return true;
  }
  const uintptr_t ps = detail::validPageSize();
  uintptr_t begin = 0;
  size_t span = 0;
  if (ps == 0 || !computePageRange(addr, len, &begin, &span)) {
    return false;
  }
  bool all_preserve = true;
  for (uintptr_t page = begin; page < begin + span; page += ps) {
    const MapEntry* pm =
        detail::findMapCovering(maps, page, static_cast<size_t>(ps));
    if (!pm) return false;
    const auto it = detail::g_bti_pages.find(page);
    if (it == detail::g_bti_pages.end()) return false;
    const uint64_t poff = detail::pageBaseOffset(*pm, page);
    if (detail::btiIdentityChanged(it->second, pm->dev, pm->inode, poff)) {
      return false;
    }
    if (!it->second.bti_probed && it->second.active_writers == 0) {
      return false;
    }
    if (!(it->second.had_bti && it->second.non_bti_targets.empty())) {
      all_preserve = false;
    }
  }
  *out_preserve = all_preserve;
  return true;
}
#endif

}  // namespace

bool findMemoryProtection(uintptr_t addr, size_t len, int* out_prot,
                          bool* out_exec, bool require_uniform) {
  if (const auto* host = detail::activeHostServices()) {
    return host->find_memory_protection(addr, len, out_prot, out_exec,
                                        require_uniform);
  }
  if (addr == 0 || len == 0) return false;
  uintptr_t end_addr = 0;
  if (__builtin_add_overflow(addr, len, &end_addr)) return false;

  const uintptr_t ps = detail::validPageSize();

  for (int xom_retry = 0; xom_retry <= kMaxXomPromotionRetries; ++xom_retry) {
    std::vector<MapEntry> maps;
    std::unique_lock<std::mutex> lk(detail::g_bti_mutex, std::defer_lock);
    if (!detail::syncMapsWithEpoch(lk, &maps)) return false;

    uintptr_t cursor = addr;
    int combined_prot = 0;
    dev_t first_dev = 0;
    uint64_t first_inode = 0;
#if defined(__aarch64__)
    uint64_t first_vma_offset = 0;
#endif
    std::string first_path;
    bool first = true;
    bool all_exec = true;
    bool retry_after_xom = false;

    for (const auto& m : maps) {
      if (m.end <= cursor) continue;
      if (m.start > cursor) return false;
      if (!m.is_private) return false;
      if (!first) {
        if (m.dev != first_dev || m.inode != first_inode ||
            (first_inode == 0 && m.path != first_path)) {
          return false;
        }
      }
      int eff_perms = static_cast<int>(m.perms);
      const uintptr_t seg_end = m.end < end_addr ? m.end : end_addr;
      if (ps > 0) {
        const uintptr_t first_p = cursor & ~(ps - 1);
        const uintptr_t last_p = (seg_end - 1) & ~(ps - 1);
        bool have_eff = false;
        for (uintptr_t p = first_p;; p += ps) {
          int page_perms = static_cast<int>(m.perms);
          const auto it = detail::g_bti_pages.find(p);
          if (it != detail::g_bti_pages.end() &&
              it->second.active_writers > 0 && it->second.has_base_prot &&
              !detail::btiIdentityChanged(it->second, m.dev, m.inode,
                                          detail::pageBaseOffset(m, p))) {
            page_perms = it->second.base_prot;
          }
          if (!have_eff) {
            eff_perms = page_perms;
            have_eff = true;
          } else {
            if (require_uniform && page_perms != eff_perms) return false;
            eff_perms &= page_perms;
          }
          if (p == last_p) break;
        }
      }
      if ((eff_perms & PROT_READ) == 0) {
#if defined(__aarch64__)
        if (!first && require_uniform &&
            (eff_perms | PROT_READ) != combined_prot) {
          return false;
        }
        if (out_exec != nullptr && (eff_perms & PROT_EXEC) != 0 &&
            xom_retry < kMaxXomPromotionRetries) {
          const MapEntry m_copy = m;
          const uintptr_t seg_cursor = cursor;
          const size_t seg_len = static_cast<size_t>(seg_end - cursor);
          lk.unlock();
          if (!detail::promoteXomPageReadable(maps, m_copy, seg_cursor,
                                              seg_len)) {
            return false;
          }
          retry_after_xom = true;
          break;
        }
#endif
        return false;
      }

      if (first) {
        combined_prot = eff_perms;
        first_dev = m.dev;
        first_inode = m.inode;
#if defined(__aarch64__)
        first_vma_offset = m.offset;
#endif
        first_path = m.path;
        first = false;
      } else {
        if (require_uniform && eff_perms != combined_prot) {
          return false;
        }
        combined_prot &= eff_perms;
      }
      if ((eff_perms & PROT_EXEC) == 0) all_exec = false;

      if (m.end >= end_addr) {
#if defined(__aarch64__)
        if ((combined_prot & PROT_EXEC) != 0) {
          bool preserve_bti = false;
          if (!tryResolveSpanBtiLocked(maps, addr, len, &preserve_bti)) {
            lk.unlock();
            preserve_bti = detail::spanShouldPreserveBti(
                maps, addr, len, first_dev, first_inode, first_vma_offset);
          }
          if (preserve_bti) combined_prot |= PROT_BTI;
        }
#endif
        if (out_prot) *out_prot = combined_prot;
        if (out_exec) *out_exec = all_exec;
        return true;
      }
      cursor = m.end;
    }
    if (!retry_after_xom) return false;
  }
  return false;
}

size_t queryExecutableSpan(uintptr_t addr, size_t max_len, int* out_prot) {
  if (const auto* host = detail::activeHostServices()) {
    return host->query_executable_span(addr, max_len, out_prot);
  }
  if (addr == 0 || max_len == 0) return 0;

  const uintptr_t ps = detail::validPageSize();

  for (int xom_retry = 0; xom_retry <= kMaxXomPromotionRetries; ++xom_retry) {
    std::vector<MapEntry> maps;
    std::unique_lock<std::mutex> lk(detail::g_bti_mutex, std::defer_lock);
    if (!detail::syncMapsWithEpoch(lk, &maps)) return 0;

    uintptr_t cursor = addr;
    size_t remaining = max_len;
    int first_prot = 0;
    dev_t first_dev = 0;
    uint64_t first_inode = 0;
#if defined(__aarch64__)
    uint64_t first_vma_offset = 0;
#endif
    std::string first_path;
    bool first = true;
    bool retry_after_xom = false;

    for (const auto& m : maps) {
      if (m.end <= cursor) continue;
      if (m.start > cursor) break;
      if (!m.is_private) break;
      const uintptr_t avail = m.end - cursor;
      const size_t step =
          avail >= remaining ? remaining : static_cast<size_t>(avail);
      int eff_perms = static_cast<int>(m.perms);
      size_t uniform_step = step;
      if (ps > 0) {
        const uintptr_t first_p = cursor & ~(ps - 1);
        const uintptr_t last_p = (cursor + step - 1) & ~(ps - 1);
        bool have_eff = false;
        for (uintptr_t p = first_p;; p += ps) {
          int page_perms = static_cast<int>(m.perms);
          const auto it = detail::g_bti_pages.find(p);
          if (it != detail::g_bti_pages.end() &&
              it->second.active_writers > 0 && it->second.has_base_prot &&
              !detail::btiIdentityChanged(it->second, m.dev, m.inode,
                                          detail::pageBaseOffset(m, p))) {
            page_perms = it->second.base_prot;
          }
          if (!have_eff) {
            eff_perms = page_perms;
            have_eff = true;
          } else if (page_perms != eff_perms) {
            uniform_step = static_cast<size_t>(p - cursor);
            break;
          }
          if (p == last_p) break;
        }
      }
      if ((eff_perms & PROT_EXEC) == 0) break;
      if (!first) {
        if (m.dev != first_dev || m.inode != first_inode ||
            (first_inode == 0 && m.path != first_path)) {
          break;
        }
      }
      if ((eff_perms & PROT_READ) == 0) {
#if defined(__aarch64__)
        if (!first && (eff_perms | PROT_READ) != first_prot) {
          break;
        }
        if (xom_retry < kMaxXomPromotionRetries) {
          const MapEntry m_copy = m;
          const uintptr_t seg_cursor = cursor;
          const size_t seg_len = uniform_step;
          lk.unlock();
          if (detail::promoteXomPageReadable(maps, m_copy, seg_cursor,
                                             seg_len)) {
            retry_after_xom = true;
            break;
          }
        }
#endif
        break;
      }
      if (first) {
        first_prot = eff_perms;
        first_dev = m.dev;
        first_inode = m.inode;
#if defined(__aarch64__)
        first_vma_offset = m.offset;
#endif
        first_path = m.path;
        first = false;
      } else if (eff_perms != first_prot) {
        break;
      }
      if (uniform_step < step) {
        cursor += uniform_step;
        remaining -= uniform_step;
        break;
      }
      if (avail >= remaining) {
        cursor += remaining;
        remaining = 0;
        break;
      }
      remaining -= static_cast<size_t>(avail);
      cursor = m.end;
    }

    if (retry_after_xom) continue;

    const size_t total = max_len - remaining;
    if (total > 0 && out_prot) {
#if defined(__aarch64__)
      bool preserve_bti = false;
      if (!tryResolveSpanBtiLocked(maps, addr, total, &preserve_bti)) {
        lk.unlock();
        preserve_bti = detail::spanShouldPreserveBti(
            maps, addr, total, first_dev, first_inode, first_vma_offset);
      }
      if (preserve_bti) first_prot |= PROT_BTI;
#endif
      *out_prot = first_prot;
    }
    return total;
  }
  return 0;
}

bool probeAnonymousExecmem() {
  const size_t ps = detail::validPageSize();
  const size_t page_bytes = ps > 0 ? ps : 4096u;
  void* p = detail::sysMmapAnon(page_bytes, PROT_READ | PROT_WRITE);
  if (p == MAP_FAILED) return false;
  const bool ok =
      detail::sysMprotect(p, page_bytes, PROT_READ | PROT_EXEC) == 0;
  detail::sysMunmap(p, page_bytes);
  return ok;
}

bool probeAnonymousRwx() {
  const size_t ps = detail::validPageSize();
  const size_t page_bytes = ps > 0 ? ps : 4096u;
  void* p = detail::sysMmapAnon(page_bytes, PROT_READ | PROT_WRITE | PROT_EXEC);
  if (p != MAP_FAILED) {
    detail::sysMunmap(p, page_bytes);
    return true;
  }
  p = detail::sysMmapAnon(page_bytes, PROT_READ | PROT_WRITE);
  if (p == MAP_FAILED) return false;
  const bool ok = detail::sysMprotect(p, page_bytes,
                                      PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
  detail::sysMunmap(p, page_bytes);
  return ok;
}

}  // namespace znn::process
