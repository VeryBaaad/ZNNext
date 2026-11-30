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

#include <mutex>
#include <vector>

#include "process/internal.h"
#include "process/self.h"

namespace znn::process {

bool makeCodePagesWritable(uintptr_t code_addr, size_t span, int orig_prot,
                           bool keep_exec) {
  if (const auto* host = detail::activeHostServices()) {
    return host->make_code_pages_writable(code_addr, span, orig_prot,
                                          keep_exec);
  }
  uintptr_t begin = 0;
  size_t len = 0;
  if (!computePageRange(code_addr, span, &begin, &len)) {
    return false;
  }

  int prot = orig_prot | PROT_READ | PROT_WRITE;
  if (keep_exec) {
    prot |= PROT_EXEC;
  } else {
    prot &= ~PROT_EXEC;
  }
#if defined(__aarch64__)
  prot &= ~PROT_BTI;
#endif

  const uintptr_t ps = detail::validPageSize();
  if (ps == 0) {
    std::lock_guard<std::mutex> lk(detail::g_bti_mutex);
    detail::ProtEpochWriterGuard epoch_guard;
    return mprotect(reinterpret_cast<void*>(begin), len, prot) == 0;
  }

  bool has_file_backed = false;
  bool has_exec_anon = false;
  int anon_execmem_state = -1;
#if defined(__aarch64__)
  const uintptr_t entry_page = code_addr & ~(ps - 1);
  std::vector<bool> probed_bti;
#endif
  std::vector<MapEntry> maps;
  std::unique_lock<std::mutex> lk(detail::g_bti_mutex, std::defer_lock);

  const bool synced =
      detail::syncMapsWithEpoch(lk, &maps, [&](const std::vector<MapEntry>& m) {
        has_file_backed = false;
        has_exec_anon = false;
#if defined(__aarch64__)
        probed_bti.clear();
        const bool need_bti_probe =
            detail::cpuSupportsArm64Bti() && (orig_prot & PROT_BTI) == 0;
#endif
        for (uintptr_t page = begin; page < begin + len; page += ps) {
          const MapEntry* pm =
              detail::findMapCovering(m, page, static_cast<size_t>(ps));
          if (!pm) return false;
          if (!keep_exec) {
            if (pm->inode != 0) {
              has_file_backed = true;
            } else if ((pm->perms & PROT_EXEC) != 0) {
              has_exec_anon = true;
            }
          }
#if defined(__aarch64__)
          if (need_bti_probe) {
            probed_bti.push_back(detail::mappingHasArm64Bti(page));
          }
#endif
        }
        if (!keep_exec && !has_file_backed && has_exec_anon &&
            anon_execmem_state < 0) {
          anon_execmem_state = probeAnonymousExecmem() ? 1 : 0;
        }
        return true;
      });
  if (!synced) return false;

  if (!keep_exec) {
    if (has_file_backed) {
      prot |= PROT_EXEC;
    } else if (has_exec_anon && anon_execmem_state == 0) {
      prot |= PROT_EXEC;
    }
  }

#if defined(__aarch64__)
  bool recorded_entry_before_mprotect = false;
  uint32_t w0 = 0;
  bool have_w0 = false;
  if ((code_addr & 3u) == 0 && span >= sizeof(uint32_t)) {
    const MapEntry* entry_map =
        detail::findMapCovering(maps, code_addr, sizeof(uint32_t));
    if (entry_map && (entry_map->perms & PROT_READ) != 0) {
      memcpy(&w0, reinterpret_cast<const void*>(code_addr), sizeof(w0));
      have_w0 = true;
    }
  }
#endif

  std::vector<uintptr_t> tracked_pages;
  size_t page_idx = 0;
  for (uintptr_t page = begin; page < begin + len; page += ps, ++page_idx) {
    const MapEntry* page_map =
        detail::findMapCovering(maps, page, static_cast<size_t>(ps));
    detail::CodePageState& st = detail::g_bti_pages[page];
    if (page_map) {
      const uint64_t page_offset = detail::pageBaseOffset(*page_map, page);
      if (st.active_writers == 0 &&
          detail::btiIdentityChanged(st, page_map->dev, page_map->inode,
                                     page_offset)) {
        st = detail::CodePageState{};
      }
#if defined(__aarch64__)
      if (page_map->inode == 0 && st.active_writers == 0 &&
          (page_map->perms & PROT_EXEC) == 0) {
        st.had_bti = false;
        st.bti_probed = false;
        st.orig_entry_kinds.clear();
        st.orig_entry_words.clear();
        st.non_bti_targets.clear();
      }
#endif
      if (st.active_writers == 0) {
        st.dev = page_map->dev;
        st.inode = page_map->inode;
        st.offset = page_offset;
        st.has_identity = (page_map->inode != 0);
      }
    }
    if (st.active_writers == 0) {
      int base = page_map ? static_cast<int>(page_map->perms)
                          : (orig_prot & ~PROT_WRITE);
      if ((orig_prot & PROT_WRITE) == 0 && (base & PROT_EXEC) != 0) {
        base &= ~PROT_WRITE;
      }
      st.base_prot = base;
      st.has_base_prot = true;
    }
    ++st.active_writers;
    tracked_pages.push_back(page);
#if defined(__aarch64__)
    if ((orig_prot & PROT_BTI) != 0) {
      st.had_bti = true;
      st.bti_probed = true;
    } else if (page_idx < probed_bti.size() &&
               (st.active_writers == 1 || probed_bti[page_idx]) &&
               !st.bti_probed) {
      st.bti_probed = true;
      if (probed_bti[page_idx]) st.had_bti = true;
    }
    if (have_w0 && page == entry_page) {
      if (st.orig_entry_kinds.find(code_addr) == st.orig_entry_kinds.end()) {
        st.orig_entry_kinds[code_addr] = detail::classifyArm64BtiLandingPad(w0);
        st.orig_entry_words[code_addr] = w0;
      }
      recorded_entry_before_mprotect = true;
    }
#endif
  }

  int mprot_rc = 0;
  {
    detail::ProtEpochWriterGuard epoch_guard;
    mprot_rc = mprotect(reinterpret_cast<void*>(begin), len, prot);
  }
  if (mprot_rc != 0) {
    for (uintptr_t page : tracked_pages) {
      auto it = detail::g_bti_pages.find(page);
      if (it == detail::g_bti_pages.end()) continue;
      if (it->second.active_writers > 0) {
        --it->second.active_writers;
      }
      if (it->second.active_writers == 0) {
        if (it->second.has_base_prot) {
          int restore_prot = it->second.base_prot;
#if defined(__aarch64__)
          restore_prot &= ~PROT_BTI;
          if (detail::cpuSupportsArm64Bti() && it->second.had_bti &&
              (restore_prot & PROT_EXEC) != 0 &&
              it->second.non_bti_targets.empty()) {
            restore_prot |= PROT_BTI;
          }
#endif
          int rb_rc = 0;
          {
            detail::ProtEpochWriterGuard epoch_guard;
            rb_rc = mprotect(reinterpret_cast<void*>(page),
                             static_cast<size_t>(ps), restore_prot);
          }
#if defined(__aarch64__)
          if (rb_rc != 0 && (restore_prot & PROT_BTI) != 0) {
            detail::ProtEpochWriterGuard epoch_guard;
            if (mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(ps),
                         restore_prot & ~PROT_BTI) == 0) {
              it->second.had_bti = false;
              it->second.bti_probed = true;
            }
          }
#else
          (void)rb_rc;
#endif
        }
        it->second.has_base_prot = false;
        it->second.base_prot = 0;
#if defined(__aarch64__)
        if (it->second.non_bti_targets.empty() &&
            it->second.orig_entry_kinds.empty() &&
            (!it->second.has_identity && !it->second.had_bti)) {
          detail::g_bti_pages.erase(it);
        }
#else
        detail::g_bti_pages.erase(it);
#endif
      }
    }
    return false;
  }

#if defined(__aarch64__)
  if (!recorded_entry_before_mprotect && (code_addr & 3u) == 0 &&
      span >= sizeof(uint32_t)) {
    uint32_t post_w0 = 0;
    memcpy(&post_w0, reinterpret_cast<const void*>(code_addr), sizeof(post_w0));
    detail::CodePageState& st = detail::g_bti_pages[entry_page];
    if (st.orig_entry_kinds.find(code_addr) == st.orig_entry_kinds.end()) {
      st.orig_entry_kinds[code_addr] =
          detail::classifyArm64BtiLandingPad(post_w0);
      st.orig_entry_words[code_addr] = post_w0;
    }
  }
#endif
  return true;
}

}  // namespace znn::process
