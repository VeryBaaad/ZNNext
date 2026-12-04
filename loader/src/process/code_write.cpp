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

#include <map>
#include <mutex>
#include <vector>

#include "hook/prologue_checks.h"
#include "process/internal.h"
#include "process/self.h"
#include "process/syscall.h"

namespace znn::process {
namespace {

bool rangesOverlap(uintptr_t a_start, uintptr_t a_end, uintptr_t b_start,
                   uintptr_t b_end) {
  return a_start < b_end && b_start < a_end;
}

bool addressOrVmaOverlaps(const std::vector<MapEntry>& maps, uintptr_t addr,
                          uintptr_t ps, uintptr_t range_begin,
                          uintptr_t range_end) {
  if (addr == 0) return false;
  const uintptr_t page = addr & ~(ps - 1);
  if (rangesOverlap(range_begin, range_end, page, page + ps)) return true;
  const MapEntry* m = detail::findMapCovering(maps, addr, 1);
  if (m && rangesOverlap(range_begin, range_end, m->start, m->end)) {
    return true;
  }
  return false;
}

}  // namespace

bool writeCodeBytes(uintptr_t code_addr, const void* data, size_t len,
                    int orig_prot, bool is_unhook) {
  if (const auto* host = detail::activeHostServices()) {
    return host->write_code_bytes(code_addr, data, len, orig_prot, is_unhook);
  }
  if (code_addr == 0 || !data || len == 0) return false;
  uintptr_t begin = 0;
  size_t page_span = 0;
  if (!computePageRange(code_addr, len, &begin, &page_span)) return false;

  {
    CodePageWriteGuard write_guard(code_addr, len, orig_prot, true, is_unhook);
    if (write_guard.writable()) {
      detail::inlineByteCopy(reinterpret_cast<void*>(code_addr), data, len);
      __builtin___clear_cache(reinterpret_cast<char*>(code_addr),
                              reinterpret_cast<char*>(code_addr + len));
      return write_guard.finish(is_unhook);
    }
  }

  const uintptr_t ps = detail::validPageSize();
  if (ps == 0) return false;
  const uintptr_t page_mask = ~(ps - 1);

#if defined(__aarch64__)
  const uintptr_t entry_page = code_addr & page_mask;
  uintptr_t cont_addr = 0;
  const bool have_cont_addr =
      !__builtin_add_overflow(code_addr, len, &cont_addr);
  const uintptr_t cont_page = have_cont_addr ? (cont_addr & page_mask) : 0;
  const bool cont_outside_span =
      have_cont_addr && cont_page >= begin + page_span;
  std::map<uintptr_t, bool> smaps_bti;
#endif

  std::vector<MapEntry> maps;
  std::unique_lock<std::mutex> lk(detail::g_bti_mutex, std::defer_lock);
  const bool synced =
      detail::syncMapsWithEpoch(lk, &maps, [&](const std::vector<MapEntry>& m) {
#if defined(__aarch64__)
        smaps_bti.clear();
        const bool probe_bti = detail::cpuSupportsArm64Bti();
#endif
        for (uintptr_t page = begin; page < begin + page_span; page += ps) {
          const MapEntry* pm =
              detail::findMapCovering(m, page, static_cast<size_t>(ps));
          if (!pm || !pm->is_private || (pm->perms & PROT_READ) == 0 ||
              (pm->perms & PROT_EXEC) == 0) {
            return false;
          }
#if defined(__aarch64__)
          if (probe_bti) {
            smaps_bti[page] = detail::mappingHasArm64Bti(page);
          }
#endif
        }
#if defined(__aarch64__)
        if (probe_bti && cont_outside_span) {
          const MapEntry* cpm =
              detail::findMapCovering(m, cont_page, static_cast<size_t>(ps));
          if (cpm && cpm->is_private && (cpm->perms & PROT_READ) != 0 &&
              (cpm->perms & PROT_EXEC) != 0) {
            smaps_bti[cont_page] = detail::mappingHasArm64Bti(cont_page);
          }
        }
#endif
        return true;
      });
  if (!synced) return false;

  std::vector<uint8_t> saved_orig(len);
  memcpy(saved_orig.data(), reinterpret_cast<const void*>(code_addr), len);

#if defined(__aarch64__)
  detail::EntryBtiKind orig_kind = detail::EntryBtiKind::kBtiJC;
  uint32_t orig_w0 = 0;
  bool have_orig_w0 = false;
  uint32_t new_w0 = 0;
  bool have_new_w0 = false;
  uint32_t last_orig_w = 0;
  bool have_last_orig_w = false;
  if ((code_addr & 3u) == 0 && len >= sizeof(uint32_t)) {
    memcpy(&orig_w0, saved_orig.data(), sizeof(orig_w0));
    memcpy(&new_w0, data, sizeof(new_w0));
    have_orig_w0 = true;
    have_new_w0 = true;
    if ((len & 3u) == 0) {
      memcpy(&last_orig_w, saved_orig.data() + len - sizeof(uint32_t),
             sizeof(last_orig_w));
      have_last_orig_w = true;
    }
  }

  auto syncPageBtiStateLocked = [&](uintptr_t page, bool is_entry) {
    const MapEntry* pm =
        detail::findMapCovering(maps, page, static_cast<size_t>(ps));
    if (!pm) return;
    detail::CodePageState& st = detail::g_bti_pages[page];
    const uint64_t poff = detail::pageBaseOffset(*pm, page);
    if (st.active_writers == 0 &&
        detail::btiIdentityChanged(st, pm->dev, pm->inode, poff)) {
      st = detail::CodePageState{};
    }
    if (st.active_writers == 0) {
      st.dev = pm->dev;
      st.inode = pm->inode;
      st.offset = poff;
      st.has_identity = (pm->inode != 0);
    }
    const auto sit = smaps_bti.find(page);
    const bool probed_has_bti = (sit != smaps_bti.end() && sit->second);
    const bool known_bti =
        probed_has_bti || (is_entry && (orig_prot & PROT_BTI) != 0);
    if (!st.bti_probed) {
      st.bti_probed = true;
      if (known_bti) st.had_bti = true;
    } else if (known_bti) {
      st.had_bti = true;
    }
    if (is_entry) {
      if (have_orig_w0 &&
          st.orig_entry_kinds.find(code_addr) == st.orig_entry_kinds.end()) {
        st.orig_entry_kinds[code_addr] =
            detail::classifyArm64BtiLandingPad(orig_w0);
        st.orig_entry_words[code_addr] = orig_w0;
      }
      const auto kit = st.orig_entry_kinds.find(code_addr);
      if (kit != st.orig_entry_kinds.end()) orig_kind = kit->second;
      const auto wit = st.orig_entry_words.find(code_addr);
      if (wit != st.orig_entry_words.end()) {
        orig_w0 = wit->second;
        have_orig_w0 = true;
      }
    }
  };

  if (detail::cpuSupportsArm64Bti()) {
    for (uintptr_t page = begin; page < begin + page_span; page += ps) {
      syncPageBtiStateLocked(page, page == entry_page);
    }
    if (cont_outside_span && smaps_bti.count(cont_page) > 0) {
      syncPageBtiStateLocked(cont_page, false);
    }
  }
#endif

  const int mem_fd = detail::sysOpenRdWr("/proc/self/mem");
  if (mem_fd >= 0) {
#if defined(__aarch64__)
    struct ClearedBtiPage {
      uintptr_t page = 0;
      bool did_mprotect = false;
    };
    std::vector<ClearedBtiPage> cleared_bti_pages;

    auto setPageRxBtiLocked = [&](uintptr_t page, bool enable_bti) -> int {
      const MapEntry* pm =
          detail::findMapCovering(maps, page, static_cast<size_t>(ps));
      const int base_p =
          pm ? static_cast<int>(pm->perms) : (orig_prot & ~PROT_WRITE);
      int p = (base_p & ~(PROT_WRITE | PROT_BTI)) | PROT_READ | PROT_EXEC;
      if (enable_bti) p |= PROT_BTI;
      detail::ProtEpochWriterGuard epoch_guard;
      return detail::sysMprotect(reinterpret_cast<void*>(page),
                                 static_cast<size_t>(ps), p);
    };

    auto rollbackClearedBtiLocked = [&]() {
      for (const auto& cp : cleared_bti_pages) {
        auto it = detail::g_bti_pages.find(cp.page);
        if (it == detail::g_bti_pages.end()) continue;
        it->second.non_bti_targets.erase(code_addr);
        if (cp.did_mprotect && it->second.had_bti &&
            it->second.non_bti_targets.empty() &&
            it->second.active_writers == 0) {
          (void)setPageRxBtiLocked(cp.page, true);
        }
      }
    };

    if (detail::cpuSupportsArm64Bti() && !is_unhook) {
      std::vector<uintptr_t> need_clear_pages;
      for (uintptr_t page = begin; page < begin + page_span; page += ps) {
        const auto it = detail::g_bti_pages.find(page);
        if (it == detail::g_bti_pages.end() || !it->second.had_bti) continue;
        if (page == entry_page) {
          const detail::EntryBtiKind new_kind =
              have_new_w0 ? detail::classifyArm64BtiLandingPad(new_w0)
                          : detail::EntryBtiKind::kNone;
          bool need_clear = !detail::satisfiesEntryBtiKind(orig_kind, new_kind);
          if (!need_clear && len >= 2 * sizeof(uint32_t) && have_cont_addr &&
              cont_page == entry_page && (cont_addr & 3u) == 0) {
            const MapEntry* cm =
                detail::findMapCovering(maps, cont_addr, sizeof(uint32_t));
            if (!cm || (cm->perms & PROT_READ) == 0) {
              need_clear = true;
            } else {
              uint32_t cont_w = 0;
              memcpy(&cont_w, reinterpret_cast<const void*>(cont_addr),
                     sizeof(cont_w));
              if (!detail::isArm64BtiJumpLandingPad(cont_w)) {
                need_clear = true;
              }
            }
          }
          if (need_clear) need_clear_pages.push_back(page);
        } else {
          need_clear_pages.push_back(page);
        }
      }
      if (cont_outside_span && have_last_orig_w &&
          !hook::prologue::isArm64EarlyTerminatorOrTrap(last_orig_w) &&
          (cont_addr & 3u) == 0) {
        const auto cit = detail::g_bti_pages.find(cont_page);
        if (cit != detail::g_bti_pages.end() && cit->second.had_bti) {
          const MapEntry* cm =
              detail::findMapCovering(maps, cont_addr, sizeof(uint32_t));
          if (cm && (cm->perms & PROT_READ) != 0) {
            uint32_t cont_w = 0;
            memcpy(&cont_w, reinterpret_cast<const void*>(cont_addr),
                   sizeof(cont_w));
            if (!detail::isArm64BtiJumpLandingPad(cont_w)) {
              need_clear_pages.push_back(cont_page);
            }
          }
        }
      }

      for (uintptr_t page : need_clear_pages) {
        detail::CodePageState& st = detail::g_bti_pages[page];
        if (st.active_writers == 0) {
          if (setPageRxBtiLocked(page, false) != 0) {
            rollbackClearedBtiLocked();
            detail::sysClose(mem_fd);
            return false;
          }
          st.non_bti_targets.insert(code_addr);
          cleared_bti_pages.push_back(ClearedBtiPage{page, true});
        } else {
          st.non_bti_targets.insert(code_addr);
          cleared_bti_pages.push_back(ClearedBtiPage{page, false});
        }
      }
    }
#endif

    size_t written = 0;
    const bool pwrite_ok = detail::sysPwriteFull(
        mem_fd, data, len, static_cast<uint64_t>(code_addr), &written);
    if (!pwrite_ok && written > 0) {
      (void)detail::sysPwriteFull(mem_fd, saved_orig.data(), written,
                                  static_cast<uint64_t>(code_addr), nullptr);
      __builtin___clear_cache(reinterpret_cast<char*>(code_addr),
                              reinterpret_cast<char*>(code_addr + written));
    }
    detail::sysClose(mem_fd);
    if (pwrite_ok) {
      __builtin___clear_cache(reinterpret_cast<char*>(code_addr),
                              reinterpret_cast<char*>(code_addr + len));
#if defined(__aarch64__)
      if (detail::cpuSupportsArm64Bti() && is_unhook) {
        const bool restored_orig =
            have_new_w0 && have_orig_w0 && (new_w0 == orig_w0);
        const detail::EntryBtiKind new_kind =
            have_new_w0 ? detail::classifyArm64BtiLandingPad(new_w0)
                        : detail::EntryBtiKind::kNone;
        if (restored_orig ||
            detail::satisfiesEntryBtiKind(orig_kind, new_kind)) {
          std::vector<uintptr_t> restore_pages;
          for (uintptr_t page = begin; page < begin + page_span; page += ps) {
            restore_pages.push_back(page);
          }
          if (cont_outside_span) restore_pages.push_back(cont_page);
          for (uintptr_t page : restore_pages) {
            auto it = detail::g_bti_pages.find(page);
            if (it == detail::g_bti_pages.end()) continue;
            it->second.non_bti_targets.erase(code_addr);
            if (page == entry_page) {
              it->second.orig_entry_kinds.erase(code_addr);
              it->second.orig_entry_words.erase(code_addr);
            }
            if (it->second.had_bti && it->second.non_bti_targets.empty() &&
                it->second.active_writers == 0) {
              (void)setPageRxBtiLocked(page, true);
            }
          }
        }
      }
#endif
      return true;
    }
#if defined(__aarch64__)
    rollbackClearedBtiLocked();
#endif
  }

  lk.unlock();
  if (!isSingleThreadedSelf()) return false;
  if (!detail::syncMapsWithEpoch(lk, &maps)) return false;

  for (uintptr_t page = begin; page < begin + page_span; page += ps) {
    const MapEntry* pm =
        detail::findMapCovering(maps, page, static_cast<size_t>(ps));
    if (!pm || !pm->is_private || (pm->perms & PROT_READ) == 0 ||
        (pm->perms & PROT_EXEC) == 0) {
      return false;
    }
    const auto it = detail::g_bti_pages.find(page);
    if (it != detail::g_bti_pages.end() && it->second.active_writers > 0) {
      return false;
    }
  }

  const uintptr_t range_end = begin + page_span;
  volatile uint8_t stack_probe = 0;
  const uintptr_t sp_page =
      reinterpret_cast<uintptr_t>(&stack_probe) & page_mask;
  if (rangesOverlap(begin, range_end, sp_page, sp_page + ps)) return false;

  uintptr_t data_begin = 0;
  size_t data_span = 0;
  if (!computePageRange(reinterpret_cast<uintptr_t>(data), len, &data_begin,
                        &data_span) ||
      rangesOverlap(begin, range_end, data_begin, data_begin + data_span)) {
    return false;
  }

  const uintptr_t self_fn = reinterpret_cast<uintptr_t>(&writeCodeBytes);
  const uintptr_t ret_addr =
      reinterpret_cast<uintptr_t>(__builtin_return_address(0));
  const uintptr_t caller_owner =
      reinterpret_cast<uintptr_t>(detail::localHookCallerOwner());
  if (addressOrVmaOverlaps(maps, self_fn, ps, begin, range_end) ||
      addressOrVmaOverlaps(maps, ret_addr, ps, begin, range_end) ||
      addressOrVmaOverlaps(maps, caller_owner, ps, begin, range_end)) {
    return false;
  }

  void* staging = detail::sysMmapAnon(page_span, PROT_READ | PROT_WRITE);
  if (staging == MAP_FAILED) return false;
  detail::inlineByteCopy(staging, reinterpret_cast<const void*>(begin),
                         page_span);
  detail::inlineByteCopy(static_cast<uint8_t*>(staging) + (code_addr - begin),
                         data, len);

  int target_rx_prot = (orig_prot & ~PROT_WRITE) | PROT_READ | PROT_EXEC;
#if defined(__aarch64__)
  target_rx_prot &= ~PROT_BTI;
  bool want_bti_on_staging = false;
  if (is_unhook && detail::cpuSupportsArm64Bti()) {
    const bool restored_orig =
        have_new_w0 && have_orig_w0 && (new_w0 == orig_w0);
    const detail::EntryBtiKind new_kind =
        have_new_w0 ? detail::classifyArm64BtiLandingPad(new_w0)
                    : detail::EntryBtiKind::kNone;
    if (restored_orig || detail::satisfiesEntryBtiKind(orig_kind, new_kind)) {
      want_bti_on_staging = true;
      for (uintptr_t page = begin; page < range_end; page += ps) {
        const auto it = detail::g_bti_pages.find(page);
        if (it == detail::g_bti_pages.end() || !it->second.had_bti) {
          want_bti_on_staging = false;
          break;
        }
        const auto& targets = it->second.non_bti_targets;
        const bool will_be_empty =
            targets.empty() ||
            (targets.size() == 1 && targets.count(code_addr) == 1);
        if (!will_be_empty) {
          want_bti_on_staging = false;
          break;
        }
      }
    }
  }
  bool staging_has_bti = false;
  if (want_bti_on_staging &&
      detail::sysMprotect(staging, page_span, target_rx_prot | PROT_BTI) == 0) {
    staging_has_bti = true;
  } else if (detail::sysMprotect(staging, page_span, target_rx_prot) != 0) {
    detail::sysMunmap(staging, page_span);
    return false;
  }
#else
  if (detail::sysMprotect(staging, page_span, target_rx_prot) != 0) {
    detail::sysMunmap(staging, page_span);
    return false;
  }
#endif

  __builtin___clear_cache(static_cast<char*>(staging),
                          static_cast<char*>(staging) + page_span);
  void* remapped = MAP_FAILED;
  {
    detail::ProtEpochWriterGuard epoch_guard;
    remapped = detail::sysMremapFixed(staging, page_span,
                                      reinterpret_cast<void*>(begin));
  }
  if (remapped == MAP_FAILED) {
    detail::sysMunmap(staging, page_span);
    return false;
  }

  for (uintptr_t page = begin; page < range_end; page += ps) {
#if defined(__aarch64__)
    auto it = detail::g_bti_pages.find(page);
    if (it != detail::g_bti_pages.end()) {
      detail::CodePageState& st = it->second;
      st.dev = 0;
      st.inode = 0;
      st.offset = 0;
      st.has_identity = false;
      st.has_base_prot = false;
      st.base_prot = 0;
      st.active_writers = 0;
      st.bti_probed = true;
      st.had_bti = staging_has_bti;
      if (is_unhook) {
        st.non_bti_targets.erase(code_addr);
        if (page == entry_page) {
          st.orig_entry_kinds.erase(code_addr);
          st.orig_entry_words.erase(code_addr);
        }
      } else if (!staging_has_bti) {
        st.non_bti_targets.insert(code_addr);
      }
      if (st.non_bti_targets.empty() && st.orig_entry_kinds.empty() &&
          !st.had_bti) {
        detail::g_bti_pages.erase(it);
      }
    }
#else
    detail::g_bti_pages.erase(page);
#endif
  }

  __builtin___clear_cache(reinterpret_cast<char*>(code_addr),
                          reinterpret_cast<char*>(code_addr + len));
  return true;
}

}  // namespace znn::process
