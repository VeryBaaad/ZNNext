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

#include <map>
#include <mutex>
#include <set>
#include <vector>

#include "process/internal.h"
#include "process/self.h"
#include "process/syscall.h"

namespace znn::process {

bool patchGotSlots(const uintptr_t* slots, size_t count, void* value,
                   bool require_expected, void* expected_value,
                   bool allow_compat_exec, void** out_first_old) {
  if (const auto* host = detail::activeHostServices()) {
    return host->patch_got_slots(slots, count, value, require_expected,
                                 expected_value, allow_compat_exec,
                                 out_first_old);
  }
  if (!slots || count == 0) return false;
  const uintptr_t ps = detail::validPageSize();
  if (ps == 0) return false;
  const uintptr_t page_mask = ~(ps - 1);

  for (size_t i = 0; i < count; ++i) {
    if (slots[i] == 0 || (slots[i] % alignof(void*)) != 0) return false;
    if (slots[i] > UINTPTR_MAX - sizeof(void*)) return false;
  }

  std::set<uintptr_t> unique_pages;
  for (size_t i = 0; i < count; ++i) {
    unique_pages.insert(slots[i] & page_mask);
    unique_pages.insert((slots[i] + sizeof(void*) - 1) & page_mask);
  }

  struct PagePlan {
    uintptr_t page = 0;
    const MapEntry* map = nullptr;
    int target_prot = 0;
    bool need_mprotect = false;
    bool is_exec = false;
  };
  std::vector<MapEntry> maps;
  std::vector<PagePlan> page_plans;
#if defined(__aarch64__)
  std::map<uintptr_t, bool> probed_bti;
#endif
  std::unique_lock<std::mutex> lk(detail::g_bti_mutex, std::defer_lock);

  const bool synced =
      detail::syncMapsWithEpoch(lk, &maps, [&](const std::vector<MapEntry>& m) {
        page_plans.clear();
        page_plans.reserve(unique_pages.size());

        for (size_t i = 0; i < count; ++i) {
          const MapEntry* sm =
              detail::findMapCovering(m, slots[i], sizeof(void*));
          if (!sm || !sm->is_private || (sm->perms & PROT_READ) == 0) {
            return false;
          }
          if ((sm->perms & PROT_EXEC) != 0) {
            if (!allow_compat_exec || !detail::isCompat16kExecMap(*sm)) {
              return false;
            }
          }
        }

        for (uintptr_t page : unique_pages) {
          const MapEntry* pm =
              detail::findMapCovering(m, page, static_cast<size_t>(ps));
          if (!pm || !pm->is_private || (pm->perms & PROT_READ) == 0) {
            return false;
          }
          const bool is_exec = (pm->perms & PROT_EXEC) != 0;
          if (is_exec &&
              (!allow_compat_exec || !detail::isCompat16kExecMap(*pm))) {
            return false;
          }
          PagePlan plan{};
          plan.page = page;
          plan.map = pm;
          plan.is_exec = is_exec;
          plan.need_mprotect = (pm->perms & PROT_WRITE) == 0;
          plan.target_prot =
              static_cast<int>(pm->perms) | PROT_READ | PROT_WRITE;
          if (is_exec) {
            plan.target_prot |= PROT_EXEC;
          } else {
            plan.target_prot &= ~PROT_EXEC;
          }
#if defined(__aarch64__)
          plan.target_prot &= ~PROT_BTI;
#endif
          page_plans.push_back(plan);
        }

#if defined(__aarch64__)
        probed_bti.clear();
        if (detail::cpuSupportsArm64Bti()) {
          for (const auto& plan : page_plans) {
            if (plan.is_exec) {
              probed_bti[plan.page] = detail::mappingHasArm64Bti(plan.page);
            }
          }
        }
#endif
        return true;
      });
  if (!synced) return false;

  struct EnteredPage {
    uintptr_t page = 0;
    int target_prot = 0;
    bool need_restore = false;
    bool restored = false;
  };
  std::vector<EnteredPage> entered_pages;
  entered_pages.reserve(page_plans.size());

  auto tryRestorePageLocked = [&](EnteredPage& entered) -> bool {
    auto it = detail::g_bti_pages.find(entered.page);
    if (it == detail::g_bti_pages.end()) return true;
    if (it->second.active_writers > 1 || !entered.need_restore) {
      entered.restored = true;
      return true;
    }
    int restore_prot =
        it->second.has_base_prot ? it->second.base_prot : PROT_READ;
#if defined(__aarch64__)
    restore_prot &= ~PROT_BTI;
    if (detail::cpuSupportsArm64Bti() && it->second.had_bti &&
        (restore_prot & PROT_EXEC) != 0 && it->second.non_bti_targets.empty()) {
      restore_prot |= PROT_BTI;
    }
#endif
    bool ok = false;
    {
      detail::ProtEpochWriterGuard epoch_guard;
      ok = mprotect(reinterpret_cast<void*>(entered.page),
                    static_cast<size_t>(ps), restore_prot) == 0;
    }
#if defined(__aarch64__)
    if (!ok && (restore_prot & PROT_BTI) != 0) {
      detail::ProtEpochWriterGuard epoch_guard;
      if (mprotect(reinterpret_cast<void*>(entered.page),
                   static_cast<size_t>(ps), restore_prot & ~PROT_BTI) == 0) {
        ok = true;
        it->second.had_bti = false;
        it->second.bti_probed = true;
      }
    }
#endif
    if (ok) entered.restored = true;
    return ok;
  };

  auto finalizeEnteredPagesLocked = [&]() {
    for (const auto& entered : entered_pages) {
      auto it = detail::g_bti_pages.find(entered.page);
      if (it == detail::g_bti_pages.end()) continue;
      if (it->second.active_writers > 0) --it->second.active_writers;
      if (it->second.active_writers == 0) {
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
  };

  auto releaseEnteredPagesLocked = [&]() -> bool {
    bool all_restored = true;
    for (auto& entered : entered_pages) {
      if (!entered.restored && !tryRestorePageLocked(entered)) {
        all_restored = false;
      }
    }
    finalizeEnteredPagesLocked();
    return all_restored;
  };

  bool need_proc_mem_fallback = false;
  for (const auto& plan : page_plans) {
    auto it = detail::g_bti_pages.find(plan.page);
    const bool existed = (it != detail::g_bti_pages.end());
    detail::CodePageState& st =
        existed ? it->second : detail::g_bti_pages[plan.page];
    const uint64_t page_offset = detail::pageBaseOffset(*plan.map, plan.page);
    if (st.active_writers == 0 &&
        detail::btiIdentityChanged(st, plan.map->dev, plan.map->inode,
                                   page_offset)) {
      st = detail::CodePageState{};
    }
#if defined(__aarch64__)
    if (plan.map->inode == 0 && st.active_writers == 0 && !plan.is_exec) {
      st.had_bti = false;
      st.bti_probed = false;
      st.orig_entry_kinds.clear();
      st.orig_entry_words.clear();
      st.non_bti_targets.clear();
    }
#endif
    const bool was_idle = (st.active_writers == 0);
    const bool need_restore = plan.need_mprotect || !was_idle;
    const bool prev_has_base = st.has_base_prot;
    const int prev_base_prot = st.base_prot;
    if (was_idle) {
      st.dev = plan.map->dev;
      st.inode = plan.map->inode;
      st.offset = page_offset;
      st.has_identity = (plan.map->inode != 0);
      st.base_prot = static_cast<int>(plan.map->perms);
      st.has_base_prot = true;
    }
#if defined(__aarch64__)
    const auto pit = probed_bti.find(plan.page);
    if (pit != probed_bti.end() && (was_idle || pit->second) &&
        !st.bti_probed) {
      st.bti_probed = true;
      if (pit->second) st.had_bti = true;
    }
#endif
    if (plan.need_mprotect) {
      int rc = 0;
      {
        detail::ProtEpochWriterGuard epoch_guard;
        rc = mprotect(reinterpret_cast<void*>(plan.page),
                      static_cast<size_t>(ps), plan.target_prot);
      }
      if (rc != 0) {
        if (was_idle) {
          st.has_base_prot = prev_has_base;
          st.base_prot = prev_base_prot;
          if (!existed) {
            detail::g_bti_pages.erase(plan.page);
          }
        }
        (void)releaseEnteredPagesLocked();
        if (plan.is_exec) {
          need_proc_mem_fallback = true;
          break;
        }
        return false;
      }
    }
    ++st.active_writers;
    entered_pages.push_back(
        EnteredPage{plan.page, plan.target_prot, need_restore, false});
  }

  if (need_proc_mem_fallback) {
    const int mem_fd = detail::sysOpenRdWr("/proc/self/mem");
    if (mem_fd < 0) return false;
    std::vector<void*> old_vals;
    old_vals.reserve(count);
    for (size_t i = 0; i < count; ++i) {
      void* cur =
          __atomic_load_n(reinterpret_cast<void**>(slots[i]), __ATOMIC_ACQUIRE);
      if (require_expected && cur != expected_value) {
        detail::sysClose(mem_fd);
        return false;
      }
      old_vals.push_back(cur);
    }
    size_t patched = 0;
    bool ok = true;
    for (; patched < count; ++patched) {
      if (!detail::sysPwriteFull(mem_fd, &value, sizeof(void*),
                                 static_cast<uint64_t>(slots[patched]))) {
        ok = false;
        break;
      }
    }
    if (!ok) {
      for (size_t j = 0; j < patched; ++j) {
        (void)detail::sysPwriteFull(mem_fd, &old_vals[j], sizeof(void*),
                                    static_cast<uint64_t>(slots[j]));
      }
      detail::sysClose(mem_fd);
      return false;
    }
    detail::sysClose(mem_fd);
    if (out_first_old && !old_vals.empty()) {
      *out_first_old = old_vals.front();
    }
    return true;
  }

  std::vector<void*> old_vals;
  old_vals.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    void* cur =
        __atomic_load_n(reinterpret_cast<void**>(slots[i]), __ATOMIC_ACQUIRE);
    if (require_expected && cur != expected_value) {
      (void)releaseEnteredPagesLocked();
      return false;
    }
    old_vals.push_back(cur);
  }

  for (size_t i = 0; i < count; ++i) {
    __atomic_store_n(reinterpret_cast<void**>(slots[i]), value,
                     __ATOMIC_RELEASE);
  }

  bool all_restored = true;
  for (auto& entered : entered_pages) {
    if (!tryRestorePageLocked(entered)) {
      all_restored = false;
    }
  }
  if (all_restored) {
    finalizeEnteredPagesLocked();
    if (out_first_old && !old_vals.empty()) {
      *out_first_old = old_vals.front();
    }
    return true;
  }

  int rollback_mem_fd = -1;
  auto ensurePageWritableForRollback = [&](uintptr_t page) -> bool {
    for (auto& entered : entered_pages) {
      if (entered.page != page) continue;
      if (!entered.restored || !entered.need_restore) return true;
      int rc = 0;
      {
        detail::ProtEpochWriterGuard epoch_guard;
        rc = mprotect(reinterpret_cast<void*>(entered.page),
                      static_cast<size_t>(ps), entered.target_prot);
      }
      if (rc == 0) {
        entered.restored = false;
        return true;
      }
      return false;
    }
    return false;
  };

  for (size_t i = 0; i < count; ++i) {
    const uintptr_t p0 = slots[i] & page_mask;
    const uintptr_t p1 = (slots[i] + sizeof(void*) - 1) & page_mask;
    const bool writable = ensurePageWritableForRollback(p0) &&
                          (p1 == p0 || ensurePageWritableForRollback(p1));
    if (writable) {
      __atomic_store_n(reinterpret_cast<void**>(slots[i]), old_vals[i],
                       __ATOMIC_RELEASE);
    } else {
      if (rollback_mem_fd < 0) {
        rollback_mem_fd = detail::sysOpenRdWr("/proc/self/mem");
      }
      if (rollback_mem_fd >= 0) {
        (void)detail::sysPwriteFull(rollback_mem_fd, &old_vals[i],
                                    sizeof(void*),
                                    static_cast<uint64_t>(slots[i]));
      }
    }
  }
  if (rollback_mem_fd >= 0) {
    detail::sysClose(rollback_mem_fd);
  }

  for (auto& entered : entered_pages) {
    if (!entered.restored) {
      (void)tryRestorePageLocked(entered);
    }
  }
  finalizeEnteredPagesLocked();
  return false;
}

}  // namespace znn::process
