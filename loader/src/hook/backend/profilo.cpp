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

#include <linker/sharedlibs.h>
#include <plthooks/hooks.h>
#include <plthooks/plthooks.h>
#include <pthread.h>
#include <sys/mman.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <exception>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "hook/backend.h"
#include "hook/plt_direct_patch.h"
#include "hook/plt_elf_scan.h"
#include "log.h"
#include "process/self.h"

extern "C" bool znn_profilo_register_image(uintptr_t base, uintptr_t load_bias,
                                           const char* name);

namespace znn::hook::backend {
namespace {

struct Record {
  uintptr_t caller_base = 0;
  uintptr_t base = 0;
  uintptr_t load_bias = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t file_offset = 0;
  std::string path;
  std::string symbol;
  void* replacement = nullptr;
  void* original = nullptr;
  std::vector<uintptr_t> slots;
  bool direct_patch = false;
  bool hooks_dropped = false;
};

pthread_mutex_t g_op_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_atfork_once;
std::atomic<bool> g_fork_child_dirty{false};
std::map<std::string, Record> g_records;
std::set<std::string> g_in_flight;

struct ProfiloOpLock {
  ProfiloOpLock() { pthread_mutex_lock(&g_op_mutex); }
  ~ProfiloOpLock() { pthread_mutex_unlock(&g_op_mutex); }
  ProfiloOpLock(const ProfiloOpLock&) = delete;
  ProfiloOpLock& operator=(const ProfiloOpLock&) = delete;
};

struct ProfiloLock {
  ProfiloLock() {
    pthread_mutex_lock(&g_mutex);
    if (g_fork_child_dirty.exchange(false, std::memory_order_acq_rel)) {
      g_in_flight.clear();
    }
  }
  ~ProfiloLock() { pthread_mutex_unlock(&g_mutex); }
  ProfiloLock(const ProfiloLock&) = delete;
  ProfiloLock& operator=(const ProfiloLock&) = delete;
};

void profiloAtforkPrepare() {
  pthread_mutex_lock(&g_op_mutex);
  pthread_mutex_lock(&g_mutex);
}
void profiloAtforkParent() {
  pthread_mutex_unlock(&g_mutex);
  pthread_mutex_unlock(&g_op_mutex);
}
void profiloAtforkChild() {
  g_fork_child_dirty.store(true, std::memory_order_relaxed);
  pthread_mutex_unlock(&g_mutex);
  pthread_mutex_unlock(&g_op_mutex);
}

void ensureAtforkRegistered() {
  std::call_once(g_atfork_once, [] {
    (void)pthread_atfork(profiloAtforkPrepare, profiloAtforkParent,
                         profiloAtforkChild);
  });
}

std::string makeProfiloLibSelector(const std::string& path,
                                   uintptr_t load_bias) {
  if (path.empty() || load_bias == 0) return path;
  char suffix[32];
  std::snprintf(suffix, sizeof(suffix), "\x1e%llx",
                static_cast<unsigned long long>(load_bias));
  std::string sel = path;
  sel += suffix;
  return sel;
}

std::string recordKey(const PltTarget& target, const char* symbol) {
  std::string key = std::to_string(target.base);
  key += '\x01';
  key += target.linker_path ? target.linker_path : "";
  key += '\x01';
  key += symbol;
  return key;
}

bool matchesTargetBase(const Record& rec, const PltTarget& target) {
  return rec.base == target.base ||
         (target.caller_base != 0 && (rec.caller_base == target.caller_base ||
                                      rec.base == target.caller_base));
}

bool allSlotsPatchable(const std::vector<void**>& slots) {
  for (void** slot : slots) {
    int prot = 0;
    if (!elfscan::isReadableDataSlot(reinterpret_cast<uintptr_t>(slot),
                                     &prot)) {
      return false;
    }
    if (prot != PROT_READ && prot != (PROT_READ | PROT_WRITE)) return false;
  }
  return true;
}

bool anySlotStillHooked(const std::vector<uintptr_t>& slots,
                        void* replacement) {
  for (uintptr_t slot_addr : slots) {
    int prot = 0;
    if (!elfscan::isReadableDataSlot(slot_addr, &prot)) continue;
    if (__atomic_load_n(reinterpret_cast<void**>(slot_addr),
                        __ATOMIC_ACQUIRE) == replacement) {
      return true;
    }
  }
  return false;
}

void dropUnloadedHooksOpLocked(const Record& record) {
  for (uintptr_t slot_addr : record.slots) {
    facebook::plthooks::hooks::HookInfo repl_info{
        .out_id = 0,
        .got_address = slot_addr,
        .new_function = record.replacement,
        .previous_function = nullptr,
        .no_chaining = true,
    };
    const auto remove_res = facebook::plthooks::hooks::remove(repl_info);
    if (remove_res == facebook::plthooks::hooks::REMOVED_TRIVIAL) {
      facebook::plthooks::hooks::HookInfo orig_info{
          .out_id = 0,
          .got_address = slot_addr,
          .new_function = repl_info.previous_function,
          .previous_function = nullptr,
          .no_chaining = true,
      };
      facebook::plthooks::hooks::remove(orig_info);
    } else if (remove_res == facebook::plthooks::hooks::WRONG_HOOK_INFO &&
               record.original != nullptr) {
      facebook::plthooks::hooks::HookInfo orig_info{
          .out_id = 0,
          .got_address = slot_addr,
          .new_function = record.original,
          .previous_function = nullptr,
          .no_chaining = true,
      };
      facebook::plthooks::hooks::remove(orig_info);
    }
  }
}

void restoreQuietlyOpLocked(const std::string& caller_path, const char* symbol,
                            void* replacement) {
  try {
    plt_hook_spec spec(symbol, replacement, true);
    unhook_single_lib(caller_path.c_str(), &spec, 1);
  } catch (...) {
  }
}

bool profiloInit() {
  ensureAtforkRegistered();
  try {
    ProfiloOpLock op_lk;
    const int error = plthooks_initialize();
    if (error != 0) {
      LOGE("profilo: plthooks_initialize failed: %d", error);
      return false;
    }
    return true;
  } catch (const std::exception& error) {
    LOGE("profilo: plthooks_initialize threw: %s", error.what());
    return false;
  } catch (...) {
    LOGE("profilo: plthooks_initialize threw an unknown error");
    return false;
  }
}

bool profiloHook(const PltTarget* target, const char* symbol, void* replacement,
                 void** original) {
  if (!target || target->base == 0 || !symbol || !symbol[0] || !replacement) {
    return false;
  }

  ensureAtforkRegistered();
  try {
    const std::string caller_path =
        (target->linker_path && target->linker_path[0]) ? target->linker_path
                                                        : "";
    std::string key = recordKey(*target, symbol);
    const bool target_live =
        !caller_path.empty() &&
        elfscan::isImageStillLive(target->base, target->load_bias, target->dev,
                                  target->inode, target->file_offset);

    std::vector<std::pair<std::string, Record>> dead_records;
    {
      std::vector<std::pair<std::string, Record>> snapshot;
      {
        ProfiloLock lk;
        snapshot.reserve(g_records.size());
        for (const auto& entry : g_records) {
          if (g_in_flight.find(entry.first) == g_in_flight.end()) {
            snapshot.push_back(entry);
          }
        }
      }
      for (const auto& entry : snapshot) {
        const Record& rec = entry.second;
        if (rec.hooks_dropped) continue;
        if (rec.symbol == symbol && matchesTargetBase(rec, *target)) continue;
        const bool rec_live = elfscan::isImageStillLive(
            rec.base, rec.load_bias, rec.dev, rec.inode, rec.file_offset);
        if (rec_live) {
          continue;
        }
        ProfiloLock lk;
        if (g_in_flight.find(entry.first) != g_in_flight.end()) continue;
        auto dead_it = g_records.find(entry.first);
        if (dead_it != g_records.end() && !dead_it->second.hooks_dropped) {
          g_in_flight.insert(entry.first);
          dead_records.emplace_back(entry.first, dead_it->second);
        }
      }
    }
    if (!dead_records.empty()) {
      struct DeadInFlightGuard {
        const std::vector<std::pair<std::string, Record>>& items;
        bool committed = false;
        ~DeadInFlightGuard() {
          if (committed) return;
          ProfiloLock lk;
          for (const auto& dead : items) {
            g_in_flight.erase(dead.first);
          }
        }
      } dead_guard{dead_records, false};
      ProfiloOpLock op_lk;
      for (const auto& dead : dead_records) {
        if (!dead.second.direct_patch) dropUnloadedHooksOpLocked(dead.second);
      }
      ProfiloLock lk;
      for (const auto& dead : dead_records) {
        auto dead_it = g_records.find(dead.first);
        if (dead_it != g_records.end()) {
          dead_it->second.hooks_dropped = true;
        }
        g_in_flight.erase(dead.first);
      }
      dead_guard.committed = true;
    }

    bool is_unhook = false;
    Record unhook_rec{};
    Record stale_evict_rec{};
    bool has_stale_evict = false;
    bool stale_early_abort = false;
    {
      ProfiloLock lk;
      auto sameProfiloInstance = [&](const Record& rec) {
        if (!target_live || rec.base != target->base ||
            rec.load_bias != target->load_bias) {
          return false;
        }
        if (!caller_path.empty() && !rec.path.empty() &&
            rec.path != caller_path) {
          return false;
        }
        if (rec.inode == 0 && target->inode == 0) {
          return rec.path == caller_path;
        }
        if (rec.inode == 0 || target->inode == 0) return false;
        return rec.dev == target->dev && rec.inode == target->inode &&
               rec.file_offset == target->file_offset;
      };
      auto it = g_records.end();
      if (target->caller_base != 0 && target->caller_base != target->base) {
        for (auto scan_it = g_records.begin(); scan_it != g_records.end();
             ++scan_it) {
          const Record& scan_rec = scan_it->second;
          if (scan_rec.symbol == symbol &&
              (scan_rec.base == target->caller_base ||
               scan_rec.caller_base == target->caller_base) &&
              !sameProfiloInstance(scan_rec)) {
            it = scan_it;
            key = scan_it->first;
            break;
          }
        }
      }
      if (it == g_records.end() && !caller_path.empty()) {
        it = g_records.find(key);
      }
      if (it == g_records.end()) {
        for (auto scan_it = g_records.begin(); scan_it != g_records.end();
             ++scan_it) {
          if (scan_it->second.symbol == symbol &&
              matchesTargetBase(scan_it->second, *target) &&
              !sameProfiloInstance(scan_it->second)) {
            it = scan_it;
            key = scan_it->first;
            break;
          }
        }
      }
      if (g_in_flight.find(key) != g_in_flight.end()) {
        LOGE("profilo: pltHook %s on %s is already in flight", symbol,
             caller_path.empty() ? "(unloaded)" : caller_path.c_str());
        return false;
      }

      if (it != g_records.end()) {
        const Record& record = it->second;
        const bool same_instance = sameProfiloInstance(record);
        if (!same_instance) {
          stale_evict_rec = record;
          has_stale_evict = true;
          g_records.erase(it);
          if (replacement == stale_evict_rec.original) {
            is_unhook = true;
          } else {
            key = recordKey(*target, symbol);
            if (!target_live || caller_path.empty() ||
                g_in_flight.find(key) != g_in_flight.end()) {
              stale_early_abort = true;
            }
          }
        } else {
          if (replacement != record.original) {
            LOGE("profilo: pltHook %s on %s is already hooked, unhook first",
                 symbol, record.path.c_str());
            return false;
          }
          if (target->caller_base != 0 &&
              target->caller_base != record.caller_base &&
              target->caller_base != record.base) {
            LOGE("profilo: refusing interior-address unhook of %s on %s",
                 symbol, record.path.c_str());
            return false;
          }
          is_unhook = true;
          unhook_rec = record;
        }
      } else if (!target_live || caller_path.empty()) {
        return false;
      }
      if (!stale_early_abort) {
        g_in_flight.insert(key);
      }
    }
    if (stale_early_abort) {
      if (!stale_evict_rec.direct_patch && !stale_evict_rec.hooks_dropped) {
        ProfiloOpLock op_lk;
        dropUnloadedHooksOpLocked(stale_evict_rec);
      }
      return false;
    }

    struct InFlightGuard {
      const std::string& key;
      ~InFlightGuard() {
        ProfiloLock lk;
        g_in_flight.erase(key);
      }
    } in_flight_guard{key};

    if (has_stale_evict) {
      if (!stale_evict_rec.direct_patch && !stale_evict_rec.hooks_dropped) {
        ProfiloOpLock op_lk;
        dropUnloadedHooksOpLocked(stale_evict_rec);
      }
      if (is_unhook) {
        LOGW("profilo: %s image was unloaded, dropped hook record for %s",
             stale_evict_rec.path.c_str(), symbol);
        if (original) {
          __atomic_store_n(original, stale_evict_rec.replacement,
                           __ATOMIC_RELEASE);
        }
        return true;
      }
    }

    if (is_unhook) {
      bool all_ours = !unhook_rec.slots.empty();
      for (uintptr_t slot_addr : unhook_rec.slots) {
        int prot = 0;
        if (!elfscan::isReadableDataSlot(slot_addr, &prot, true) ||
            __atomic_load_n(reinterpret_cast<void**>(slot_addr),
                            __ATOMIC_ACQUIRE) != unhook_rec.replacement) {
          all_ours = false;
          break;
        }
      }
      if (!all_ours) {
        if (!anySlotStillHooked(unhook_rec.slots, unhook_rec.replacement)) {
          LOGW("profilo: %s slot in %s already changed by another owner",
               symbol, unhook_rec.path.c_str());
          if (!unhook_rec.direct_patch) {
            ProfiloOpLock op_lk;
            dropUnloadedHooksOpLocked(unhook_rec);
          }
          ProfiloLock lk;
          g_records.erase(key);
          if (original) {
            __atomic_store_n(original, unhook_rec.replacement,
                             __ATOMIC_RELEASE);
          }
          return true;
        }
        LOGW("profilo: refusing to clobber third-party hook on %s in %s",
             symbol, unhook_rec.path.c_str());
        return false;
      }

      if (unhook_rec.direct_patch) {
        if (!plt_direct::restoreSlots(unhook_rec.slots, unhook_rec.original,
                                      unhook_rec.replacement, true)) {
          LOGE("profilo: cannot restore direct %s slot in %s", symbol,
               unhook_rec.path.c_str());
          return false;
        }
        {
          ProfiloLock lk;
          g_records.erase(key);
        }
        if (original) {
          __atomic_store_n(original, unhook_rec.replacement, __ATOMIC_RELEASE);
        }
        return true;
      }

      const std::string unhook_selector =
          makeProfiloLibSelector(unhook_rec.path, unhook_rec.load_bias);
      auto runUnhookOpLocked = [&]() -> std::pair<bool, std::pair<int, int>> {
        plt_hook_spec spec(symbol, unhook_rec.replacement, true);
        try {
          const int f = unhook_single_lib(unhook_selector.c_str(), &spec, 1);
          return {true, {f, spec.hook_result}};
        } catch (const std::exception& error) {
          LOGE("profilo: unhook %s in %s threw: %s", symbol,
               unhook_rec.path.c_str(), error.what());
          return {false, {1, 0}};
        } catch (...) {
          LOGE("profilo: unhook %s in %s threw an unknown error", symbol,
               unhook_rec.path.c_str());
          return {false, {1, 0}};
        }
      };

      std::pair<bool, std::pair<int, int>> res{false, {1, 0}};
      int failures = 1;
      int hook_result = 0;
      {
        ProfiloOpLock op_lk;
        res = runUnhookOpLocked();
        failures = res.first ? res.second.first : 1;
        hook_result = res.first ? res.second.second : 0;
        if (res.first && failures == 0 && hook_result == 0 &&
            anySlotStillHooked(unhook_rec.slots, unhook_rec.replacement)) {
          refresh_shared_libs();
          znn_profilo_register_image(unhook_rec.base, unhook_rec.load_bias,
                                     unhook_rec.path.c_str());
          res = runUnhookOpLocked();
          failures = res.first ? res.second.first : 1;
          hook_result = res.first ? res.second.second : 0;
        }
      }
      if (!res.first || failures != 0 ||
          anySlotStillHooked(unhook_rec.slots, unhook_rec.replacement)) {
        const auto remaining_slots = plt_direct::filterSlotsEqual(
            unhook_rec.slots, unhook_rec.replacement);
        if (remaining_slots.empty() ||
            plt_direct::restoreSlots(remaining_slots, unhook_rec.original,
                                     unhook_rec.replacement, true)) {
          {
            ProfiloOpLock op_lk;
            dropUnloadedHooksOpLocked(unhook_rec);
          }
          {
            ProfiloLock lk;
            g_records.erase(key);
          }
          if (original) {
            __atomic_store_n(original, unhook_rec.replacement,
                             __ATOMIC_RELEASE);
          }
          return true;
        }
        if (!anySlotStillHooked(unhook_rec.slots, unhook_rec.replacement)) {
          {
            ProfiloOpLock op_lk;
            dropUnloadedHooksOpLocked(unhook_rec);
          }
          ProfiloLock lk;
          g_records.erase(key);
        }
        LOGE("profilo: cannot restore %s slot in %s", symbol,
             unhook_rec.path.c_str());
        return false;
      }
      if (hook_result == 0) {
        LOGW("profilo: %s in %s no longer has hook, dropping record", symbol,
             unhook_rec.path.c_str());
      }
      {
        ProfiloLock lk;
        g_records.erase(key);
      }
      if (original) {
        __atomic_store_n(original, unhook_rec.replacement, __ATOMIC_RELEASE);
      }
      return true;
    }

    if (process::pathHasDuplicateHeaderMapping(
            target->maps_path, target->base, target->file_offset,
            target->vma_start, target->vma_end, target->file_size) ||
        (caller_path.find('/') == std::string::npos &&
         process::hasDuplicateBasenameHeaderMapping(
             target->linker_path, target->base, target->file_offset,
             target->vma_start, target->vma_end, target->file_size))) {
      LOGE("profilo: pltHook %s refused because %s is loaded multiple times",
           symbol, target->maps_path ? target->maps_path : caller_path.c_str());
      return false;
    }

    const auto scan =
        elfscan::inspectSymbolSlots(target->base, target->load_bias, symbol);
    if (!scan.valid_elf || scan.has_invalid_relent ||
        scan.android_packed_error || scan.has_unresolved_plt_slots ||
        !scan.nonzero_addend_slots.empty() || scan.slots.empty()) {
      LOGE("profilo: ELF slot validation failed for %s in %s", symbol,
           caller_path.c_str());
      return false;
    }
    bool scan_consistent =
        !scan.values.empty() && scan.values.front() != nullptr;
    for (size_t i = 1; scan_consistent && i < scan.values.size(); ++i) {
      if (scan.values[i] != scan.values.front()) scan_consistent = false;
    }
    if (!scan_consistent) {
      LOGE("profilo: inconsistent or null GOT slot values for %s in %s", symbol,
           caller_path.c_str());
      return false;
    }
    bool has_high_lp32_slot = false;
    if constexpr (sizeof(void*) == 4) {
      for (uintptr_t s : scan.slots) {
        if (s >= 0x80000000u) {
          has_high_lp32_slot = true;
          break;
        }
      }
    }
    if (target->inode == 0 || scan.has_anon_slot_vma ||
        scan.has_compat_exec_slots || scan.has_non_jmprel_slots ||
        has_high_lp32_slot || std::strchr(symbol, '@') != nullptr) {
      void* direct_orig = scan.values.front();
      void* const prior_caller_orig =
          original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
      if (original) __atomic_store_n(original, direct_orig, __ATOMIC_RELEASE);
      if (!plt_direct::patchScannedSlots(scan, replacement, true,
                                         &direct_orig)) {
        if (original) {
          __atomic_store_n(original, prior_caller_orig, __ATOMIC_RELEASE);
        }
        LOGE("profilo: direct compat patch failed for %s in %s", symbol,
             caller_path.c_str());
        return false;
      }
      if (original && direct_orig != scan.values.front()) {
        __atomic_store_n(original, direct_orig, __ATOMIC_RELEASE);
      }
      ProfiloLock lk;
      g_records.emplace(
          key,
          Record{target->caller_base, target->base, target->load_bias,
                 target->dev, target->inode, target->file_offset, caller_path,
                 symbol, replacement, direct_orig, scan.slots, true, false});
      return true;
    }

    const std::string lib_selector =
        makeProfiloLibSelector(caller_path, target->load_bias);
    void* previous = nullptr;
    std::vector<uintptr_t> slot_addrs;
    {
      ProfiloOpLock op_lk;
      auto lib = facebook::linker::sharedLib(lib_selector.c_str());
      if (!lib.success || (target->load_bias != 0 &&
                           lib.data.getLoadBias() != target->load_bias)) {
        refresh_shared_libs();
        znn_profilo_register_image(target->base, target->load_bias,
                                   caller_path.c_str());
        lib = facebook::linker::sharedLib(lib_selector.c_str());
      }
      if (!lib.success) {
        LOGE("profilo: no linker data for %s (base %p)", caller_path.c_str(),
             reinterpret_cast<void*>(target->base));
        return false;
      }
      const uintptr_t load_bias = lib.data.getLoadBias();
      if (target->load_bias != 0 && load_bias != target->load_bias) {
        LOGE("profilo: %s resolved to load_bias %p, expected %p",
             caller_path.c_str(), reinterpret_cast<void*>(load_bias),
             reinterpret_cast<void*>(target->load_bias));
        return false;
      }

      auto* const elf_symbol = lib.data.find_symbol_by_name(symbol);
      if (!elf_symbol) {
        LOGE("profilo: no symbol %s in %s", symbol, caller_path.c_str());
        return false;
      }
      const auto slots = lib.data.get_plt_relocations(elf_symbol);
      if (slots.empty()) {
        LOGE("profilo: no PLT relocation for %s in %s", symbol,
             caller_path.c_str());
        return false;
      }
      if (!allSlotsPatchable(slots)) {
        LOGE("profilo: refusing %s in %s because GOT page protection is unsafe",
             symbol, caller_path.c_str());
        return false;
      }

      previous = __atomic_load_n(slots.front(), __ATOMIC_ACQUIRE);
      if (!previous) {
        LOGE("profilo: %s resolved to null slot in %s", symbol,
             caller_path.c_str());
        return false;
      }
      for (void** slot : slots) {
        if (__atomic_load_n(slot, __ATOMIC_ACQUIRE) != previous) {
          LOGE("profilo: slots for %s in %s have mismatched originals", symbol,
               caller_path.c_str());
          return false;
        }
      }

      slot_addrs.reserve(slots.size());
      for (void** slot : slots) {
        slot_addrs.push_back(reinterpret_cast<uintptr_t>(slot));
      }

      void* const prior_caller_orig =
          original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
      if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);

      plt_hook_spec spec(symbol, replacement, true);
      int failures = 0;
      bool threw = false;
      try {
        failures = hook_single_lib(lib_selector.c_str(), &spec, 1);
      } catch (const std::exception& error) {
        LOGE("profilo: pltHook %s in %s threw: %s", symbol, caller_path.c_str(),
             error.what());
        threw = true;
      } catch (...) {
        LOGE("profilo: pltHook %s in %s threw an unknown error", symbol,
             caller_path.c_str());
        threw = true;
      }
      if (threw || failures != 0 || spec.hook_result == 0) {
        if (!threw) {
          LOGE("profilo: pltHook %s in %s failed (%d errors, %d slots)", symbol,
               caller_path.c_str(), failures, spec.hook_result);
        }
        restoreQuietlyOpLocked(lib_selector, symbol, replacement);
        Record cleanup_rec{target->caller_base, target->base,
                           target->load_bias,   target->dev,
                           target->inode,       target->file_offset,
                           caller_path,         symbol,
                           replacement,         previous,
                           slot_addrs};
        dropUnloadedHooksOpLocked(cleanup_rec);
        if (original && !anySlotStillHooked(slot_addrs, replacement)) {
          __atomic_store_n(original, prior_caller_orig, __ATOMIC_RELEASE);
        }
        return false;
      }
    }

    ProfiloLock lk;
    g_records.emplace(
        key, Record{target->caller_base, target->base, target->load_bias,
                    target->dev, target->inode, target->file_offset,
                    caller_path, symbol, replacement, previous,
                    std::move(slot_addrs), false, false});
    return true;
  } catch (const std::exception& error) {
    LOGE("profilo: pltHook %s failed: %s", symbol, error.what());
  } catch (...) {
    LOGE("profilo: pltHook %s failed with an unknown error", symbol);
  }
  return false;
}

const PltBackendVtable kProfiloVtable = {
    kBackendAbiVersion, kCapSupportsUnhook, "profilo", profiloInit, profiloHook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::PltBackendVtable*
znn_plt_backend_query() {
  return &znn::hook::backend::kProfiloVtable;
}
