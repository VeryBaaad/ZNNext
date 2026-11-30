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

#include <pthread.h>
#include <ur/capi.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "hook/backend.h"
#include "hook/plt_direct_patch.h"
#include "hook/plt_elf_scan.h"
#include "log.h"
#include "process/self.h"

#if defined(ZNN_BUILD_INLINE_PLUGIN)
extern "C" void znn_urhook_evict_target(uintptr_t target);
extern "C" void znn_urhook_abort_unactivated(uintptr_t target);
#endif
#if defined(ZNN_BUILD_PLT_PLUGIN)
extern "C" void znn_ur_plthook_destroy_no_restore(ur_plthook_t* hook);
#endif

namespace znn::hook::backend {

#if defined(ZNN_BUILD_INLINE_PLUGIN)
namespace {

constexpr size_t kMinTargetBytes = 16;

struct InlineRecord {
  ur_inline_hook_t* handle = nullptr;
  int orig_prot = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uintptr_t map_offset = 0;
};

pthread_mutex_t g_inline_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_inline_atfork_once;
std::map<uintptr_t, InlineRecord> g_inline_records;
std::vector<ur_inline_hook_t*> g_retired_inline;

struct InlineLock {
  InlineLock() { pthread_mutex_lock(&g_inline_mutex); }
  ~InlineLock() { pthread_mutex_unlock(&g_inline_mutex); }
  InlineLock(const InlineLock&) = delete;
  InlineLock& operator=(const InlineLock&) = delete;
};

void inlineAtforkPrepare() { pthread_mutex_lock(&g_inline_mutex); }
void inlineAtforkParent() { pthread_mutex_unlock(&g_inline_mutex); }
void inlineAtforkChild() { pthread_mutex_unlock(&g_inline_mutex); }

void ensureInlineAtforkRegistered() {
  std::call_once(g_inline_atfork_once, [] {
    (void)pthread_atfork(inlineAtforkPrepare, inlineAtforkParent,
                         inlineAtforkChild);
  });
}

uintptr_t canonicalInlineAddr(void* target) {
  uintptr_t addr = reinterpret_cast<uintptr_t>(target);
#if defined(__arm__)
  addr &= ~static_cast<uintptr_t>(1);
#endif
  return addr;
}

bool captureInlineCodeIdentity(uintptr_t code_addr, dev_t* out_dev,
                               uint64_t* out_inode, uintptr_t* out_offset) {
  const auto maps = process::parseMaps("self");
  for (const auto& m : maps) {
    if (code_addr >= m.start && code_addr < m.end) {
      *out_dev = m.dev;
      *out_inode = m.inode;
      *out_offset = m.offset + (code_addr - m.start);
      return true;
    }
  }
  return false;
}

bool urhookInlineInit() {
  ensureInlineAtforkRegistered();
  if (!process::probeAnonymousExecmem()) {
    LOGE("urhook: anonymous executable memory is unavailable");
    return false;
  }
  return true;
}

bool urhookInlineHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!urhookInlineInit()) return false;
  try {
    const uintptr_t key = reinterpret_cast<uintptr_t>(target);
    const uintptr_t code_addr = canonicalInlineAddr(target);
    InlineLock lk;
    int prot = 0;
    bool exec = false;
    if (!process::findMemoryProtection(code_addr, kMinTargetBytes, &prot,
                                       &exec) ||
        !exec) {
      LOGE("urhook: target %p is not mapped executable", target);
      return false;
    }

    dev_t dev = 0;
    uint64_t inode = 0;
    uintptr_t map_offset = 0;
    if (!captureInlineCodeIdentity(code_addr, &dev, &inode, &map_offset)) {
      return false;
    }

    const auto existing = g_inline_records.find(key);
    if (existing != g_inline_records.end()) {
      if (existing->second.dev == dev && existing->second.inode == inode &&
          existing->second.map_offset == map_offset) {
        LOGE("urhook: inlineHook %p failed: already hooked", target);
        return false;
      }
      znn_urhook_evict_target(key);
      g_retired_inline.push_back(existing->second.handle);
      g_inline_records.erase(existing);
    }

    ur_inline_hook_t* handle = nullptr;
    if (ur_inline_hook_create(key, replacement, 0, &handle) != UR_STATUS_OK ||
        !handle) {
      LOGE("urhook: inlineHook %p failed", target);
      return false;
    }

    void* trampoline = ur_inline_hook_get_trampoline(handle);
    if (!trampoline) {
      ur_inline_hook_destroy(handle);
      LOGE("urhook: inlineHook %p failed: no trampoline", target);
      return false;
    }

    void* const prior_caller =
        original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
    if (original) __atomic_store_n(original, trampoline, __ATOMIC_RELEASE);

    (void)process::recordCodeEntryBti(code_addr);
    if (ur_inline_hook_enable(handle) != UR_STATUS_OK) {
      if (original) __atomic_store_n(original, prior_caller, __ATOMIC_RELEASE);
      znn_urhook_abort_unactivated(key);
      ur_inline_hook_destroy(handle);
      LOGE("urhook: inlineHook %p enable failed", target);
      return false;
    }
    process::applyCodePageProtection(code_addr, kMinTargetBytes, prot, false,
                                     false);

    g_inline_records.emplace(
        key, InlineRecord{handle, prot, dev, inode, map_offset});
    return true;
  } catch (...) {
    LOGE("urhook: inlineHook %p failed with an exception", target);
    return false;
  }
}

bool urhookInlineUnhook(void* target) {
  if (!target) return false;
  ensureInlineAtforkRegistered();
  try {
    const uintptr_t key = reinterpret_cast<uintptr_t>(target);
    const uintptr_t code_addr = canonicalInlineAddr(target);
    InlineLock lk;
    const auto it = g_inline_records.find(key);
    if (it == g_inline_records.end()) {
      LOGE("urhook: inlineUnhook %p failed: not hooked", target);
      return false;
    }

    dev_t dev = 0;
    uint64_t inode = 0;
    uintptr_t map_offset = 0;
    int live_prot = 0;
    bool exec = false;
    const bool still_same =
        process::findMemoryProtection(code_addr, 4, &live_prot, &exec) &&
        exec &&
        captureInlineCodeIdentity(code_addr, &dev, &inode, &map_offset) &&
        dev == it->second.dev && inode == it->second.inode &&
        map_offset == it->second.map_offset;
    if (!still_same) {
      LOGW("urhook: target %p image was unloaded, dropping hook state", target);
      znn_urhook_evict_target(key);
      g_retired_inline.push_back(it->second.handle);
      g_inline_records.erase(it);
      return true;
    }
    if (!process::isSingleThreadedSelf()) {
      LOGE("urhook: inlineUnhook %p refused in multi-threaded process", target);
      return false;
    }

    if (ur_inline_hook_disable(it->second.handle) != UR_STATUS_OK) {
      LOGE("urhook: inlineUnhook %p failed", target);
      return false;
    }
    // Retain the hook object so its trampoline mapping stays alive for
    // in-flight callers instead of munmap-ing under active threads.
    g_retired_inline.push_back(it->second.handle);
    g_inline_records.erase(it);
    return true;
  } catch (...) {
    LOGE("urhook: inlineUnhook %p failed with an exception", target);
    return false;
  }
}

const InlineBackendVtable kUrHookInlineVtable = {
    kBackendAbiVersion, kCapSupportsUnhook | kCapRequiresSingleThread,
    "urhook",           urhookInlineInit,
    urhookInlineHook,   urhookInlineUnhook,
};

}  // namespace
#endif  // ZNN_BUILD_INLINE_PLUGIN

#if defined(ZNN_BUILD_PLT_PLUGIN)
namespace {

struct PltRecord {
  uintptr_t caller_base = 0;
  uintptr_t base = 0;
  uintptr_t load_bias = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t file_offset = 0;
  std::string path;
  std::string symbol;
  ur_plthook_t* handle = nullptr;
  void* original = nullptr;
  void* current = nullptr;
  bool unhooking = false;
  bool direct_patch = false;
  std::vector<uintptr_t> slots;
};

pthread_mutex_t g_plt_op_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_plt_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_plt_atfork_once;
std::atomic<bool> g_plt_fork_dirty{false};
std::map<std::string, PltRecord> g_plt_records;

struct PltOpLock {
  PltOpLock() { pthread_mutex_lock(&g_plt_op_mutex); }
  ~PltOpLock() { pthread_mutex_unlock(&g_plt_op_mutex); }
  PltOpLock(const PltOpLock&) = delete;
  PltOpLock& operator=(const PltOpLock&) = delete;
};

struct PltLock {
  PltLock() {
    pthread_mutex_lock(&g_plt_mutex);
    if (g_plt_fork_dirty.exchange(false, std::memory_order_acq_rel)) {
      for (auto& kv : g_plt_records) {
        kv.second.unhooking = false;
      }
    }
  }
  ~PltLock() { pthread_mutex_unlock(&g_plt_mutex); }
  PltLock(const PltLock&) = delete;
  PltLock& operator=(const PltLock&) = delete;
};

void pltAtforkPrepare() {
  pthread_mutex_lock(&g_plt_op_mutex);
  pthread_mutex_lock(&g_plt_mutex);
}
void pltAtforkParent() {
  pthread_mutex_unlock(&g_plt_mutex);
  pthread_mutex_unlock(&g_plt_op_mutex);
}
void pltAtforkChild() {
  g_plt_fork_dirty.store(true, std::memory_order_relaxed);
  pthread_mutex_unlock(&g_plt_mutex);
  pthread_mutex_unlock(&g_plt_op_mutex);
}

void ensurePltAtforkRegistered() {
  std::call_once(g_plt_atfork_once, [] {
    (void)pthread_atfork(pltAtforkPrepare, pltAtforkParent, pltAtforkChild);
  });
}

std::string pltRecordKey(const PltTarget& target, const char* symbol) {
  std::string key = std::to_string(target.base);
  key += '\x01';
  key += target.linker_path ? target.linker_path : "";
  key += '\x01';
  key += symbol;
  return key;
}

bool matchesTargetBase(const PltRecord& rec, const PltTarget& target) {
  return rec.base == target.base ||
         (target.caller_base != 0 && (rec.caller_base == target.caller_base ||
                                      rec.base == target.caller_base));
}

bool urhookPltInit() {
  ensurePltAtforkRegistered();
  return true;
}

bool urhookPltHook(const PltTarget* target, const char* symbol,
                   void* replacement, void** original) {
  if (!target || target->base == 0 || !symbol || !symbol[0] || !replacement) {
    return false;
  }
  ensurePltAtforkRegistered();
  try {
    const bool has_path = (target->linker_path && target->linker_path[0]);
    const std::string caller_path = has_path ? target->linker_path : "";
    const bool target_live =
        has_path &&
        elfscan::isImageStillLive(target->base, target->load_bias, target->dev,
                                  target->inode, target->file_offset);
    std::string key = pltRecordKey(*target, symbol);
    ur_plthook_t* unhook_handle = nullptr;
    bool unhook_direct = false;
    bool unhook_same_instance = false;
    void* unhook_prev = nullptr;
    PltRecord snapshot{};
    bool stale_evict_only = false;
    {
      PltLock lk;
      auto sameUrhookInstance = [&](const PltRecord& rec) {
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
      auto it = g_plt_records.end();
      if (target->caller_base != 0 && target->caller_base != target->base) {
        for (auto scan_it = g_plt_records.begin();
             scan_it != g_plt_records.end(); ++scan_it) {
          const PltRecord& scan_rec = scan_it->second;
          if (scan_rec.symbol == symbol &&
              (scan_rec.base == target->caller_base ||
               scan_rec.caller_base == target->caller_base) &&
              !sameUrhookInstance(scan_rec)) {
            it = scan_it;
            key = scan_it->first;
            break;
          }
        }
      }
      if (it == g_plt_records.end()) {
        it = g_plt_records.find(key);
      }
      if (it == g_plt_records.end()) {
        for (auto scan_it = g_plt_records.begin();
             scan_it != g_plt_records.end(); ++scan_it) {
          if (scan_it->second.symbol == symbol &&
              matchesTargetBase(scan_it->second, *target) &&
              !sameUrhookInstance(scan_it->second)) {
            it = scan_it;
            key = scan_it->first;
            break;
          }
        }
      }
      if (it != g_plt_records.end()) {
        PltRecord& record = it->second;
        if (record.unhooking) {
          LOGE("urhook: pltHook %s on base %p has an unhook in flight", symbol,
               reinterpret_cast<void*>(target->base));
          return false;
        }
        const bool same_instance = sameUrhookInstance(record);
        if (!same_instance) {
          record.unhooking = true;
          unhook_handle = record.handle;
          unhook_direct = record.direct_patch;
          unhook_same_instance = false;
          unhook_prev = record.current;
          snapshot = record;
          stale_evict_only = (replacement != record.original);
        } else {
          if (replacement != record.original) {
            LOGE(
                "urhook: pltHook %s on base %p is already hooked, unhook first",
                symbol, reinterpret_cast<void*>(target->base));
            return false;
          }
          if (target->caller_base != 0 &&
              target->caller_base != record.caller_base &&
              target->caller_base != record.base) {
            LOGE("urhook: refusing interior-address unhook of %s on base %p",
                 symbol, reinterpret_cast<void*>(record.base));
            return false;
          }
          record.unhooking = true;
          unhook_handle = record.handle;
          unhook_direct = record.direct_patch;
          unhook_same_instance = true;
          unhook_prev = record.current;
          snapshot = record;
        }
      }
    }

    if (unhook_handle || unhook_direct) {
      const bool still_live =
          unhook_same_instance &&
          elfscan::isImageStillLive(snapshot.base, snapshot.load_bias,
                                    snapshot.dev, snapshot.inode,
                                    snapshot.file_offset);
      if (unhook_direct) {
        if (still_live && !stale_evict_only) {
          if (!plt_direct::allSlotsEqual(snapshot.slots, snapshot.current)) {
            if (plt_direct::anySlotEquals(snapshot.slots, snapshot.current)) {
              PltLock lk;
              auto it = g_plt_records.find(key);
              if (it != g_plt_records.end()) it->second.unhooking = false;
              LOGW("urhook: refusing to clobber third-party hook on %s",
                   symbol);
              return false;
            }
          } else if (!plt_direct::restoreSlots(snapshot.slots,
                                               snapshot.original,
                                               snapshot.current, true)) {
            PltLock lk;
            auto it = g_plt_records.find(key);
            if (it != g_plt_records.end()) it->second.unhooking = false;
            LOGE("urhook: pltHook %s cannot restore direct compat slot",
                 symbol);
            return false;
          }
        }
        PltLock lk;
        g_plt_records.erase(key);
      } else if (still_live && !stale_evict_only) {
        bool externally_overwritten = false;
        if (!snapshot.slots.empty() &&
            !plt_direct::allSlotsEqual(snapshot.slots, snapshot.current)) {
          if (plt_direct::anySlotEquals(snapshot.slots, snapshot.current)) {
            PltLock lk;
            auto it = g_plt_records.find(key);
            if (it != g_plt_records.end()) it->second.unhooking = false;
            LOGW("urhook: refusing to clobber third-party hook on %s", symbol);
            return false;
          }
          externally_overwritten = true;
          LOGW("urhook: %s slot already changed by another owner", symbol);
        }
        PltOpLock op_lk;
        if (externally_overwritten) {
          znn_ur_plthook_destroy_no_restore(unhook_handle);
          PltLock lk;
          g_plt_records.erase(key);
        } else {
          const ur_status_t unhook_status =
              ur_plthook_unhook_symbol(unhook_handle, symbol);
          if (unhook_status != UR_STATUS_OK) {
            PltLock lk;
            auto it = g_plt_records.find(key);
            if (it != g_plt_records.end()) it->second.unhooking = false;
            LOGE("urhook: pltHook %s cannot restore base %p", symbol,
                 reinterpret_cast<void*>(target->base));
            return false;
          }
          ur_plthook_destroy(unhook_handle);
          PltLock lk;
          g_plt_records.erase(key);
        }
      } else {
        if (!stale_evict_only) {
          LOGW("urhook: image at %p was unloaded, dropping hook record for %s",
               reinterpret_cast<void*>(snapshot.base), symbol);
        }
        PltOpLock op_lk;
        if (unhook_handle) {
          znn_ur_plthook_destroy_no_restore(unhook_handle);
        }
        PltLock lk;
        g_plt_records.erase(key);
      }
      if (!stale_evict_only) {
        if (original) {
          __atomic_store_n(original, unhook_prev, __ATOMIC_RELEASE);
        }
        return true;
      }
      key = pltRecordKey(*target, symbol);
    }

    if (!target_live) {
      return false;
    }

    const auto scan =
        elfscan::inspectSymbolSlots(target->base, target->load_bias, symbol);
    if (!scan.valid_elf || scan.has_invalid_relent ||
        scan.android_packed_error || scan.has_unresolved_plt_slots ||
        !scan.nonzero_addend_slots.empty() || scan.slots.empty() ||
        scan.values.empty() || scan.values.front() == nullptr) {
      LOGE("urhook: pltHook %s ELF slot validation failed at base %p", symbol,
           reinterpret_cast<void*>(target->base));
      return false;
    }
    for (size_t i = 1; i < scan.values.size(); ++i) {
      if (scan.values[i] != scan.values.front()) {
        LOGE("urhook: slots for %s at base %p have mismatched originals",
             symbol, reinterpret_cast<void*>(target->base));
        return false;
      }
    }
    if (scan.has_compat_exec_slots || scan.has_non_jmprel_slots ||
        std::strchr(symbol, '@') != nullptr) {
      void* direct_orig = scan.values.front();
      void* const prior_caller =
          original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
      PltLock lk;
      if (g_plt_records.find(key) != g_plt_records.end()) {
        LOGE("urhook: pltHook %s on base %p is already hooked, unhook first",
             symbol, reinterpret_cast<void*>(target->base));
        return false;
      }
      if (original) __atomic_store_n(original, direct_orig, __ATOMIC_RELEASE);
      if (!plt_direct::patchScannedSlots(scan, replacement, true,
                                         &direct_orig)) {
        if (original)
          __atomic_store_n(original, prior_caller, __ATOMIC_RELEASE);
        LOGE("urhook: pltHook %s direct compat patch failed at base %p", symbol,
             reinterpret_cast<void*>(target->base));
        return false;
      }
      if (original && direct_orig != scan.values.front()) {
        __atomic_store_n(original, direct_orig, __ATOMIC_RELEASE);
      }
      g_plt_records.emplace(
          key, PltRecord{target->caller_base, target->base, target->load_bias,
                         target->dev, target->inode, target->file_offset,
                         caller_path, symbol, nullptr, direct_orig, replacement,
                         false, true, scan.slots});
      return true;
    }

    PltOpLock op_lk;
    ur_plthook_t* handle = nullptr;
    if (ur_plthook_create_from_base(target->base, &handle) != UR_STATUS_OK ||
        !handle || !ur_plthook_is_valid(handle)) {
      if (handle) znn_ur_plthook_destroy_no_restore(handle);
      LOGE("urhook: pltHook %s cannot parse ELF at base %p", symbol,
           reinterpret_cast<void*>(target->base));
      return false;
    }

    bool duplicate = false;
    bool hook_failed = false;
    bool null_resolved = false;
    void* const prior_caller =
        original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
    {
      PltLock lk;
      if (g_plt_records.find(key) != g_plt_records.end()) {
        duplicate = true;
      } else {
        void* backup = nullptr;
        if (ur_plthook_hook_symbol(handle, symbol, replacement,
                                   original ? original : &backup) !=
            UR_STATUS_OK) {
          hook_failed = true;
        } else {
          void* const resolved =
              original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : backup;
          if (!resolved) {
            null_resolved = true;
          } else {
            g_plt_records.emplace(
                key,
                PltRecord{target->caller_base, target->base, target->load_bias,
                          target->dev, target->inode, target->file_offset,
                          caller_path, symbol, handle, resolved, replacement,
                          false, false, scan.slots});
            return true;
          }
        }
      }
    }

    if (duplicate) {
      znn_ur_plthook_destroy_no_restore(handle);
      LOGE("urhook: pltHook %s on base %p is already hooked, unhook first",
           symbol, reinterpret_cast<void*>(target->base));
      return false;
    }
    if (hook_failed) {
      znn_ur_plthook_destroy_no_restore(handle);
      LOGE("urhook: pltHook %s has no matching relocation at base %p", symbol,
           reinterpret_cast<void*>(target->base));
      return false;
    }
    if (null_resolved) {
      ur_plthook_unhook_symbol(handle, symbol);
      ur_plthook_destroy(handle);
      if (original) __atomic_store_n(original, prior_caller, __ATOMIC_RELEASE);
      LOGE("urhook: pltHook %s resolved to null slot at base %p", symbol,
           reinterpret_cast<void*>(target->base));
      return false;
    }
    return false;
  } catch (...) {
    LOGE("urhook: pltHook %s failed with an exception", symbol);
    return false;
  }
}

const PltBackendVtable kUrHookPltVtable = {
    kBackendAbiVersion, kCapSupportsUnhook, "urhook",
    urhookPltInit,      urhookPltHook,
};

}  // namespace
#endif  // ZNN_BUILD_PLT_PLUGIN

}  // namespace znn::hook::backend

#if defined(ZNN_BUILD_INLINE_PLUGIN)
extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable* znn_inline_backend_query() {
  return &znn::hook::backend::kUrHookInlineVtable;
}
#endif

#if defined(ZNN_BUILD_PLT_PLUGIN)
extern "C" __attribute__((visibility("default")))
const znn::hook::backend::PltBackendVtable* znn_plt_backend_query() {
  return &znn::hook::backend::kUrHookPltVtable;
}
#endif
