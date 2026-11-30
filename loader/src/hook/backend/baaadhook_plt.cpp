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

#include <bhplt.h>
#include <pthread.h>

#include <atomic>
#include <cstdint>
#include <cstring>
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

namespace znn::hook::backend {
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
  void* replacement = nullptr;
  void* original = nullptr;
  std::vector<uintptr_t> slots;
  bool direct_patch = false;
};

pthread_rwlock_t g_plt_op_rwlock = PTHREAD_RWLOCK_INITIALIZER;
pthread_mutex_t g_plt_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_plt_atfork_once;
std::atomic<bool> g_plt_fork_dirty{false};
uint64_t g_plt_fork_epoch = 0;
thread_local uint32_t t_plt_op_depth = 0;
std::map<std::string, PltRecord> g_plt_records;
std::set<std::string> g_plt_in_flight;
std::set<std::pair<std::string, std::string>> g_plt_dirty_upstream_syms;

struct PltOpReadLock {
  uint64_t epoch;
  PltOpReadLock()
      : epoch(__atomic_load_n(&g_plt_fork_epoch, __ATOMIC_RELAXED)) {
    if (t_plt_op_depth++ == 0) pthread_rwlock_rdlock(&g_plt_op_rwlock);
  }
  ~PltOpReadLock() {
    if (__atomic_load_n(&g_plt_fork_epoch, __ATOMIC_RELAXED) != epoch) return;
    if (t_plt_op_depth > 0 && --t_plt_op_depth == 0) {
      pthread_rwlock_unlock(&g_plt_op_rwlock);
    }
  }
  PltOpReadLock(const PltOpReadLock&) = delete;
  PltOpReadLock& operator=(const PltOpReadLock&) = delete;
};

struct PltLock {
  PltLock() {
    pthread_mutex_lock(&g_plt_mutex);
    if (g_plt_fork_dirty.exchange(false, std::memory_order_acq_rel)) {
      g_plt_in_flight.clear();
    }
  }
  ~PltLock() { pthread_mutex_unlock(&g_plt_mutex); }
  PltLock(const PltLock&) = delete;
  PltLock& operator=(const PltLock&) = delete;
};

void pltAtforkPrepare() {
  if (t_plt_op_depth == 0) pthread_rwlock_wrlock(&g_plt_op_rwlock);
  pthread_mutex_lock(&g_plt_mutex);
}

void pltAtforkParent() {
  pthread_mutex_unlock(&g_plt_mutex);
  if (t_plt_op_depth == 0) pthread_rwlock_unlock(&g_plt_op_rwlock);
}

void pltAtforkChild() {
  g_plt_fork_dirty.store(true, std::memory_order_relaxed);
  __atomic_add_fetch(&g_plt_fork_epoch, 1, __ATOMIC_RELAXED);
  t_plt_op_depth = 0;
  pthread_mutex_unlock(&g_plt_mutex);
  pthread_rwlock_init(&g_plt_op_rwlock, nullptr);
}

void ensurePltAtforkRegistered() {
  std::call_once(g_plt_atfork_once, [] {
    (void)pthread_atfork(pltAtforkPrepare, pltAtforkParent, pltAtforkChild);
  });
}

std::string basenameOf(const std::string& path) {
  const size_t slash = path.find_last_of('/');
  return slash == std::string::npos ? path : path.substr(slash + 1);
}

void markUpstreamDirtyLocked(const PltRecord& rec) {
  if (!rec.direct_patch && !rec.path.empty() && !rec.symbol.empty()) {
    g_plt_dirty_upstream_syms.emplace(basenameOf(rec.path), rec.symbol);
  }
}

std::string pltRecordKey(const PltTarget& target, const char* symbol) {
  std::string key = std::to_string(target.base);
  key += '\x01';
  key += target.linker_path ? target.linker_path : "";
  key += '\x01';
  key += symbol;
  return key;
}

bool samePltInstance(const PltRecord& rec, const PltTarget& target,
                     const std::string& caller_path, bool image_live) {
  if (!image_live || rec.base != target.base ||
      rec.load_bias != target.load_bias) {
    return false;
  }
  if (!caller_path.empty() && !rec.path.empty() && rec.path != caller_path) {
    return false;
  }
  if (rec.inode == 0 && target.inode == 0) return rec.path == caller_path;
  if (rec.inode == 0 || target.inode == 0) return false;
  return rec.dev == target.dev && rec.inode == target.inode &&
         rec.file_offset == target.file_offset;
}

std::vector<uintptr_t> collectPatchedSlots(const std::vector<uintptr_t>& slots,
                                           void* replacement) {
  std::vector<uintptr_t> patched;
  for (uintptr_t slot_addr : slots) {
    int prot = 0;
    if (!elfscan::isReadableDataSlot(slot_addr, &prot)) continue;
    if (__atomic_load_n(reinterpret_cast<void**>(slot_addr),
                        __ATOMIC_ACQUIRE) == replacement) {
      patched.push_back(slot_addr);
    }
  }
  return patched;
}

bool performPltUnhook(const std::string& key, const PltRecord& rec,
                      const char* symbol, void** original) {
  if (!rec.slots.empty() &&
      !plt_direct::allSlotsEqual(rec.slots, rec.replacement)) {
    if (plt_direct::anySlotEquals(rec.slots, rec.replacement)) {
      LOGW("baaadhook: refusing to clobber third-party hook on %s in %s",
           symbol, rec.path.c_str());
      return false;
    }
    LOGW("baaadhook: %s slot in %s already changed by another owner", symbol,
         rec.path.c_str());
    PltLock lk;
    markUpstreamDirtyLocked(rec);
    g_plt_records.erase(key);
    if (original) {
      __atomic_store_n(original, rec.replacement, __ATOMIC_RELEASE);
    }
    return true;
  }
  if (rec.direct_patch) {
    if (!plt_direct::restoreSlots(rec.slots, rec.original, rec.replacement,
                                  true)) {
      LOGE("baaadhook: pltHook %s cannot restore direct slot in %s", symbol,
           rec.path.c_str());
      return false;
    }
  } else {
    const int status = bh_plt_unhook(rec.path.c_str(), symbol, rec.replacement);
    if (status < 0 ||
        !collectPatchedSlots(rec.slots, rec.replacement).empty()) {
      LOGE("baaadhook: pltHook %s cannot restore slot in %s", symbol,
           rec.path.c_str());
      return false;
    }
  }
  PltLock lk;
  g_plt_records.erase(key);
  if (original) __atomic_store_n(original, rec.replacement, __ATOMIC_RELEASE);
  return true;
}

bool baaadhookPltInit() {
  ensurePltAtforkRegistered();
  return true;
}

bool baaadhookPltHook(const PltTarget* target, const char* symbol,
                      void* replacement, void** original) {
  if (!target || target->base == 0 || !symbol || !symbol[0] || !replacement) {
    return false;
  }
  ensurePltAtforkRegistered();
  PltOpReadLock op_lock;

  const std::string caller_path =
      (target->linker_path && target->linker_path[0]) ? target->linker_path
                                                      : "";
  const std::string caller_base_name = basenameOf(caller_path);
  std::string key = pltRecordKey(*target, symbol);
  const bool image_live =
      !caller_path.empty() &&
      elfscan::isImageStillLive(target->base, target->load_bias, target->dev,
                                target->inode, target->file_offset);

  bool is_unhook = false;
  bool upstream_dirty = false;
  PltRecord unhook_rec{};
  {
    PltLock lk;
    auto it = g_plt_records.end();
    if (target->caller_base != 0 && target->caller_base != target->base) {
      for (auto s = g_plt_records.begin(); s != g_plt_records.end(); ++s) {
        if (s->second.symbol == symbol &&
            (s->second.base == target->caller_base ||
             s->second.caller_base == target->caller_base) &&
            !samePltInstance(s->second, *target, caller_path, image_live)) {
          it = s;
          key = s->first;
          break;
        }
      }
    }
    if (it == g_plt_records.end() && !caller_path.empty()) {
      it = g_plt_records.find(key);
    }
    if (it == g_plt_records.end()) {
      for (auto s = g_plt_records.begin(); s != g_plt_records.end(); ++s) {
        const bool base_match =
            s->second.base == target->base ||
            (target->caller_base != 0 &&
             (s->second.caller_base == target->caller_base ||
              s->second.base == target->caller_base));
        if (s->second.symbol == symbol && base_match &&
            !samePltInstance(s->second, *target, caller_path, image_live)) {
          it = s;
          key = s->first;
          break;
        }
      }
    }
    if (g_plt_in_flight.find(key) != g_plt_in_flight.end()) {
      LOGE("baaadhook: pltHook %s on %s is already in flight", symbol,
           caller_path.empty() ? "(unloaded)" : caller_path.c_str());
      return false;
    }
    if (it != g_plt_records.end()) {
      if (!samePltInstance(it->second, *target, caller_path, image_live)) {
        markUpstreamDirtyLocked(it->second);
        if (replacement == it->second.original) {
          LOGW("baaadhook: %s image was unloaded, dropping hook record for %s",
               it->second.path.c_str(), symbol);
          void* const previous = it->second.replacement;
          g_plt_records.erase(it);
          if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
          return true;
        }
        g_plt_records.erase(it);
        if (!image_live || caller_path.empty()) return false;
        key = pltRecordKey(*target, symbol);
        if (g_plt_in_flight.find(key) != g_plt_in_flight.end()) return false;
      } else {
        if (replacement != it->second.original) {
          LOGE("baaadhook: pltHook %s on %s is already hooked, unhook first",
               symbol, it->second.path.c_str());
          return false;
        }
        if (target->caller_base != 0 &&
            target->caller_base != it->second.caller_base &&
            target->caller_base != it->second.base) {
          LOGE("baaadhook: refusing interior-address unhook of %s on %s",
               symbol, it->second.path.c_str());
          return false;
        }
        is_unhook = true;
        unhook_rec = it->second;
      }
    } else if (!image_live || caller_path.empty()) {
      return false;
    }

    if (!is_unhook && !caller_base_name.empty()) {
      for (auto s = g_plt_records.begin(); s != g_plt_records.end();) {
        const PltRecord& rec = s->second;
        if (!rec.direct_patch && rec.symbol == symbol &&
            basenameOf(rec.path) == caller_base_name &&
            g_plt_in_flight.find(s->first) == g_plt_in_flight.end() &&
            !elfscan::isImageStillLive(rec.base, rec.load_bias, rec.dev,
                                       rec.inode, rec.file_offset)) {
          markUpstreamDirtyLocked(rec);
          s = g_plt_records.erase(s);
        } else {
          ++s;
        }
      }
      upstream_dirty =
          g_plt_dirty_upstream_syms.find({caller_base_name, symbol}) !=
          g_plt_dirty_upstream_syms.end();
    }
    g_plt_in_flight.insert(key);
  }
  struct InFlightGuard {
    const std::string& key;
    ~InFlightGuard() {
      PltLock lk;
      g_plt_in_flight.erase(key);
    }
  } in_flight_guard{key};

  if (is_unhook) return performPltUnhook(key, unhook_rec, symbol, original);

  if (process::pathHasDuplicateHeaderMapping(
          target->maps_path, target->base, target->file_offset,
          target->vma_start, target->vma_end, target->file_size) ||
      process::hasDuplicateBasenameHeaderMapping(
          target->linker_path, target->base, target->file_offset,
          target->vma_start, target->vma_end, target->file_size)) {
    LOGE("baaadhook: pltHook %s refused because %s is loaded multiple times",
         symbol, target->maps_path ? target->maps_path : caller_path.c_str());
    return false;
  }

  const auto scan =
      elfscan::inspectSymbolSlots(target->base, target->load_bias, symbol);
  if (!scan.valid_elf || scan.has_invalid_relent || scan.android_packed_error ||
      scan.has_unresolved_plt_slots || !scan.nonzero_addend_slots.empty() ||
      scan.slots.empty() || scan.values.empty() ||
      scan.values.front() == nullptr) {
    LOGE("baaadhook: pltHook %s has no valid resolved relocation slot in %s",
         symbol, caller_path.c_str());
    return false;
  }
  void* const pre_resolved = scan.values.front();
  for (void* v : scan.values) {
    if (v != pre_resolved) {
      LOGE("baaadhook: slots for %s in %s have mismatched originals", symbol,
           caller_path.c_str());
      return false;
    }
  }

  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  if (original) __atomic_store_n(original, pre_resolved, __ATOMIC_RELEASE);

  auto recordInstalled = [&](void* orig_val, std::vector<uintptr_t> slots,
                             bool direct) {
    if (original && orig_val != pre_resolved) {
      __atomic_store_n(original, orig_val, __ATOMIC_RELEASE);
    }
    PltLock lk;
    g_plt_records.emplace(
        key,
        PltRecord{target->caller_base, target->base, target->load_bias,
                  target->dev, target->inode, target->file_offset, caller_path,
                  symbol, replacement, orig_val, std::move(slots), direct});
  };

  auto applyDirectPatch = [&]() -> bool {
    void* direct_orig = pre_resolved;
    if (plt_direct::patchScannedSlots(scan, replacement, true, &direct_orig)) {
      recordInstalled(direct_orig, scan.slots, true);
      return true;
    }
    if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    LOGE("baaadhook: pltHook %s direct patch failed in %s", symbol,
         caller_path.c_str());
    return false;
  };

  if (upstream_dirty || scan.has_compat_exec_slots || target->inode == 0 ||
      scan.has_anon_slot_vma || std::strchr(symbol, '@') != nullptr) {
    return applyDirectPatch();
  }

  void* local_orig = nullptr;
  const int status =
      bh_plt_hook(caller_path.c_str(), symbol, replacement, &local_orig);
  if (status <= 0 || !local_orig) {
    if (status > 0)
      (void)bh_plt_unhook(caller_path.c_str(), symbol, replacement);
    if (original && collectPatchedSlots(scan.slots, replacement).empty()) {
      __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    }
    LOGE("baaadhook: pltHook %s in %s failed: %s", symbol, caller_path.c_str(),
         status < 0 ? bh_plt_strerror(status) : "no matching slot");
    return false;
  }

  if (!plt_direct::allSlotsEqual(scan.slots, replacement)) {
    const int undo = bh_plt_unhook(caller_path.c_str(), symbol, replacement);
    if (undo >= 0 && collectPatchedSlots(scan.slots, replacement).empty()) {
      return applyDirectPatch();
    }
    std::vector<uintptr_t> patched =
        collectPatchedSlots(scan.slots, replacement);
    if (patched.empty()) {
      if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
      return false;
    }
    recordInstalled(local_orig, std::move(patched), false);
    return true;
  }

  recordInstalled(local_orig, scan.slots, false);
  return true;
}

const PltBackendVtable kBaaadHookPltVtable = {
    kBackendAbiVersion, kCapSupportsUnhook, "baaadhook",
    baaadhookPltInit,   baaadhookPltHook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::PltBackendVtable*
znn_plt_backend_query() {
  return &znn::hook::backend::kBaaadHookPltVtable;
}
