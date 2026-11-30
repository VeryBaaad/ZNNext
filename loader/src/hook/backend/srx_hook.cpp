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
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <atomic>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "hook/backend.h"
#include "hook/plt_direct_patch.h"
#include "hook/plt_elf_scan.h"
#include "log.h"
#include "process/self.h"
#include "srx_hook_ffi.h"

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
  uint64_t stub = 0;
  void* replacement = nullptr;
  void* original = nullptr;
  void* hooked_slot_value = nullptr;
  std::vector<uintptr_t> slots;
  bool direct_rela_fallback = false;
};

pthread_mutex_t g_ffi_op_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_atfork_once;
std::atomic<bool> g_fork_child_dirty{false};
bool g_ready = false;
std::map<std::string, PltRecord> g_records;
std::set<std::string> g_in_flight;

void resetForkChildLocked() {
  if (!g_fork_child_dirty.exchange(false, std::memory_order_acq_rel)) return;
  g_in_flight.clear();
}

struct MetaLock {
  MetaLock() {
    pthread_mutex_lock(&g_mutex);
    resetForkChildLocked();
  }
  ~MetaLock() { pthread_mutex_unlock(&g_mutex); }
  MetaLock(const MetaLock&) = delete;
  MetaLock& operator=(const MetaLock&) = delete;
};

struct FfiOpLock {
  FfiOpLock() { pthread_mutex_lock(&g_ffi_op_mutex); }
  ~FfiOpLock() { pthread_mutex_unlock(&g_ffi_op_mutex); }
  FfiOpLock(const FfiOpLock&) = delete;
  FfiOpLock& operator=(const FfiOpLock&) = delete;
};

void srxAtforkPrepare() {
  pthread_mutex_lock(&g_ffi_op_mutex);
  pthread_mutex_lock(&g_mutex);
}

void srxAtforkParent() {
  pthread_mutex_unlock(&g_mutex);
  pthread_mutex_unlock(&g_ffi_op_mutex);
}

void srxAtforkChild() {
  g_fork_child_dirty.store(true, std::memory_order_relaxed);
  pthread_mutex_unlock(&g_mutex);
  pthread_mutex_unlock(&g_ffi_op_mutex);
}

void ensureAtforkRegistered() {
  std::call_once(g_atfork_once, [] {
    (void)pthread_atfork(srxAtforkPrepare, srxAtforkParent, srxAtforkChild);
  });
}

bool isStackFrameSensitiveSymbol(const char* symbol) {
  return strcmp(symbol, "vfork") == 0 || strcmp(symbol, "setjmp") == 0 ||
         strcmp(symbol, "_setjmp") == 0 || strcmp(symbol, "sigsetjmp") == 0 ||
         strcmp(symbol, "longjmp") == 0 || strcmp(symbol, "_longjmp") == 0 ||
         strcmp(symbol, "siglongjmp") == 0;
}

std::string stripDeletedSuffix(const char* path) {
  if (!path) return "";
  std::string out(path);
  constexpr char kDeleted[] = " (deleted)";
  constexpr size_t kDeletedLen = sizeof(kDeleted) - 1;
  if (out.size() > kDeletedLen &&
      out.compare(out.size() - kDeletedLen, kDeletedLen, kDeleted) == 0) {
    out.resize(out.size() - kDeletedLen);
  }
  return out;
}

std::string resolveSrxCallerPath(const PltTarget& target) {
  std::string base_path;
  const bool prefer_linker =
      target.file_offset != 0 ||
      (target.linker_path && strstr(target.linker_path, "!/") != nullptr) ||
      (target.maps_path && (strncmp(target.maps_path, "/memfd:", 7) == 0 ||
                            strncmp(target.maps_path, "[anon:", 6) == 0));
  if (prefer_linker && target.linker_path && target.linker_path[0]) {
    base_path = target.linker_path;
  } else if (target.maps_path && target.maps_path[0] == '/') {
    base_path = stripDeletedSuffix(target.maps_path);
  } else if (target.linker_path && target.linker_path[0]) {
    if (target.linker_path[0] == '/') {
      char resolved[PATH_MAX];
      if (realpath(target.linker_path, resolved) != nullptr) {
        base_path = resolved;
      }
    }
    if (base_path.empty()) base_path = target.linker_path;
  } else {
    base_path = process::exePath();
  }
  if (base_path.empty()) return "";
  if (target.load_bias != 0) {
    char suffix[32];
    snprintf(suffix, sizeof(suffix), "@0x%lx",
             static_cast<unsigned long>(target.load_bias));
    base_path += suffix;
  }
  return base_path;
}

std::string recordKey(const PltTarget& target, const char* symbol) {
  std::string key = std::to_string(target.base);
  key += ':';
  key += std::to_string(target.load_bias);
  key += ':';
  key += std::to_string(static_cast<uint64_t>(target.dev));
  key += ':';
  key += std::to_string(target.inode);
  key += ':';
  key += std::to_string(target.file_offset);
  key += '\x01';
  key += symbol;
  return key;
}

bool matchesTargetBase(const PltRecord& rec, const PltTarget& target) {
  return rec.base == target.base ||
         (target.caller_base != 0 && (rec.caller_base == target.caller_base ||
                                      rec.base == target.caller_base));
}

struct UnsafeDlpiScan {
  bool found = false;
  uintptr_t bad_addr = 0;
  std::string bad_name;
};

int checkDlpiReadableCb(struct dl_phdr_info* info, size_t, void* data) {
  if (!info || !info->dlpi_name || !info->dlpi_name[0] ||
      info->dlpi_name[0] == '[') {
    return 0;
  }
  const auto base = static_cast<uintptr_t>(info->dlpi_addr);
  if (base == 0) return 0;

  bool covers_dlpi_addr = false;
  if (info->dlpi_phdr != nullptr) {
    for (size_t i = 0; i < info->dlpi_phnum; ++i) {
      const auto& ph = info->dlpi_phdr[i];
      if (ph.p_type != PT_LOAD || (ph.p_flags & PF_R) == 0 ||
          ph.p_filesz < sizeof(ElfW(Ehdr)) || ph.p_filesz > ph.p_memsz) {
        continue;
      }
      const uintptr_t seg_start = base + static_cast<uintptr_t>(ph.p_vaddr);
      uintptr_t seg_file_end = 0;
      if (__builtin_add_overflow(seg_start, static_cast<uintptr_t>(ph.p_filesz),
                                 &seg_file_end)) {
        continue;
      }
      if (base >= seg_start && base <= seg_file_end - sizeof(ElfW(Ehdr))) {
        covers_dlpi_addr = true;
        break;
      }
    }
  }

  if (!covers_dlpi_addr) {
    auto* out = static_cast<UnsafeDlpiScan*>(data);
    out->found = true;
    out->bad_addr = base;
    out->bad_name = info->dlpi_name;
    return 1;
  }
  return 0;
}

bool hasModuleWithUnmappedDlpiAddr(std::string* out_name, uintptr_t* out_addr) {
  UnsafeDlpiScan scan{};
  dl_iterate_phdr(checkDlpiReadableCb, &scan);
  if (scan.found) {
    if (out_name) *out_name = std::move(scan.bad_name);
    if (out_addr) *out_addr = scan.bad_addr;
    return true;
  }
  return false;
}

bool ensureReady() {
  ensureAtforkRegistered();
  std::string unsafe_mod;
  uintptr_t unsafe_addr = 0;
  if (hasModuleWithUnmappedDlpiAddr(&unsafe_mod, &unsafe_addr)) {
    LOGW(
        "srxhook: refusing init/refresh because module %s has non-header "
        "dlpi_addr %p",
        unsafe_mod.c_str(), reinterpret_cast<void*>(unsafe_addr));
    return false;
  }
  {
    MetaLock lk;
    if (g_ready) return true;
  }
  int32_t status = 0;
  {
    FfiOpLock ffi_lk;
    status = srx_hook_ffi_init();
  }
  if (status != 0) {
    LOGE("srxhook: init failed (%d)", status);
    return false;
  }
  MetaLock lk;
  if (!g_ready) {
    g_ready = true;
    LOGI("srx_hook engine ready (mode: manual)");
  }
  return true;
}

bool srxhookInit() {
  ensureAtforkRegistered();
  return ensureReady();
}

bool srxhookPltHook(const PltTarget* target, const char* symbol,
                    void* replacement, void** original) {
  if (!target || target->base == 0 || !symbol || !symbol[0] || !replacement) {
    return false;
  }
  if (original && reinterpret_cast<uintptr_t>(original) % alignof(void*) != 0) {
    LOGE("srxhook: pltHook %s rejected misaligned original output %p", symbol,
         reinterpret_cast<void*>(original));
    return false;
  }
  if (isStackFrameSensitiveSymbol(symbol)) {
    LOGE("srxhook: pltHook %s refused because Hub trampoline alters LR/frame",
         symbol);
    return false;
  }

  const bool has_target_identity =
      (target->maps_path && target->maps_path[0]) ||
      (target->linker_path && target->linker_path[0]);
  const std::string caller_path =
      has_target_identity ? resolveSrxCallerPath(*target) : "";
  std::string key = recordKey(*target, symbol);
  const bool target_live =
      !caller_path.empty() &&
      elfscan::isImageStillLive(target->base, target->load_bias, target->dev,
                                target->inode, target->file_offset);

  ensureAtforkRegistered();
  bool is_unhook = false;
  bool stale_evict_only = false;
  bool action_same_instance = false;
  PltRecord action_rec{};
  {
    MetaLock lk;
    auto sameSrxInstance = [&](const PltRecord& record) {
      if (!target_live || record.base != target->base ||
          record.load_bias != target->load_bias) {
        return false;
      }
      if (record.inode == 0 && target->inode == 0) {
        return record.path == caller_path;
      }
      if (record.inode == 0 || target->inode == 0) return false;
      return record.dev == target->dev && record.inode == target->inode &&
             record.file_offset == target->file_offset;
    };

    auto it = g_records.end();
    if (target->caller_base != 0 && target->caller_base != target->base) {
      for (auto scan_it = g_records.begin(); scan_it != g_records.end();
           ++scan_it) {
        const PltRecord& scan_rec = scan_it->second;
        if (scan_rec.symbol == symbol &&
            (scan_rec.base == target->caller_base ||
             scan_rec.caller_base == target->caller_base) &&
            !sameSrxInstance(scan_rec)) {
          it = scan_it;
          key = scan_it->first;
          break;
        }
      }
    }
    if (it == g_records.end()) {
      it = g_records.find(key);
    }
    if (it == g_records.end()) {
      for (auto scan_it = g_records.begin(); scan_it != g_records.end();
           ++scan_it) {
        if (scan_it->second.symbol == symbol &&
            matchesTargetBase(scan_it->second, *target) &&
            !sameSrxInstance(scan_it->second)) {
          it = scan_it;
          key = scan_it->first;
          break;
        }
      }
    }
    if (g_in_flight.find(key) != g_in_flight.end()) {
      LOGE("srxhook: pltHook %s on %s is already in flight", symbol,
           caller_path.empty() ? "(unloaded)" : caller_path.c_str());
      return false;
    }
    if (it != g_records.end()) {
      const PltRecord& record = it->second;
      const bool same_instance = sameSrxInstance(record);
      if (!same_instance) {
        action_rec = record;
        action_same_instance = false;
        is_unhook = (replacement == record.original);
        stale_evict_only = !is_unhook;
      } else {
        if (replacement != record.original) {
          LOGE("srxhook: pltHook %s on %s is already hooked, unhook first",
               symbol, record.path.c_str());
          return false;
        }
        if (target->caller_base != 0 &&
            target->caller_base != record.caller_base &&
            target->caller_base != record.base) {
          LOGE("srxhook: refusing interior-address unhook of %s on %s", symbol,
               record.path.c_str());
          return false;
        }
        action_rec = record;
        action_same_instance = true;
        is_unhook = true;
      }
    } else if (!target_live || caller_path.empty()) {
      return false;
    }
    g_in_flight.insert(key);
  }

  auto releaseKey = [&](const std::string& k) {
    MetaLock lk;
    g_in_flight.erase(k);
  };

  if (is_unhook || stale_evict_only) {
    void* const expected_slot_val = action_rec.hooked_slot_value
                                        ? action_rec.hooked_slot_value
                                        : action_rec.replacement;
    const bool record_live =
        action_same_instance &&
        elfscan::isImageStillLive(action_rec.base, action_rec.load_bias,
                                  action_rec.dev, action_rec.inode,
                                  action_rec.file_offset);
    if (action_rec.direct_rela_fallback) {
      if (record_live && !stale_evict_only) {
        if (!plt_direct::allSlotsEqual(action_rec.slots,
                                       action_rec.replacement)) {
          if (plt_direct::anySlotEquals(action_rec.slots,
                                        action_rec.replacement)) {
            releaseKey(key);
            LOGW("srxhook: refusing to clobber third-party hook on %s in %s",
                 symbol, action_rec.path.c_str());
            return false;
          }
          LOGW("srxhook: %s slot in %s already changed by another owner",
               symbol, action_rec.path.c_str());
        } else if (!plt_direct::restoreSlots(action_rec.slots,
                                             action_rec.original,
                                             action_rec.replacement, true)) {
          releaseKey(key);
          LOGE("srxhook: pltHook %s cannot restore direct slot in %s", symbol,
               action_rec.path.c_str());
          return false;
        }
      }
    } else {
      bool externally_overwritten = false;
      if (record_live && !stale_evict_only && !action_rec.slots.empty() &&
          !plt_direct::allSlotsEqual(action_rec.slots, expected_slot_val)) {
        if (plt_direct::anySlotEquals(action_rec.slots, expected_slot_val)) {
          releaseKey(key);
          LOGW("srxhook: refusing to clobber third-party hook on %s in %s",
               symbol, action_rec.path.c_str());
          return false;
        }
        externally_overwritten = true;
        LOGW("srxhook: %s slot in %s already changed by another owner", symbol,
             action_rec.path.c_str());
      }
      std::string unsafe_mod;
      uintptr_t unsafe_addr = 0;
      if (hasModuleWithUnmappedDlpiAddr(&unsafe_mod, &unsafe_addr)) {
        if (record_live && !stale_evict_only && !externally_overwritten) {
          releaseKey(key);
          LOGE(
              "srxhook: pltHook %s cannot unhook while %s has non-header "
              "dlpi_addr %p",
              symbol, unsafe_mod.c_str(), reinterpret_cast<void*>(unsafe_addr));
          return false;
        }
        FfiOpLock ffi_lk;
        srx_hook_ffi_drop_capture(action_rec.stub);
      } else {
        int32_t status = 0;
        {
          FfiOpLock ffi_lk;
          status = srx_hook_ffi_unhook(action_rec.stub);
        }
        if (status != 0 && record_live && !stale_evict_only &&
            !externally_overwritten) {
          releaseKey(key);
          LOGE("srxhook: pltHook %s cannot restore %s (%d)", symbol,
               action_rec.path.c_str(), status);
          return false;
        }
        if (!record_live || externally_overwritten) {
          if (status != 0) {
            FfiOpLock ffi_lk;
            srx_hook_ffi_drop_capture(action_rec.stub);
          }
          if (!record_live && !stale_evict_only) {
            LOGW(
                "srxhook: %s image was unloaded, dropped hook record for %s "
                "(rc=%d)",
                action_rec.path.c_str(), symbol, status);
          }
        }
      }
    }
    {
      MetaLock lk;
      g_records.erase(key);
      g_in_flight.erase(key);
      if (stale_evict_only) {
        key = recordKey(*target, symbol);
        if (!target_live || caller_path.empty() ||
            g_in_flight.find(key) != g_in_flight.end() ||
            g_records.find(key) != g_records.end()) {
          return false;
        }
        g_in_flight.insert(key);
      }
    }
    if (!stale_evict_only) {
      if (original) {
        __atomic_store_n(original, action_rec.replacement, __ATOMIC_RELEASE);
      }
      return true;
    }
  }

  struct InFlightGuard {
    const std::string& key;
    ~InFlightGuard() {
      MetaLock lk;
      g_in_flight.erase(key);
    }
  } in_flight_guard{key};

  std::vector<std::pair<std::string, PltRecord>> candidates;
  {
    MetaLock lk;
    for (const auto& entry : g_records) {
      if (entry.second.path == caller_path && entry.second.symbol == symbol &&
          g_in_flight.find(entry.first) == g_in_flight.end()) {
        candidates.push_back(entry);
      }
    }
  }
  for (const auto& item : candidates) {
    const bool rec_live = elfscan::isImageStillLive(
        item.second.base, item.second.load_bias, item.second.dev,
        item.second.inode, item.second.file_offset);
    if (rec_live) {
      continue;
    }
    {
      MetaLock lk;
      auto rec_it = g_records.find(item.first);
      if (rec_it == g_records.end() ||
          rec_it->second.stub != item.second.stub ||
          g_in_flight.find(item.first) != g_in_flight.end()) {
        continue;
      }
      g_in_flight.insert(item.first);
    }
    int32_t unhook_rc = 0;
    if (!item.second.direct_rela_fallback) {
      const bool unsafe_dlpi = hasModuleWithUnmappedDlpiAddr(nullptr, nullptr);
      FfiOpLock ffi_lk;
      if (!unsafe_dlpi) {
        unhook_rc = srx_hook_ffi_unhook(item.second.stub);
      }
      srx_hook_ffi_drop_capture(item.second.stub);
    }
    LOGW("srxhook: evicted stale unloaded hook for %s in %s (rc=%d)", symbol,
         item.second.path.c_str(), unhook_rc);
    MetaLock lk;
    auto erase_it = g_records.find(item.first);
    if (erase_it != g_records.end() &&
        erase_it->second.stub == item.second.stub) {
      g_records.erase(erase_it);
    }
    g_in_flight.erase(item.first);
  }

  if (process::pathHasDuplicateHeaderMapping(
          target->maps_path, target->base, target->file_offset,
          target->vma_start, target->vma_end, target->file_size) ||
      process::hasDuplicateBasenameHeaderMapping(
          target->linker_path, target->base, target->file_offset,
          target->vma_start, target->vma_end, target->file_size)) {
    LOGE("srxhook: pltHook %s refused because %s is loaded multiple times",
         symbol, target->maps_path ? target->maps_path : caller_path.c_str());
    return false;
  }

  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  const auto scan =
      elfscan::inspectSymbolSlots(target->base, target->load_bias, symbol);
  if (!scan.valid_elf || scan.has_invalid_relent || scan.android_packed_error ||
      scan.has_unresolved_plt_slots || !scan.nonzero_addend_slots.empty() ||
      scan.slots.empty()) {
    LOGE("srxhook: ELF slot validation failed for %s in %s", symbol,
         caller_path.c_str());
    return false;
  }
  if (scan.values.empty() || scan.values.front() == nullptr) {
    LOGE("srxhook: %s resolved to null GOT slot in %s", symbol,
         caller_path.c_str());
    return false;
  }
  for (void* v : scan.values) {
    if (v != scan.values.front()) {
      LOGE("srxhook: slots for %s in %s have mismatched originals", symbol,
           caller_path.c_str());
      return false;
    }
  }
  if (original) {
    __atomic_store_n(original, scan.values.front(), __ATOMIC_RELEASE);
  }

  const bool need_direct_patch =
      scan.has_compat_exec_slots || strchr(symbol, '@') != nullptr ||
      (sizeof(void*) == 8 && !scan.android_packed_slots.empty());
  if (need_direct_patch) {
    void* direct_orig = scan.values.front();
    if (original) {
      __atomic_store_n(original, direct_orig, __ATOMIC_RELEASE);
    }
    if (plt_direct::patchScannedSlots(scan, replacement, true, &direct_orig)) {
      if (original && direct_orig != scan.values.front()) {
        __atomic_store_n(original, direct_orig, __ATOMIC_RELEASE);
      }
      MetaLock lk;
      g_records.emplace(
          key, PltRecord{target->caller_base, target->base, target->load_bias,
                         target->dev, target->inode, target->file_offset,
                         caller_path, symbol, 0, replacement, direct_orig,
                         replacement, scan.slots, true});
      return true;
    }
    if (original) {
      __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    }
    LOGE("srxhook: pltHook %s direct patch failed for %s", symbol,
         caller_path.c_str());
    return false;
  }

  if (!ensureReady()) {
    if (original) {
      __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    }
    return false;
  }

  uint64_t stub = 0;
  void* local_orig = nullptr;
  void** orig_out = original ? original : &local_orig;
  int32_t status = 0;
  {
    FfiOpLock ffi_lk;
    status = srx_hook_ffi_hook(caller_path.c_str(), symbol, replacement,
                               orig_out, &stub);
  }
  if (status != 0) {
    const bool can_fallback_direct_rela =
        sizeof(void*) == 8 && !scan.has_pltrel &&
        (scan.has_rela || !scan.uncompressed_slots.empty()) &&
        scan.android_packed_slots.empty() && !scan.uncompressed_slots.empty();
    if (can_fallback_direct_rela) {
      void* fallback_orig = scan.values.front();
      if (original) {
        __atomic_store_n(original, fallback_orig, __ATOMIC_RELEASE);
      }
      if (plt_direct::patchScannedSlots(scan, replacement, true,
                                        &fallback_orig)) {
        if (original && fallback_orig != scan.values.front()) {
          __atomic_store_n(original, fallback_orig, __ATOMIC_RELEASE);
        }
        MetaLock lk;
        g_records.emplace(
            key, PltRecord{target->caller_base, target->base, target->load_bias,
                           target->dev, target->inode, target->file_offset,
                           caller_path, symbol, 0, replacement, fallback_orig,
                           replacement, scan.slots, true});
        return true;
      }
      if (original) {
        __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
      }
    }
    if (original) {
      __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    }
    LOGE("srxhook: pltHook %s failed for %s (%d)", symbol, caller_path.c_str(),
         status);
    return false;
  }

  void* const resolved = __atomic_load_n(orig_out, __ATOMIC_ACQUIRE);
  void* hooked_slot_val = replacement;
  if (!scan.slots.empty()) {
    int sp = 0;
    if (elfscan::isReadableDataSlot(scan.slots.front(), &sp, true)) {
      hooked_slot_val = __atomic_load_n(
          reinterpret_cast<void**>(scan.slots.front()), __ATOMIC_ACQUIRE);
    }
  }
  MetaLock lk;
  g_records.emplace(
      key, PltRecord{target->caller_base, target->base, target->load_bias,
                     target->dev, target->inode, target->file_offset,
                     caller_path, symbol, stub, replacement, resolved,
                     hooked_slot_val, scan.slots, false});
  return true;
}

const PltBackendVtable kSrxHookVtable = {
    kBackendAbiVersion, kCapSupportsUnhook, "srxhook",
    srxhookInit,        srxhookPltHook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::PltBackendVtable*
znn_plt_backend_query() {
  return &znn::hook::backend::kSrxHookVtable;
}
