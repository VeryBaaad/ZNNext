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
#include <sys/mman.h>
#include <unistd.h>
#include <xh_elf.h>
#include <xhook.h>

#include <cstring>
#include <map>
#include <mutex>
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
};

pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_atfork_once;
bool g_inited = false;
std::map<std::string, Record> g_records;

struct XhLock {
  XhLock() { pthread_mutex_lock(&g_mutex); }
  ~XhLock() { pthread_mutex_unlock(&g_mutex); }
  XhLock(const XhLock&) = delete;
  XhLock& operator=(const XhLock&) = delete;
};

void xhAtforkPrepare() { pthread_mutex_lock(&g_mutex); }
void xhAtforkParent() { pthread_mutex_unlock(&g_mutex); }
void xhAtforkChild() { pthread_mutex_unlock(&g_mutex); }

void ensureAtforkRegistered() {
  std::call_once(g_atfork_once, [] {
    (void)pthread_atfork(xhAtforkPrepare, xhAtforkParent, xhAtforkChild);
  });
}

void ensureInitLocked() {
  if (!g_inited) {
    xhook_enable_sigsegv_protection(0);
    g_inited = true;
  }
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

bool sameXhookInstance(const Record& rec, const PltTarget& target,
                       const std::string& caller_path, bool target_live) {
  if (!target_live || rec.base != target.base ||
      rec.load_bias != target.load_bias) {
    return false;
  }
  if (rec.inode == 0 && target.inode == 0) {
    return rec.path == caller_path;
  }
  if (rec.inode == 0 || target.inode == 0) return false;
  return rec.dev == target.dev && rec.inode == target.inode &&
         rec.file_offset == target.file_offset;
}

bool isHeaderMappingAnon(uintptr_t base) {
  const std::vector<process::MapEntry> maps = process::parseMaps("self");
  for (size_t i = 0; i < maps.size(); ++i) {
    const process::MapEntry& m = maps[i];
    if (base < m.start || base >= m.end) continue;
    return m.inode == 0 || m.path.empty() || m.path[0] == '[';
  }
  return false;
}

bool matchesTargetBase(const Record& rec, const PltTarget& target) {
  return rec.base == target.base ||
         (target.caller_base != 0 && (rec.caller_base == target.caller_base ||
                                      rec.base == target.caller_base));
}

bool applyElfHookLocked(uintptr_t base, const std::string& path,
                        const char* symbol, void* replacement,
                        bool force_rela) {
  if (xh_elf_check_elfheader(base) != 0) {
    LOGE("xhook: invalid ELF header at %p for %s",
         reinterpret_cast<void*>(base), path.c_str());
    return false;
  }
  xh_elf_t elf{};
  if (xh_elf_init(&elf, base, path.c_str()) != 0) {
    LOGE("xhook: xh_elf_init failed for %s", path.c_str());
    return false;
  }
  if (force_rela && elf.is_use_rela == 0) {
    elf.is_use_rela = 1;
  }
  elf.relandroid = 0;
  elf.relandroid_sz = 0;
  if (xh_elf_hook(&elf, symbol, replacement, nullptr) != 0) {
    LOGE("xhook: xh_elf_hook failed for %s in %s", symbol, path.c_str());
    return false;
  }
  return true;
}

bool verifySlotsMatch(const std::vector<uintptr_t>& slots, void* expected) {
  for (size_t i = 0; i < slots.size(); ++i) {
    const uintptr_t slot_addr = slots[i];
    int prot = 0;
    if (!elfscan::isReadableDataSlot(slot_addr, &prot)) {
      return false;
    }
    if (__atomic_load_n(reinterpret_cast<void**>(slot_addr),
                        __ATOMIC_ACQUIRE) != expected) {
      return false;
    }
  }
  return true;
}

bool anySlotMatches(const std::vector<uintptr_t>& slots, void* value) {
  for (size_t i = 0; i < slots.size(); ++i) {
    int prot = 0;
    if (!elfscan::isReadableDataSlot(slots[i], &prot)) continue;
    if (__atomic_load_n(reinterpret_cast<void**>(slots[i]), __ATOMIC_ACQUIRE) ==
        value) {
      return true;
    }
  }
  return false;
}

bool xhookInit() {
  ensureAtforkRegistered();
  XhLock lk;
  ensureInitLocked();
  return true;
}

bool xhookHook(const PltTarget* target, const char* symbol, void* replacement,
               void** original) {
  if (!target || target->base == 0 || !symbol || !symbol[0] || !replacement) {
    return false;
  }
  ensureAtforkRegistered();

  const std::string caller_path =
      (target->maps_path && target->maps_path[0])
          ? target->maps_path
          : ((target->linker_path && target->linker_path[0])
                 ? target->linker_path
                 : "");
  const char* label = caller_path.empty() ? "(anon)" : caller_path.c_str();
  std::string key = recordKey(*target, symbol);
  const bool target_live =
      elfscan::isImageStillLive(target->base, target->load_bias, target->dev,
                                target->inode, target->file_offset);

  XhLock lk;
  ensureInitLocked();

  std::map<std::string, Record>::iterator it = g_records.end();
  if (target->caller_base != 0 && target->caller_base != target->base) {
    for (std::map<std::string, Record>::iterator scan_it = g_records.begin();
         scan_it != g_records.end(); ++scan_it) {
      const Record& scan_rec = scan_it->second;
      if (scan_rec.symbol == symbol &&
          (scan_rec.base == target->caller_base ||
           scan_rec.caller_base == target->caller_base) &&
          !sameXhookInstance(scan_rec, *target, caller_path, target_live)) {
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
    for (std::map<std::string, Record>::iterator scan_it = g_records.begin();
         scan_it != g_records.end(); ++scan_it) {
      if (scan_it->second.symbol == symbol &&
          matchesTargetBase(scan_it->second, *target) &&
          !sameXhookInstance(scan_it->second, *target, caller_path,
                             target_live)) {
        it = scan_it;
        key = scan_it->first;
        break;
      }
    }
  }
  if (it != g_records.end()) {
    Record& rec = it->second;
    const bool same_instance =
        sameXhookInstance(rec, *target, caller_path, target_live);
    if (!same_instance) {
      if (replacement == rec.original) {
        LOGW("xhook: %s image was unloaded, dropping hook record for %s",
             rec.path.empty() ? "(anon)" : rec.path.c_str(), symbol);
        void* previous = rec.replacement;
        g_records.erase(it);
        if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
        return true;
      }
      g_records.erase(it);
      key = recordKey(*target, symbol);
    } else {
      if (replacement != rec.original) {
        LOGE("xhook: pltHook %s on %s is already hooked, unhook first", symbol,
             label);
        return false;
      }
      if (target->caller_base != 0 && target->caller_base != rec.caller_base &&
          target->caller_base != rec.base) {
        LOGE("xhook: refusing interior-address unhook of %s on %s", symbol,
             label);
        return false;
      }
      void* previous = rec.replacement;
      void* restore = rec.original;
      const std::vector<uintptr_t> slots = rec.slots;
      if (!verifySlotsMatch(slots, previous)) {
        if (!anySlotMatches(slots, previous)) {
          LOGW("xhook: %s slot in %s already changed by another owner", symbol,
               label);
          g_records.erase(key);
          if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
          return true;
        }
        LOGW("xhook: refusing to clobber third-party hook on %s in %s", symbol,
             label);
        return false;
      }
      if (rec.direct_patch) {
        if (!plt_direct::restoreSlots(slots, restore, previous, true)) {
          LOGE("xhook: pltHook %s failed to restore direct slots in %s", symbol,
               label);
          return false;
        }
        g_records.erase(key);
        if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
        return true;
      }
      const elfscan::ImageScanResult restore_scan =
          elfscan::inspectSymbolSlots(rec.base, rec.load_bias, symbol);
      const bool force_rela =
          sizeof(void*) == 8 && restore_scan.valid_elf &&
          !restore_scan.has_pltrel &&
          (restore_scan.has_rela || !restore_scan.uncompressed_slots.empty());
      const bool hook_applied =
          applyElfHookLocked(rec.base, rec.path, symbol, restore, force_rela);
      if (!hook_applied || !verifySlotsMatch(slots, restore)) {
        (void)applyElfHookLocked(rec.base, rec.path, symbol, previous,
                                 force_rela);
        LOGE("xhook: pltHook %s failed to restore slots in %s", symbol, label);
        return false;
      }
      g_records.erase(key);
      if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
      return true;
    }
  }

  if (!target_live) {
    return false;
  }

  if (target->maps_path && target->maps_path[0] && target->inode != 0 &&
      process::pathHasDuplicateHeaderMapping(
          target->maps_path, target->base, target->file_offset,
          target->vma_start, target->vma_end, target->file_size)) {
    LOGE("xhook: pltHook %s refused because %s is loaded multiple times",
         symbol, target->maps_path);
    return false;
  }

  const elfscan::ImageScanResult scan =
      elfscan::inspectSymbolSlots(target->base, target->load_bias, symbol);
  if (!scan.android_packed_slots.empty() || scan.android_packed_error) {
    LOGW("xhook: packed APS2 relocations for %s in %s are unsupported by xHook",
         symbol, label);
    return false;
  }
  if (!scan.valid_elf || scan.has_invalid_relent ||
      scan.has_unresolved_plt_slots || !scan.nonzero_addend_slots.empty() ||
      scan.uncompressed_slots.empty() || scan.values.empty()) {
    LOGE("xhook: pltHook %s has no valid relocation in %s", symbol, label);
    return false;
  }
  void* resolved = scan.values.front();
  if (!resolved) {
    LOGE("xhook: pltHook %s resolved to null slot in %s", symbol, label);
    return false;
  }
  for (size_t i = 1; i < scan.values.size(); ++i) {
    if (scan.values[i] != resolved) {
      LOGE("xhook: slots for %s in %s have mismatched originals", symbol,
           label);
      return false;
    }
  }

  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  if (original) __atomic_store_n(original, resolved, __ATOMIC_RELEASE);

  const bool header_is_anon = isHeaderMappingAnon(target->base);
  const bool use_direct =
      target->inode == 0 || caller_path.empty() ||
      (target->file_offset != 0 && target->inode != 0) ||
      target->load_bias == 0 || header_is_anon || scan.has_compat_exec_slots ||
      scan.has_anon_slot_vma || scan.has_non_jmprel_slots ||
      scan.slots.size() > 1 || std::strchr(symbol, '@') != nullptr ||
      caller_path.size() > 450;

  if (use_direct) {
    void* direct_orig = resolved;
    if (!plt_direct::patchScannedSlots(scan, replacement, true, &direct_orig)) {
      std::vector<uintptr_t> dirty =
          plt_direct::filterSlotsEqual(scan.slots, replacement);
      if (!dirty.empty()) {
        (void)plt_direct::restoreSlots(dirty, resolved, replacement, true);
      }
      if (original && !anySlotMatches(scan.slots, replacement)) {
        __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
      }
      LOGE("xhook: pltHook %s direct patch failed in %s", symbol, label);
      return false;
    }
    if (original && direct_orig != resolved) {
      __atomic_store_n(original, direct_orig, __ATOMIC_RELEASE);
    }
    Record rec;
    rec.caller_base = target->caller_base;
    rec.base = target->base;
    rec.load_bias = target->load_bias;
    rec.dev = target->dev;
    rec.inode = target->inode;
    rec.file_offset = target->file_offset;
    rec.path = caller_path;
    rec.symbol = symbol;
    rec.replacement = replacement;
    rec.original = direct_orig;
    rec.slots = scan.slots;
    rec.direct_patch = true;
    g_records.insert(std::make_pair(key, rec));
    return true;
  }

  const bool force_rela = sizeof(void*) == 8 && scan.valid_elf &&
                          !scan.has_pltrel &&
                          (scan.has_rela || !scan.uncompressed_slots.empty());
  const bool applied = applyElfHookLocked(target->base, caller_path, symbol,
                                          replacement, force_rela);
  if (applied && verifySlotsMatch(scan.uncompressed_slots, replacement)) {
    Record rec;
    rec.caller_base = target->caller_base;
    rec.base = target->base;
    rec.load_bias = target->load_bias;
    rec.dev = target->dev;
    rec.inode = target->inode;
    rec.file_offset = target->file_offset;
    rec.path = caller_path;
    rec.symbol = symbol;
    rec.replacement = replacement;
    rec.original = resolved;
    rec.slots = scan.uncompressed_slots;
    rec.direct_patch = false;
    g_records.insert(std::make_pair(key, rec));
    return true;
  }

  (void)applyElfHookLocked(target->base, caller_path, symbol, resolved,
                           force_rela);
  std::vector<uintptr_t> dirty =
      plt_direct::filterSlotsEqual(scan.uncompressed_slots, replacement);
  if (!dirty.empty()) {
    (void)plt_direct::restoreSlots(dirty, resolved, replacement, true);
  }
  if (original && !anySlotMatches(scan.uncompressed_slots, replacement)) {
    __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
  }
  LOGE("xhook: pltHook %s has no matching slot patched in %s", symbol, label);
  return false;
}

const PltBackendVtable kXHookVtable = {
    kBackendAbiVersion, kCapSupportsUnhook, "xhook", xhookInit, xhookHook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::PltBackendVtable*
znn_plt_backend_query() {
  return &znn::hook::backend::kXHookVtable;
}
