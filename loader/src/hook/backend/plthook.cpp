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

#include <plthook.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cerrno>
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

struct Slot {
  void** addr;
  void* previous;
  int prot;
  bool installed;
};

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
  std::vector<Slot> slots;
};

pthread_mutex_t g_op_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_atfork_once;
bool g_atfork_ok = false;
std::map<std::string, Record> g_records;
std::vector<std::pair<std::string, Record>> g_recovery;

struct PltHookOpLock {
  PltHookOpLock() { pthread_mutex_lock(&g_op_mutex); }
  ~PltHookOpLock() { pthread_mutex_unlock(&g_op_mutex); }
  PltHookOpLock(const PltHookOpLock&) = delete;
  PltHookOpLock& operator=(const PltHookOpLock&) = delete;
};

struct PltHookLock {
  PltHookLock() { pthread_mutex_lock(&g_mutex); }
  ~PltHookLock() { pthread_mutex_unlock(&g_mutex); }
  PltHookLock(const PltHookLock&) = delete;
  PltHookLock& operator=(const PltHookLock&) = delete;
};

void pltHookAtforkPrepare() {
  pthread_mutex_lock(&g_op_mutex);
  pthread_mutex_lock(&g_mutex);
}
void pltHookAtforkParent() {
  pthread_mutex_unlock(&g_mutex);
  pthread_mutex_unlock(&g_op_mutex);
}
void pltHookAtforkChild() {
  pthread_mutex_unlock(&g_mutex);
  pthread_mutex_unlock(&g_op_mutex);
}

bool ensureAtforkRegistered() {
  std::call_once(g_atfork_once, [] {
    g_atfork_ok = (pthread_atfork(pltHookAtforkPrepare, pltHookAtforkParent,
                                  pltHookAtforkChild) == 0);
    if (!g_atfork_ok) {
      LOGE("plthook: pthread_atfork registration failed");
    }
  });
  return g_atfork_ok;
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

bool matchesTargetBase(const Record& rec, const PltTarget& target) {
  return rec.base == target.base ||
         (target.caller_base != 0 && (rec.caller_base == target.caller_base ||
                                      rec.base == target.caller_base));
}

std::vector<uintptr_t> collectInstalledSlotAddrs(const Record& rec) {
  std::vector<uintptr_t> addrs;
  addrs.reserve(rec.slots.size());
  for (const Slot& s : rec.slots) {
    if (s.installed && s.addr) {
      addrs.push_back(reinterpret_cast<uintptr_t>(s.addr));
    }
  }
  return addrs;
}

bool samePlthookInstance(const Record& rec, const PltTarget& target,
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

bool writeSlot(const Slot& slot, void* value, bool require_expected = false,
               void* expected_value = nullptr) {
  const uintptr_t addr = reinterpret_cast<uintptr_t>(slot.addr);
  return process::patchGotSlots(&addr, 1, value, require_expected,
                                expected_value, true, nullptr);
}

bool recoverLocked(const std::string& key, bool target_live) {
  bool still_pending = false;
  for (auto it = g_recovery.begin(); it != g_recovery.end();) {
    if (it->first != key) {
      ++it;
      continue;
    }
    Record& record = it->second;
    if (!target_live) {
      it = g_recovery.erase(it);
      continue;
    }
    bool remaining = false;
    for (Slot& slot : record.slots) {
      if (!slot.installed) continue;
      int live_prot = 0;
      if (!elfscan::isReadableDataSlot(reinterpret_cast<uintptr_t>(slot.addr),
                                       &live_prot)) {
        slot.installed = false;
        continue;
      }
      slot.prot = live_prot;
      void* current = __atomic_load_n(slot.addr, __ATOMIC_ACQUIRE);
      if (current != record.replacement) {
        slot.installed = false;
        continue;
      }
      if (writeSlot(slot, slot.previous, true, record.replacement)) {
        slot.installed = false;
      } else {
        remaining = true;
      }
    }
    if (!remaining) {
      it = g_recovery.erase(it);
    } else {
      still_pending = true;
      ++it;
    }
  }
  return still_pending;
}

bool symbolMatches(const char* name, const char* symbol) {
  if (!name || !symbol || !symbol[0]) return false;
  const char* sym_at = std::strchr(symbol, '@');
  if (!sym_at) {
    const size_t base_len = std::strlen(symbol);
    if (std::strncmp(name, symbol, base_len) != 0) return false;
    if (name[base_len] == '\0') return true;
    if (name[base_len] != '@') return false;
    const char* name_ver = name + base_len + 1;
    if (*name_ver == '@') ++name_ver;
    return *name_ver != '\0' && std::strchr(name_ver, '@') == nullptr;
  }
  const size_t base_len = static_cast<size_t>(sym_at - symbol);
  const char* sym_ver = sym_at + 1;
  if (*sym_ver == '@') ++sym_ver;
  if (base_len == 0 || *sym_ver == '\0' ||
      std::strchr(sym_ver, '@') != nullptr) {
    return false;
  }
  if (std::strncmp(name, symbol, base_len) != 0) return false;
  if (name[base_len] == '\0') {
    return true;
  }
  if (name[base_len] != '@') return false;
  const char* name_ver = name + base_len + 1;
  if (*name_ver == '@') ++name_ver;
  return std::strcmp(name_ver, sym_ver) == 0;
}

bool collectSlots(plthook_t* handle, const char* symbol,
                  std::vector<Slot>* slots) {
  unsigned int pos = 0;
  const char* name = nullptr;
  void** addr = nullptr;
  int prot = 0;
  int rv;
  while ((rv = plthook_enum_with_prot(handle, &pos, &name, &addr, &prot)) ==
         0) {
    if (!symbolMatches(name, symbol)) continue;
    if (!addr || (reinterpret_cast<uintptr_t>(addr) % sizeof(void*)) != 0) {
      LOGE("plthook: misaligned or null GOT address for %s", symbol);
      return false;
    }
    if ((prot & PROT_READ) == 0 || (prot & PROT_EXEC) != 0) {
      LOGE("plthook: invalid memory protection (0x%x) for %s slot %p", prot,
           symbol, addr);
      return false;
    }
    bool duplicate = false;
    for (const Slot& existing : *slots) {
      if (existing.addr == addr) {
        duplicate = true;
        break;
      }
    }
    if (duplicate) continue;
    void* current = __atomic_load_n(addr, __ATOMIC_ACQUIRE);
    slots->push_back(Slot{addr, current, prot, false});
  }
  if (rv != EOF) {
    LOGE("plthook: plthook_enum failed for %s: %s", symbol, plthook_error());
    return false;
  }
  return true;
}

bool plthookInit() {
  ensureAtforkRegistered();
  return true;
}

bool plthookHook(const PltTarget* target, const char* symbol, void* replacement,
                 void** original) {
  if (!target || target->base == 0 || !symbol || !symbol[0] || !replacement) {
    return false;
  }

  ensureAtforkRegistered();
  const bool has_path = (target->maps_path && target->maps_path[0]);
  const char* label = has_path ? target->maps_path : "(anon)";
  const std::string caller_path =
      (target->linker_path && target->linker_path[0])
          ? target->linker_path
          : (has_path ? target->maps_path : "");
  std::string key = recordKey(*target, symbol);
  const bool target_live =
      elfscan::isImageStillLive(target->base, target->load_bias, target->dev,
                                target->inode, target->file_offset);
  {
    PltHookLock lk;
    for (auto rec_it = g_recovery.begin(); rec_it != g_recovery.end();) {
      const Record& rec = rec_it->second;
      const bool rec_same =
          samePlthookInstance(rec, *target, caller_path, target_live);
      if (rec.symbol == symbol && matchesTargetBase(rec, *target) &&
          !rec_same) {
        rec_it = g_recovery.erase(rec_it);
      } else {
        ++rec_it;
      }
    }
    if (recoverLocked(key, target_live)) {
      LOGE("plthook: pltHook %s in %s blocked by unrecovered failed slots",
           symbol, label);
      return false;
    }

    auto it = g_records.end();
    if (target->caller_base != 0 && target->caller_base != target->base) {
      for (auto scan_it = g_records.begin(); scan_it != g_records.end();
           ++scan_it) {
        const Record& scan_rec = scan_it->second;
        if (scan_rec.symbol == symbol &&
            (scan_rec.base == target->caller_base ||
             scan_rec.caller_base == target->caller_base) &&
            !samePlthookInstance(scan_rec, *target, caller_path, target_live)) {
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
            !samePlthookInstance(scan_it->second, *target, caller_path,
                                 target_live)) {
          it = scan_it;
          key = scan_it->first;
          break;
        }
      }
    }
    if (it != g_records.end()) {
      Record& record = it->second;
      const bool same_instance =
          samePlthookInstance(record, *target, caller_path, target_live);
      if (!same_instance) {
        if (replacement == record.original) {
          LOGW("plthook: %s image was unloaded, dropping hook record for %s",
               record.path.empty() ? label : record.path.c_str(), symbol);
          void* const previous = record.replacement;
          g_records.erase(it);
          if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
          return true;
        }
        g_records.erase(it);
        key = recordKey(*target, symbol);
      } else {
        if (replacement != record.original) {
          LOGE("plthook: pltHook %s on %s is already hooked, unhook first",
               symbol, label);
          return false;
        }
        if (target->caller_base != 0 &&
            target->caller_base != record.caller_base &&
            target->caller_base != record.base) {
          LOGE("plthook: refusing interior-address unhook of %s on %s", symbol,
               label);
          return false;
        }
        const auto installed_addrs = collectInstalledSlotAddrs(record);
        if (!installed_addrs.empty() &&
            !plt_direct::allSlotsEqual(installed_addrs, record.replacement)) {
          if (plt_direct::anySlotEquals(installed_addrs, record.replacement)) {
            LOGW("plthook: refusing to clobber third-party hook on %s in %s",
                 symbol, label);
            return false;
          }
          LOGW("plthook: %s slot in %s already changed by another owner",
               symbol, label);
          void* const previous = record.replacement;
          g_records.erase(it);
          if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
          return true;
        }
        if (!installed_addrs.empty() &&
            !plt_direct::restoreSlots(installed_addrs, record.original,
                                      record.replacement, true)) {
          LOGE("plthook: cannot restore %s slot in %s", symbol, label);
          return false;
        }
        void* const previous = record.replacement;
        g_records.erase(it);
        if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
        return true;
      }
    }
  }

  if (!target_live) {
    return false;
  }

  const elfscan::ImageScanResult scan =
      elfscan::inspectSymbolSlots(target->base, target->load_bias, symbol);
  if (!scan.android_packed_slots.empty() || scan.android_packed_error) {
    LOGW(
        "plthook: packed APS2 relocations for %s in %s are unsupported by "
        "plthook",
        symbol, label);
    return false;
  }
  if (!scan.valid_elf || scan.has_invalid_relent ||
      scan.has_unresolved_plt_slots || !scan.nonzero_addend_slots.empty() ||
      scan.uncompressed_slots.empty()) {
    LOGE("plthook: no valid uncompressed function relocation for %s in %s",
         symbol, label);
    return false;
  }

  std::vector<Slot> slots;
  if (!scan.has_compat_exec_slots) {
    PltHookOpLock op_lk;
    plthook_t* handle = nullptr;
    if (plthook_open_by_address(&handle,
                                reinterpret_cast<void*>(target->base)) ==
        PLTHOOK_SUCCESS) {
      std::vector<Slot> raw_slots;
      const bool collected = collectSlots(handle, symbol, &raw_slots);
      plthook_close(handle);
      if (collected) {
        slots.reserve(raw_slots.size());
        for (const Slot& slot : raw_slots) {
          const uintptr_t addr = reinterpret_cast<uintptr_t>(slot.addr);
          for (uintptr_t valid_addr : scan.uncompressed_slots) {
            if (valid_addr == addr) {
              slots.push_back(slot);
              break;
            }
          }
        }
      }
    }
  }
  for (uintptr_t valid_addr : scan.uncompressed_slots) {
    bool already_present = false;
    for (const Slot& existing : slots) {
      if (reinterpret_cast<uintptr_t>(existing.addr) == valid_addr) {
        already_present = true;
        break;
      }
    }
    if (!already_present) {
      slots.push_back(
          Slot{reinterpret_cast<void**>(valid_addr), nullptr, 0, false});
    }
  }
  if (slots.empty()) {
    LOGE("plthook: no matching relocation for %s in %s", symbol, label);
    return false;
  }

  ensureAtforkRegistered();
  PltHookLock lk;
  const bool live_now =
      elfscan::isImageStillLive(target->base, target->load_bias, target->dev,
                                target->inode, target->file_offset);
  if (recoverLocked(key, live_now)) {
    LOGE("plthook: pltHook %s in %s blocked by unrecovered failed slots",
         symbol, label);
    return false;
  }
  if (!live_now) {
    LOGW("plthook: %s image was unloaded before patching %s", label, symbol);
    return false;
  }
  if (g_records.find(key) != g_records.end()) {
    LOGE("plthook: pltHook %s on %s is already hooked, unhook first", symbol,
         label);
    return false;
  }

  for (Slot& slot : slots) {
    int check_prot = 0;
    if (!elfscan::isReadableDataSlot(reinterpret_cast<uintptr_t>(slot.addr),
                                     &check_prot, true)) {
      LOGE("plthook: %s slot %p in %s became unreadable", symbol, slot.addr,
           label);
      return false;
    }
    slot.prot = check_prot;
    slot.previous = __atomic_load_n(slot.addr, __ATOMIC_ACQUIRE);
  }

  void* resolved = slots.front().previous;
  if (!resolved) {
    LOGE("plthook: %s in %s resolved to null slot", symbol, label);
    return false;
  }
  for (const Slot& slot : slots) {
    if (slot.previous != resolved) {
      LOGE("plthook: slots for %s in %s have different originals", symbol,
           label);
      return false;
    }
  }

  void* const prior_caller_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  if (original) __atomic_store_n(original, resolved, __ATOMIC_RELEASE);

  size_t hooked = 0;
  for (; hooked < slots.size(); ++hooked) {
    if (!writeSlot(slots[hooked], replacement, true, slots[hooked].previous)) {
      LOGE("plthook: cannot hook %s slot in %s", symbol, label);
      int check_prot = 0;
      if (elfscan::isReadableDataSlot(
              reinterpret_cast<uintptr_t>(slots[hooked].addr), &check_prot) &&
          __atomic_load_n(slots[hooked].addr, __ATOMIC_ACQUIRE) ==
              replacement) {
        slots[hooked].installed = true;
      }
      bool rollback_failed = false;
      for (size_t i = 0; i <= hooked; ++i) {
        if (!slots[i].installed) continue;
        if (writeSlot(slots[i], slots[i].previous, true, replacement)) {
          slots[i].installed = false;
        } else {
          rollback_failed = true;
        }
      }
      if (rollback_failed) {
        LOGW("plthook: rollback failed for %s in %s, keeping recovery state",
             symbol, label);
        g_recovery.emplace_back(
            key,
            Record{target->caller_base, target->base, target->load_bias,
                   target->dev, target->inode, target->file_offset, caller_path,
                   symbol, replacement, resolved, std::move(slots)});
      } else if (original) {
        __atomic_store_n(original, prior_caller_orig, __ATOMIC_RELEASE);
      }
      return false;
    }
    slots[hooked].installed = true;
  }

  Record record{target->caller_base, target->base,
                target->load_bias,   target->dev,
                target->inode,       target->file_offset,
                caller_path,         symbol,
                replacement,         resolved,
                std::move(slots)};
  g_records.emplace(key, std::move(record));
  return true;
}

const PltBackendVtable kPltHookVtable = {
    kBackendAbiVersion, kCapSupportsUnhook, "plthook", plthookInit, plthookHook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::PltBackendVtable*
znn_plt_backend_query() {
  return &znn::hook::backend::kPltHookVtable;
}
