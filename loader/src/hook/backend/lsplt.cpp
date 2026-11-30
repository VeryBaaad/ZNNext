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

#include <inttypes.h>
#include <pthread.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <limits>
#include <lsplt.hpp>
#include <map>
#include <memory>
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
void setLspltActiveTarget(uintptr_t base, uintptr_t load_bias,
                          uintptr_t header_vma_start, uintptr_t header_vma_end,
                          const std::vector<uintptr_t>* allowed_slots = nullptr,
                          const char* expected_symbol = nullptr,
                          bool drain_only = false);

namespace {

struct ActiveTargetScope {
  ActiveTargetScope(uintptr_t base, uintptr_t load_bias,
                    uintptr_t header_vma_start, uintptr_t header_vma_end,
                    const std::vector<uintptr_t>* allowed_slots = nullptr,
                    const char* expected_symbol = nullptr,
                    bool drain_only = false) {
    setLspltActiveTarget(base, load_bias, header_vma_start, header_vma_end,
                         allowed_slots, expected_symbol, drain_only);
  }
  ~ActiveTargetScope() {
    setLspltActiveTarget(0, 0, 0, 0, nullptr, nullptr, false);
  }
};

struct Record {
  uintptr_t caller_base = 0;
  uintptr_t base = 0;
  uintptr_t load_bias = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t file_offset = 0;
  size_t file_size = 0;
  uintptr_t header_vma_start = 0;
  uintptr_t header_vma_end = 0;
  uint64_t header_vma_offset = 0;
  std::string path;
  std::string symbol;
  void* replacement = nullptr;
  void* original = nullptr;
  std::vector<uintptr_t> slots;
  std::vector<uintptr_t> lsplt_slots;
  std::vector<uintptr_t> direct_slots;
  std::vector<std::pair<uintptr_t, uintptr_t>> lsplt_vmas;
  bool unloaded_ranges_recorded = false;
};

struct Slot {
  void* value = nullptr;
};

pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_atfork_once;
std::map<std::string, Record> g_records;
std::vector<std::unique_ptr<Slot>> g_retired_slots;
std::vector<std::pair<uintptr_t, uintptr_t>> g_unloaded_got_ranges;
bool g_lsplt_dirty_queue = false;

void drainPendingLspltQueueLocked() {
  if (!g_lsplt_dirty_queue) return;
  ActiveTargetScope drain_scope(0, 0, 0, 0, nullptr, nullptr, true);
  (void)lsplt::CommitHook();
}

struct LspltLock {
  LspltLock() { pthread_mutex_lock(&g_mutex); }
  ~LspltLock() { pthread_mutex_unlock(&g_mutex); }
  LspltLock(const LspltLock&) = delete;
  LspltLock& operator=(const LspltLock&) = delete;
};

void lspltAtforkPrepare() { pthread_mutex_lock(&g_mutex); }
void lspltAtforkParent() { pthread_mutex_unlock(&g_mutex); }
void lspltAtforkChild() { pthread_mutex_unlock(&g_mutex); }

void ensureAtforkRegistered() {
  std::call_once(g_atfork_once, [] {
    (void)pthread_atfork(lspltAtforkPrepare, lspltAtforkParent,
                         lspltAtforkChild);
  });
}

const char* baseName(const char* path) {
  if (!path) return "";
  const char* slash = strrchr(path, '/');
  return slash ? slash + 1 : path;
}

bool isCriticalRuntimeImage(const PltTarget& target) {
  const char* candidates[2] = {baseName(target.linker_path),
                               baseName(target.maps_path)};
  for (const char* name : candidates) {
    if (!name || !name[0]) continue;
    if (strcmp(name, "libc.so") == 0 || strcmp(name, "libdl.so") == 0 ||
        strcmp(name, "ld-android.so") == 0 || strcmp(name, "linker") == 0 ||
        strcmp(name, "linker64") == 0 || strcmp(name, "libart.so") == 0 ||
        strcmp(name, "libzn_loader.so") == 0 ||
        strcmp(name, "libzn_plt_lsplt.so") == 0) {
      return true;
    }
  }
  return false;
}

uintptr_t pageSize() {
  const long raw_ps = sysconf(_SC_PAGESIZE);
  return (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
             ? static_cast<uintptr_t>(raw_ps)
             : static_cast<uintptr_t>(4096);
}

uintptr_t pageOf(uintptr_t addr) { return addr & ~(pageSize() - 1); }

std::vector<std::pair<uintptr_t, uintptr_t>> captureSlotVmasInMaps(
    const std::vector<process::MapEntry>& maps,
    const std::vector<uintptr_t>& slots) {
  std::vector<std::pair<uintptr_t, uintptr_t>> ranges;
  const uintptr_t ps = pageSize();
  for (uintptr_t addr : slots) {
    if (addr == 0) continue;
    bool found = false;
    for (const auto& m : maps) {
      if (addr >= m.start && addr < m.end) {
        ranges.emplace_back(m.start, m.end);
        found = true;
        break;
      }
    }
    if (!found) {
      const uintptr_t p = pageOf(addr);
      ranges.emplace_back(p, p + ps);
    }
  }
  return ranges;
}

void recordUnloadedGotRangesLocked(Record& rec) {
  if (rec.unloaded_ranges_recorded) return;
  rec.unloaded_ranges_recorded = true;
  if (rec.lsplt_slots.empty() && rec.lsplt_vmas.empty()) return;
  const uintptr_t ps = pageSize();
  for (const auto& r : rec.lsplt_vmas) {
    if (r.second > r.first) {
      g_unloaded_got_ranges.push_back(r);
    }
  }
  for (uintptr_t addr : rec.lsplt_slots) {
    if (addr != 0) {
      const uintptr_t p = pageOf(addr);
      g_unloaded_got_ranges.emplace_back(p, p + ps);
    }
  }
}

bool slotCollidesUnloadedGotLocked(uintptr_t slot_addr) {
  const uintptr_t p = pageOf(slot_addr);
  const uintptr_t p_end = p + pageSize();
  for (const auto& r : g_unloaded_got_ranges) {
    if (p < r.second && p_end > r.first) return true;
  }
  return false;
}

bool isAddrInActiveLspltVmaLocked(uintptr_t addr, const Record** out_owner) {
  if (out_owner) *out_owner = nullptr;
  if (addr == 0) return false;
  const uintptr_t p = pageOf(addr);
  for (const auto& entry : g_records) {
    const Record& rec = entry.second;
    if (rec.unloaded_ranges_recorded || rec.lsplt_slots.empty()) continue;
    for (const auto& r : rec.lsplt_vmas) {
      if (addr >= r.first && addr < r.second) {
        if (out_owner) *out_owner = &rec;
        return true;
      }
    }
    for (uintptr_t s : rec.lsplt_slots) {
      if (pageOf(s) == p) {
        if (out_owner) *out_owner = &rec;
        return true;
      }
    }
  }
  return false;
}

bool isAddrSharingActiveDirectPageLocked(uintptr_t addr) {
  if (addr == 0) return false;
  const uintptr_t p = pageOf(addr);
  for (const auto& entry : g_records) {
    const Record& rec = entry.second;
    if (rec.unloaded_ranges_recorded || rec.direct_slots.empty()) continue;
    for (uintptr_t s : rec.direct_slots) {
      if (pageOf(s) == p) return true;
    }
  }
  return false;
}

std::string recordKey(const PltTarget& target, const char* symbol) {
  std::string key = std::to_string(static_cast<unsigned long long>(target.dev));
  key += ':';
  key += std::to_string(static_cast<unsigned long long>(target.inode));
  key += ':';
  key += std::to_string(static_cast<unsigned long long>(target.file_offset));
  key += ':';
  key += std::to_string(target.base);
  key += '\x01';
  key += symbol;
  return key;
}

bool matchesTargetBase(const Record& rec, const PltTarget& target) {
  return rec.base == target.base ||
         (target.caller_base != 0 && (rec.caller_base == target.caller_base ||
                                      rec.base == target.caller_base));
}

bool findHeaderVmaInMaps(const std::vector<process::MapEntry>& maps,
                         uintptr_t base, dev_t dev, uint64_t inode,
                         uintptr_t* out_start, uintptr_t* out_end,
                         uint64_t* out_offset,
                         bool* out_header_is_file_backed) {
  *out_start = 0;
  *out_end = 0;
  *out_offset = 0;
  *out_header_is_file_backed = false;
  for (const auto& m : maps) {
    if (base < m.start || base >= m.end) continue;
    *out_start = m.start;
    *out_end = m.end;
    *out_offset = m.offset;
    *out_header_is_file_backed =
        m.is_private && (m.perms & PROT_READ) != 0 && m.inode != 0 &&
        m.dev == dev && m.inode == inode && !m.path.empty() && m.path[0] != '[';
    return true;
  }
  return false;
}

bool registerHook(const PltTarget& target, uint64_t header_vma_offset,
                  const char* symbol, void* callback, void** backup) {
  const auto max_ino = static_cast<uint64_t>(std::numeric_limits<ino_t>::max());
  if (target.inode > max_ino) return false;
  const auto ino = static_cast<ino_t>(target.inode);
  if ((target.file_offset != 0 || header_vma_offset != 0) &&
      target.file_size != 0) {
    const uint64_t reg_offset = header_vma_offset <= target.file_offset
                                    ? header_vma_offset
                                    : target.file_offset;
    const uint64_t offset_delta = target.file_offset - reg_offset;
    if (reg_offset >
            static_cast<uint64_t>(std::numeric_limits<uintptr_t>::max()) ||
        offset_delta >
            static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
      LOGE("lsplt: file_offset 0x%" PRIx64 " overflows uintptr_t for %s",
           target.file_offset, symbol);
      return false;
    }
    size_t reg_size = 0;
    if (__builtin_add_overflow(target.file_size,
                               static_cast<size_t>(offset_delta), &reg_size)) {
      LOGE("lsplt: file_size overflow for %s", symbol);
      return false;
    }
    const uintptr_t off = static_cast<uintptr_t>(reg_offset);
    uintptr_t end = 0;
    if (__builtin_add_overflow(off, reg_size, &end)) {
      LOGE("lsplt: file_offset + file_size overflow for %s", symbol);
      return false;
    }
    return lsplt::RegisterHook(target.dev, ino, off, reg_size, symbol, callback,
                               backup);
  }
  return lsplt::RegisterHook(target.dev, ino, symbol, callback, backup);
}

bool anySlotStillHooked(const std::vector<uintptr_t>& slots,
                        void* replacement) {
  for (uintptr_t addr : slots) {
    int prot = 0;
    if (!elfscan::isReadableDataSlot(addr, &prot)) continue;
    if (__atomic_load_n(reinterpret_cast<void**>(addr), __ATOMIC_ACQUIRE) ==
        replacement) {
      return true;
    }
  }
  return false;
}

bool hasLowerInodeOffsetCollisionInMaps(
    const std::vector<process::MapEntry>& maps, dev_t dev, uint64_t inode,
    uint64_t reg_offset, uintptr_t header_vma_start) {
  if (dev == 0 || inode == 0 || header_vma_start == 0) return false;
  for (const auto& m : maps) {
    if (!m.is_private || (m.perms & PROT_READ) == 0 || m.path.empty() ||
        m.path[0] == '[') {
      continue;
    }
    if (m.dev != dev || m.inode != inode) continue;
    if (m.start == header_vma_start) continue;
    if (m.offset == reg_offset && m.start < header_vma_start) {
      return true;
    }
  }
  return false;
}

bool areSlotsStillLspltOwnedInMaps(const std::vector<process::MapEntry>& maps,
                                   const Record& rec) {
  for (uintptr_t slot_addr : rec.direct_slots) {
    if (!elfscan::isReadableDataSlotInMaps(maps, slot_addr, nullptr, true)) {
      return false;
    }
  }
  for (uintptr_t slot_addr : rec.lsplt_slots) {
    bool ok = false;
    for (const auto& m : maps) {
      if (slot_addr < m.start || slot_addr >= m.end) continue;
      const bool anon_readable =
          m.is_private && m.inode == 0 && (m.perms & PROT_READ) != 0;
      const bool self_file = m.is_private && rec.inode != 0 &&
                             m.dev == rec.dev && m.inode == rec.inode &&
                             (m.perms & PROT_READ) != 0;
      if (anon_readable || self_file) {
        ok = true;
      }
      break;
    }
    if (!ok) return false;
  }
  return true;
}

bool areLspltRemapVmasStillAnonInMaps(
    const std::vector<process::MapEntry>& maps, const Record& rec) {
  for (uintptr_t slot_addr : rec.lsplt_slots) {
    bool anon_readable = false;
    for (const auto& m : maps) {
      if (slot_addr < m.start || slot_addr >= m.end) continue;
      anon_readable =
          m.is_private && m.inode == 0 && (m.perms & PROT_READ) != 0;
      break;
    }
    if (!anon_readable) return false;
  }
  return true;
}

bool isRecordMappingStillLive(const std::vector<process::MapEntry>& maps,
                              const Record& rec) {
  if (rec.unloaded_ranges_recorded) return false;
  if (!elfscan::isImageStillLive(rec.base, rec.load_bias, rec.dev, rec.inode,
                                 rec.file_offset)) {
    return false;
  }
  if (!areSlotsStillLspltOwnedInMaps(maps, rec)) return false;
  if (!rec.lsplt_slots.empty() &&
      !areLspltRemapVmasStillAnonInMaps(maps, rec)) {
    return false;
  }
  return true;
}

bool sameLspltInstance(const std::vector<process::MapEntry>& maps,
                       const Record& rec, const PltTarget& target,
                       const std::string& caller_path, bool target_live) {
  if (!target_live || rec.unloaded_ranges_recorded) return false;
  if (rec.base != target.base || rec.load_bias != target.load_bias) {
    return false;
  }
  if (!areSlotsStillLspltOwnedInMaps(maps, rec)) return false;
  if (!rec.lsplt_slots.empty() &&
      !areLspltRemapVmasStillAnonInMaps(maps, rec)) {
    return false;
  }
  if (rec.inode == 0 && target.inode == 0) {
    return rec.path == caller_path;
  }
  if (rec.inode == 0 || target.inode == 0) return false;
  return rec.dev == target.dev && rec.inode == target.inode &&
         rec.file_offset == target.file_offset;
}

bool lspltInit() {
  ensureAtforkRegistered();
  return true;
}

bool lspltHook(const PltTarget* target, const char* symbol, void* replacement,
               void** original) {
  if (!target || target->base == 0 || !symbol || !symbol[0] || !replacement) {
    return false;
  }
  ensureAtforkRegistered();

  const std::string caller_path =
      (target->linker_path && target->linker_path[0])
          ? target->linker_path
          : ((target->maps_path && target->maps_path[0]) ? target->maps_path
                                                         : "");
  const bool has_target_identity =
      (target->maps_path && target->maps_path[0]) ||
      (target->linker_path && target->linker_path[0]);
  const bool target_live =
      has_target_identity &&
      elfscan::isImageStillLive(target->base, target->load_bias, target->dev,
                                target->inode, target->file_offset);
  const auto maps = process::parseMaps("self");

  // Record unloaded lsplt backup VMAs up front without erasing dead records
  // belonging to other bases yet, so unloaded-unhook calls can still find them.
  {
    LspltLock lk;
    for (auto& entry : g_records) {
      Record& rec = entry.second;
      if (rec.unloaded_ranges_recorded) continue;
      if (!isRecordMappingStillLive(maps, rec)) {
        recordUnloadedGotRangesLocked(rec);
      }
    }
  }

  std::string key = recordKey(*target, symbol);
  bool is_unhook = false;
  Record saved{};
  {
    LspltLock lk;
    if (target->caller_base != 0 && target->caller_base != target->base) {
      for (auto scan_it = g_records.begin(); scan_it != g_records.end();
           ++scan_it) {
        Record& scan_rec = scan_it->second;
        if (scan_rec.symbol != symbol) continue;
        if (scan_rec.base != target->caller_base &&
            scan_rec.caller_base != target->caller_base) {
          continue;
        }
        if (sameLspltInstance(maps, scan_rec, *target, caller_path,
                              target_live)) {
          continue;
        }
        if (!isRecordMappingStillLive(maps, scan_rec)) {
          recordUnloadedGotRangesLocked(scan_rec);
        }
        if (replacement == scan_rec.original) {
          void* const previous = scan_rec.replacement;
          g_records.erase(scan_it);
          if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
          LOGW("lsplt: image at %p was unloaded, dropped hook record for %s",
               reinterpret_cast<void*>(target->caller_base), symbol);
          return true;
        }
        g_records.erase(scan_it);
        break;
      }
    }

    auto record = g_records.find(key);
    if (record == g_records.end()) {
      for (auto scan_it = g_records.begin(); scan_it != g_records.end();
           ++scan_it) {
        if (scan_it->second.symbol == symbol &&
            matchesTargetBase(scan_it->second, *target) &&
            !sameLspltInstance(maps, scan_it->second, *target, caller_path,
                               target_live)) {
          record = scan_it;
          key = scan_it->first;
          break;
        }
      }
    }

    if (record != g_records.end()) {
      Record& rec = record->second;
      const bool same_instance =
          sameLspltInstance(maps, rec, *target, caller_path, target_live);
      if (!same_instance) {
        if (!isRecordMappingStillLive(maps, rec)) {
          recordUnloadedGotRangesLocked(rec);
        }
        if (replacement == rec.original) {
          void* const previous = rec.replacement;
          g_records.erase(record);
          if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
          LOGW("lsplt: image at %p was unloaded, dropped hook record for %s",
               reinterpret_cast<void*>(rec.base), symbol);
          return true;
        }
        g_records.erase(record);
        key = recordKey(*target, symbol);
      } else {
        if (replacement != rec.original) {
          LOGE("lsplt: pltHook %s is already hooked, unhook first", symbol);
          return false;
        }
        if (target->caller_base != 0 &&
            target->caller_base != rec.caller_base &&
            target->caller_base != rec.base) {
          LOGE("lsplt: refusing unhook of %s on %p via interior caller base %p",
               symbol, reinterpret_cast<void*>(rec.base),
               reinterpret_cast<void*>(target->caller_base));
          return false;
        }
        saved = rec;
        is_unhook = true;
      }
    }
  }

  if (is_unhook) {
    const auto live_maps = process::parseMaps("self");
    const bool still_live = isRecordMappingStillLive(live_maps, saved);
    uintptr_t unhook_vma_start = saved.header_vma_start;
    uintptr_t unhook_vma_end = saved.header_vma_end;
    uint64_t unhook_vma_offset = saved.header_vma_offset;
    bool unhook_header_file = false;
    if (still_live && !saved.lsplt_slots.empty() &&
        unhook_vma_end <= unhook_vma_start) {
      (void)findHeaderVmaInMaps(live_maps, saved.base, saved.dev, saved.inode,
                                &unhook_vma_start, &unhook_vma_end,
                                &unhook_vma_offset, &unhook_header_file);
    }

    LspltLock lk;
    auto record = g_records.find(key);
    if (record == g_records.end()) return false;
    if (replacement != record->second.original) {
      LOGE("lsplt: pltHook %s is already hooked, unhook first", symbol);
      return false;
    }
    saved = record->second;

    if (!still_live) {
      recordUnloadedGotRangesLocked(record->second);
      g_records.erase(record);
      if (original) {
        __atomic_store_n(original, saved.replacement, __ATOMIC_RELEASE);
      }
      return true;
    }

    if (!saved.slots.empty() &&
        !plt_direct::allSlotsEqual(saved.slots, saved.replacement)) {
      if (plt_direct::anySlotEquals(saved.slots, saved.replacement)) {
        LOGW("lsplt: refusing to clobber third-party hook on %s", symbol);
        return false;
      }
      LOGW("lsplt: %s slot already changed by another owner, dropping record",
           symbol);
      g_records.erase(record);
      if (original) {
        __atomic_store_n(original, saved.replacement, __ATOMIC_RELEASE);
      }
      return true;
    }

    if (!saved.direct_slots.empty()) {
      if (!plt_direct::restoreSlots(saved.direct_slots, saved.original,
                                    saved.replacement, true)) {
        LOGE("lsplt: pltHook direct restore %s failed", symbol);
        return false;
      }
    }

    if (!saved.lsplt_slots.empty()) {
      PltTarget unhook_target = *target;
      unhook_target.base = saved.base;
      unhook_target.load_bias = saved.load_bias;
      unhook_target.dev = saved.dev;
      unhook_target.inode = saved.inode;
      unhook_target.file_offset = saved.file_offset;
      unhook_target.file_size =
          saved.file_size != 0 ? saved.file_size : target->file_size;

      // If another component re-protected an lsplt-remapped anonymous GOT page
      // as read-only, temporarily grant PROT_WRITE so lsplt's in-place slot
      // restore does not SIGSEGV before mremap restores the file-backed VMA.
      std::vector<std::pair<uintptr_t, int>> temporaries;
      const uintptr_t ps = pageSize();
      for (uintptr_t slot_addr : saved.lsplt_slots) {
        const uintptr_t p = pageOf(slot_addr);
        bool already = false;
        for (const auto& t : temporaries) {
          if (t.first == p) {
            already = true;
            break;
          }
        }
        if (already) continue;
        for (const auto& m : live_maps) {
          if (slot_addr < m.start || slot_addr >= m.end) continue;
          if (m.is_private && m.inode == 0 && (m.perms & PROT_READ) != 0 &&
              (m.perms & PROT_WRITE) == 0) {
            const int orig_p = static_cast<int>(m.perms);
            if (mprotect(reinterpret_cast<void*>(p), ps, orig_p | PROT_WRITE) ==
                0) {
              temporaries.emplace_back(p, orig_p);
            }
          }
          break;
        }
      }
      auto restoreTempProts = [&]() {
        if (temporaries.empty()) return;
        const auto after_maps = process::parseMaps("self");
        for (const auto& t : temporaries) {
          for (const auto& m : after_maps) {
            if (t.first < m.start || t.first >= m.end) continue;
            if (m.is_private && m.inode == 0) {
              (void)mprotect(reinterpret_cast<void*>(t.first), ps, t.second);
            }
            break;
          }
        }
      };

      drainPendingLspltQueueLocked();
      auto slot = std::make_unique<Slot>();
      if (!registerHook(unhook_target, unhook_vma_offset, symbol,
                        saved.original, &slot->value)) {
        restoreTempProts();
        if (!saved.direct_slots.empty()) {
          (void)plt_direct::patchSlots(saved.direct_slots, saved.replacement,
                                       true, nullptr, true, saved.original);
        }
        LOGE("lsplt: RegisterHook restore failed for %s", symbol);
        return false;
      }

      bool committed = false;
      {
        ActiveTargetScope target_scope(saved.base, saved.load_bias,
                                       unhook_vma_start, unhook_vma_end,
                                       &saved.lsplt_slots, symbol, false);
        committed = lsplt::CommitHook();
      }
      restoreTempProts();
      void* const previous = slot->value;
      const bool still_hooked =
          committed && !previous &&
          anySlotStillHooked(saved.lsplt_slots, saved.replacement);
      if (!committed || (!previous && still_hooked)) {
        g_lsplt_dirty_queue = true;
        drainPendingLspltQueueLocked();
        if (!saved.direct_slots.empty()) {
          (void)plt_direct::patchSlots(saved.direct_slots, saved.replacement,
                                       true, nullptr, true, saved.original);
        }
        g_retired_slots.push_back(std::move(slot));
        LOGE("lsplt: pltHook restore %s failed (committed=%d)", symbol,
             committed ? 1 : 0);
        return false;
      }
      if (!previous) {
        g_lsplt_dirty_queue = true;
        g_retired_slots.push_back(std::move(slot));
      }
    }

    g_records.erase(record);
    if (original) {
      __atomic_store_n(original, saved.replacement, __ATOMIC_RELEASE);
    }
    return true;
  }

  if (!target_live) return false;

  LspltLock lk;
  if (g_records.find(key) != g_records.end()) {
    LOGE("lsplt: pltHook %s is already hooked, unhook first", symbol);
    return false;
  }

  const auto scan =
      elfscan::inspectSymbolSlots(target->base, target->load_bias, symbol);
  if (!scan.valid_elf || scan.has_invalid_relent || scan.android_packed_error ||
      scan.has_unresolved_plt_slots || !scan.nonzero_addend_slots.empty() ||
      scan.slots.empty() || scan.values.empty() ||
      scan.values.front() == nullptr) {
    LOGE("lsplt: pltHook %s found no valid resolved relocation slot", symbol);
    return false;
  }
  void* const pre_resolved = scan.values.front();
  for (void* v : scan.values) {
    if (v != pre_resolved) {
      LOGE("lsplt: pltHook %s slots disagree on initial value", symbol);
      return false;
    }
  }

  const auto cur_maps = process::parseMaps("self");
  uintptr_t header_vma_start = 0;
  uintptr_t header_vma_end = 0;
  uint64_t header_vma_offset = 0;
  bool header_is_file_backed = false;
  const bool found_header_vma = findHeaderVmaInMaps(
      cur_maps, target->base, target->dev, target->inode, &header_vma_start,
      &header_vma_end, &header_vma_offset, &header_is_file_backed);
  const Record* header_lsplt_owner = nullptr;
  const bool header_owned_by_lsplt =
      isAddrInActiveLspltVmaLocked(target->base, &header_lsplt_owner);
  if (header_owned_by_lsplt && header_lsplt_owner) {
    header_vma_start = header_lsplt_owner->header_vma_start;
    header_vma_end = header_lsplt_owner->header_vma_end;
    header_vma_offset = header_lsplt_owner->header_vma_offset;
  }
  const bool header_anon_data_file =
      found_header_vma && !header_is_file_backed && !header_owned_by_lsplt &&
      target->inode != 0;
  const bool inode_overflows_ino_t =
      target->inode > static_cast<uint64_t>(std::numeric_limits<ino_t>::max());
  const uint64_t reg_offset =
      ((target->file_offset != 0 || header_vma_offset != 0) &&
       target->file_size != 0)
          ? std::min(header_vma_offset, target->file_offset)
          : 0;
  const bool lower_inode_offset_collision =
      !header_owned_by_lsplt &&
      hasLowerInodeOffsetCollisionInMaps(cur_maps, target->dev, target->inode,
                                         reg_offset, header_vma_start);

  const bool force_all_direct =
      target->dev == 0 || target->inode == 0 || inode_overflows_ino_t ||
      !found_header_vma || lower_inode_offset_collision ||
      isCriticalRuntimeImage(*target) || header_anon_data_file ||
      (!header_owned_by_lsplt && slotCollidesUnloadedGotLocked(target->base));

  std::vector<uintptr_t> lsplt_slots;
  std::vector<uintptr_t> direct_slots;
  for (uintptr_t slot_addr : scan.slots) {
    if (isAddrInActiveLspltVmaLocked(slot_addr, nullptr)) {
      lsplt_slots.push_back(slot_addr);
      continue;
    }
    if (force_all_direct || isAddrSharingActiveDirectPageLocked(slot_addr) ||
        slotCollidesUnloadedGotLocked(slot_addr)) {
      direct_slots.push_back(slot_addr);
      continue;
    }
    const process::MapEntry* slot_map = nullptr;
    for (const auto& m : cur_maps) {
      if (slot_addr >= m.start && slot_addr < m.end) {
        slot_map = &m;
        break;
      }
    }
    if (!slot_map) {
      LOGE("lsplt: pltHook %s slot %p is unmapped", symbol,
           reinterpret_cast<void*>(slot_addr));
      return false;
    }
    // Writable pages (e.g. non-RELRO .got.plt sharing a page with .data/.bss),
    // 16K compat exec pages, and genuine anonymous VMAs MUST be patched
    // in-place so lsplt never mremaps/rolls back .data on unhook.
    const bool slot_is_anon = slot_map->inode == 0 || slot_map->path.empty() ||
                              slot_map->path[0] == '[';
    const bool slot_is_writable = (slot_map->perms & PROT_WRITE) != 0;
    if (slot_is_writable || slot_is_anon ||
        elfscan::isCompat16kExecMap(*slot_map)) {
      direct_slots.push_back(slot_addr);
    } else {
      lsplt_slots.push_back(slot_addr);
    }
  }

  if (lsplt_slots.empty()) {
    void* const prior_orig =
        original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
    if (original) __atomic_store_n(original, pre_resolved, __ATOMIC_RELEASE);
    if (!plt_direct::patchScannedSlots(scan, replacement, true)) {
      auto dirty = plt_direct::filterSlotsEqual(scan.slots, replacement);
      if (!dirty.empty()) {
        (void)plt_direct::restoreSlots(dirty, pre_resolved, replacement, true);
      }
      if (original && !anySlotStillHooked(scan.slots, replacement)) {
        __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
      }
      LOGE("lsplt: pltHook %s direct patch failed", symbol);
      return false;
    }
    g_records[key] = Record{target->caller_base,
                            target->base,
                            target->load_bias,
                            target->dev,
                            target->inode,
                            target->file_offset,
                            target->file_size,
                            header_vma_start,
                            header_vma_end,
                            header_vma_offset,
                            caller_path,
                            symbol,
                            replacement,
                            pre_resolved,
                            scan.slots,
                            {},
                            std::move(direct_slots),
                            {},
                            false};
    return true;
  }

  if (target->inode >
      static_cast<uint64_t>(std::numeric_limits<ino_t>::max())) {
    LOGE("lsplt: pltHook %s refused because inode %llu overflows ino_t", symbol,
         static_cast<unsigned long long>(target->inode));
    return false;
  }

  if (process::hasDuplicateInodeMapping(
          target->dev, target->inode, target->base, target->file_offset,
          target->vma_start, target->vma_end, target->file_size)) {
    LOGE(
        "lsplt: pltHook %s refused because inode %llu is mapped multiple times",
        symbol, static_cast<unsigned long long>(target->inode));
    return false;
  }

  drainPendingLspltQueueLocked();
  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  auto slot = std::make_unique<Slot>();
  if (original) __atomic_store_n(original, pre_resolved, __ATOMIC_RELEASE);
  if (!registerHook(*target, header_vma_offset, symbol, replacement,
                    &slot->value)) {
    if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    LOGE("lsplt: RegisterHook failed for %s", symbol);
    return false;
  }

  bool committed = false;
  {
    ActiveTargetScope target_scope(target->base, target->load_bias,
                                   header_vma_start, header_vma_end,
                                   &lsplt_slots, symbol, false);
    committed = lsplt::CommitHook();
  }
  void* const resolved = slot->value;
  if (!committed || !resolved) {
    g_lsplt_dirty_queue = true;
    drainPendingLspltQueueLocked();
    if (resolved) {
      auto rollback_slot = std::make_unique<Slot>();
      if (registerHook(*target, header_vma_offset, symbol, resolved,
                       &rollback_slot->value)) {
        ActiveTargetScope target_scope(target->base, target->load_bias,
                                       header_vma_start, header_vma_end,
                                       &lsplt_slots, symbol, false);
        (void)lsplt::CommitHook();
      }
      g_retired_slots.push_back(std::move(rollback_slot));
    }
    g_retired_slots.push_back(std::move(slot));
    if (original && !anySlotStillHooked(lsplt_slots, replacement)) {
      __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    }
    LOGE("lsplt: pltHook %s failed (%s)", symbol,
         committed ? "symbol not found in PLT" : "CommitHook failed");
    return false;
  }

  if (!direct_slots.empty()) {
    if (!plt_direct::patchSlots(direct_slots, replacement, true, nullptr, true,
                                pre_resolved)) {
      auto dirty_direct =
          plt_direct::filterSlotsEqual(direct_slots, replacement);
      if (!dirty_direct.empty()) {
        (void)plt_direct::restoreSlots(dirty_direct, pre_resolved, replacement,
                                       true);
      }
      auto rollback_slot = std::make_unique<Slot>();
      if (registerHook(*target, header_vma_offset, symbol, resolved,
                       &rollback_slot->value)) {
        ActiveTargetScope target_scope(target->base, target->load_bias,
                                       header_vma_start, header_vma_end,
                                       &lsplt_slots, symbol, false);
        (void)lsplt::CommitHook();
      }
      g_retired_slots.push_back(std::move(rollback_slot));
      g_retired_slots.push_back(std::move(slot));
      if (original && !anySlotStillHooked(scan.slots, replacement)) {
        __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
      }
      LOGE("lsplt: pltHook %s hybrid direct slot patch failed", symbol);
      return false;
    }
  }

  if (original && resolved != pre_resolved) {
    __atomic_store_n(original, resolved, __ATOMIC_RELEASE);
  }
  const auto post_maps = process::parseMaps("self");
  auto lsplt_vmas = captureSlotVmasInMaps(post_maps, lsplt_slots);
  g_records[key] = Record{target->caller_base,
                          target->base,
                          target->load_bias,
                          target->dev,
                          target->inode,
                          target->file_offset,
                          target->file_size,
                          header_vma_start,
                          header_vma_end,
                          header_vma_offset,
                          caller_path,
                          symbol,
                          replacement,
                          resolved,
                          scan.slots,
                          std::move(lsplt_slots),
                          std::move(direct_slots),
                          std::move(lsplt_vmas),
                          false};
  return true;
}

const PltBackendVtable kLspltVtable = {
    kBackendAbiVersion,
    kCapSupportsUnhook | kCapRequiresSingleThread,
    "lsplt",
    lspltInit,
    lspltHook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::PltBackendVtable*
znn_plt_backend_query() {
  return &znn::hook::backend::kLspltVtable;
}
