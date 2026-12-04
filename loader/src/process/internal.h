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

#pragma once

#include <sched.h>
#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "process/self.h"

namespace znn::process::detail {

constexpr int kEpochSyncOptimisticAttempts = 6;

#if defined(__aarch64__)
#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif
#ifndef AT_HWCAP2
#define AT_HWCAP2 26
#endif
#ifndef HWCAP2_BTI
#define HWCAP2_BTI (1UL << 17)
#endif

enum class EntryBtiKind : uint8_t {
  kNone = 0,
  kBtiC = 1,
  kBtiJ = 2,
  kBtiJC = 3,
};
#endif

struct CodePageState {
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t offset = 0;
  bool has_identity = false;
  uint32_t active_writers = 0;
  bool has_base_prot = false;
  int base_prot = 0;
#if defined(__aarch64__)
  bool bti_probed = false;
  bool had_bti = false;
  std::map<uintptr_t, EntryBtiKind> orig_entry_kinds;
  std::map<uintptr_t, uint32_t> orig_entry_words;
  std::set<uintptr_t> non_bti_targets;
#endif
};

extern std::mutex g_bti_mutex;
extern std::map<uintptr_t, CodePageState> g_bti_pages;
extern std::atomic<uint64_t> g_prot_epoch;

class ProtEpochWriterGuard {
 public:
  ProtEpochWriterGuard() noexcept {
    g_prot_epoch.fetch_add(1, std::memory_order_acq_rel);
  }
  ~ProtEpochWriterGuard() noexcept {
    g_prot_epoch.fetch_add(1, std::memory_order_release);
  }
  ProtEpochWriterGuard(const ProtEpochWriterGuard&) = delete;
  ProtEpochWriterGuard& operator=(const ProtEpochWriterGuard&) = delete;
};

template <typename ProbeFn>
inline bool syncMapsWithEpoch(std::unique_lock<std::mutex>& lk,
                              std::vector<MapEntry>* out_maps,
                              ProbeFn&& probe_fn) {
  for (int attempt = 0; attempt < kEpochSyncOptimisticAttempts; ++attempt) {
    if (attempt >= 2) {
      sched_yield();
    }
    uint64_t snap_epoch = g_prot_epoch.load(std::memory_order_acquire);
    if ((snap_epoch & 1u) != 0) {
      lk.lock();
      lk.unlock();
      snap_epoch = g_prot_epoch.load(std::memory_order_acquire);
      if ((snap_epoch & 1u) != 0) continue;
    }
    *out_maps = parseMaps("self");
    if (out_maps->empty() || !probe_fn(*out_maps)) {
      if (g_prot_epoch.load(std::memory_order_acquire) != snap_epoch) {
        continue;
      }
      return false;
    }
    lk.lock();
    if (g_prot_epoch.load(std::memory_order_acquire) == snap_epoch) {
      return true;
    }
    lk.unlock();
  }
  lk.lock();
  if ((g_prot_epoch.load(std::memory_order_acquire) & 1u) != 0) {
    lk.unlock();
    return false;
  }
  *out_maps = parseMaps("self");
  if (out_maps->empty() || !probe_fn(*out_maps)) {
    lk.unlock();
    return false;
  }
  return true;
}

inline bool syncMapsWithEpoch(std::unique_lock<std::mutex>& lk,
                              std::vector<MapEntry>* out_maps) {
  return syncMapsWithEpoch(lk, out_maps,
                           [](const std::vector<MapEntry>&) { return true; });
}

inline size_t validPageSize() {
  const long raw_ps = sysconf(_SC_PAGESIZE);
  if (raw_ps <= 0 || (raw_ps & (raw_ps - 1)) != 0) return 0;
  return static_cast<size_t>(raw_ps);
}

inline bool btiIdentityChanged(const CodePageState& st, dev_t dev,
                               uint64_t inode, uint64_t page_offset) {
  if (st.has_identity) {
    return st.dev != dev || st.inode != inode || st.offset != page_offset;
  }
  return inode != 0;
}

inline uint64_t pageBaseOffset(const MapEntry& m, uintptr_t page) {
  return m.offset + static_cast<uint64_t>(page - m.start);
}

const hook::backend::HostServices* activeHostServices();
const void* localHookCallerOwner();

bool readProcFile(const char* path, std::string* out);
bool isCompat16kExecMap(const MapEntry& m);
std::string stripDeletedSuffix(const std::string& p);
std::string extractCompat16kPath(const std::string& map_path);
const MapEntry* findMapCovering(const std::vector<MapEntry>& maps,
                                uintptr_t addr, size_t len);

#if defined(__aarch64__)
bool cpuSupportsArm64Bti();
EntryBtiKind classifyArm64BtiLandingPad(uint32_t insn);
bool satisfiesEntryBtiKind(EntryBtiKind orig_kind, EntryBtiKind new_kind);
bool isArm64BtiJumpLandingPad(uint32_t insn);
bool mappingHasArm64Bti(uintptr_t addr);
bool pageShouldPreserveBti(uintptr_t addr, dev_t dev, uint64_t inode,
                           uint64_t page_offset);
bool spanShouldPreserveBti(const std::vector<MapEntry>& maps, uintptr_t addr,
                           size_t len, dev_t fallback_dev,
                           uint64_t fallback_inode, uint64_t fallback_offset);
bool promoteXomPageReadable(const std::vector<MapEntry>& maps,
                            const MapEntry& m, uintptr_t addr, size_t len);
#endif

}  // namespace znn::process::detail
