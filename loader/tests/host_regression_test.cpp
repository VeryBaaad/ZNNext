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
 * Copyright (C) 2026 Rouyashiki Developers
 */

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

#include "hook/backend.h"
#include "hook/prologue_checks.h"
#include "ipc/plan.h"
#if defined(__linux__)
#include <sys/mman.h>
#include <unistd.h>

#include "hook/plt_elf_aps2.cpp"
#include "hook/plt_elf_maps.cpp"
#include "hook/plt_elf_scan.cpp"
#include "hook/plt_elf_scan.h"
#include "process/bti.cpp"
#include "process/code_patch.cpp"
#include "process/code_protect.cpp"
#include "process/code_write.cpp"
#include "process/dup_maps.cpp"
#include "process/got_patch.cpp"
#include "process/maps.cpp"
#include "process/mem_query.cpp"
#include "process/self.cpp"
#endif

namespace {

int g_failures = 0;

#define EXPECT_TRUE(cond)                                                  \
  do {                                                                     \
    if (!(cond)) {                                                         \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      ++g_failures;                                                        \
    }                                                                      \
  } while (0)

#define REQUIRE_TRUE(cond)                                                 \
  do {                                                                     \
    if (!(cond)) {                                                         \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      ++g_failures;                                                        \
      return;                                                              \
    }                                                                      \
  } while (0)

#define EXPECT_FALSE(cond) EXPECT_TRUE(!(cond))
#define EXPECT_EQ(a, b) EXPECT_TRUE((a) == (b))

static_assert(std::is_standard_layout_v<znn::ipc::PlanString>);
static_assert(std::is_standard_layout_v<znn::ipc::PlanModule>);
static_assert(std::is_standard_layout_v<znn::ipc::Plan>);
static_assert(sizeof(znn::ipc::PlanString) == 8);
static_assert(alignof(znn::ipc::PlanString) == 4);
static_assert(sizeof(znn::ipc::PlanModule) == 20);
static_assert(alignof(znn::ipc::PlanModule) == 4);
static_assert(sizeof(znn::ipc::Plan) == 112);
static_assert(alignof(znn::ipc::Plan) == 4);
static_assert(sizeof(znn::hook::backend::PltTarget::inode) == 8);
static_assert(sizeof(znn::hook::backend::PltTarget::file_offset) == 8);
static_assert(
    std::is_same_v<
        decltype(znn::hook::backend::HostServices::apply_code_page_protection),
        bool (*)(uintptr_t, size_t, int, bool, bool)>);
static_assert(std::is_same_v<
              decltype(znn::hook::backend::HostServices::record_code_entry_bti),
              bool (*)(uintptr_t)>);
static_assert(
    std::is_same_v<decltype(znn::hook::backend::HostServices::patch_got_slots),
                   bool (*)(const uintptr_t*, size_t, void*, bool, void*, bool,
                            void**)>);
static_assert(
    std::is_same_v<decltype(znn::hook::backend::HostServices::write_code_bytes),
                   bool (*)(uintptr_t, const void*, size_t, int, bool)>);
static_assert(std::is_same_v<decltype(znn::hook::backend::HostServices::
                                          check_arm64_relocated_bti_safety),
                             bool (*)(uintptr_t, size_t)>);

// --- Test 0: Production Plan v8 and Backend HostServices wire layouts ---
void testProductionPlanAndBackendAbi() {
  using znn::ipc::Plan;
  using znn::ipc::PlanModule;
  using znn::ipc::PlanString;

  EXPECT_EQ(znn::ipc::kPlanMagic, 0x5A4E4E31u);
  EXPECT_EQ(znn::ipc::kPlanVersion, 8u);
  EXPECT_EQ(znn::ipc::kPlanHeaderSize, 112u);
  EXPECT_EQ(znn::ipc::kPlanModuleSize, 20u);
  EXPECT_EQ(znn::ipc::kCompanionTokenBytes, 16u);

  EXPECT_EQ(offsetof(PlanString, offset), 0u);
  EXPECT_EQ(offsetof(PlanString, length), 4u);

  EXPECT_EQ(offsetof(PlanModule, fd), 0u);
  EXPECT_EQ(offsetof(PlanModule, flags), 4u);
  EXPECT_EQ(offsetof(PlanModule, index), 8u);
  EXPECT_EQ(offsetof(PlanModule, path), 12u);
  EXPECT_EQ(znn::ipc::kPlanModuleCompanion, 1u);
  EXPECT_EQ(znn::ipc::kPlanModuleZygisk, 2u);

  EXPECT_EQ(offsetof(Plan, magic), 0u);
  EXPECT_EQ(offsetof(Plan, version), 4u);
  EXPECT_EQ(offsetof(Plan, size), 8u);
  EXPECT_EQ(offsetof(Plan, module_count), 12u);
  EXPECT_EQ(offsetof(Plan, nonce), 16u);
  EXPECT_EQ(offsetof(Plan, token), 20u);
  EXPECT_EQ(offsetof(Plan, loader_fd), 36u);
  EXPECT_EQ(offsetof(Plan, zygisk_fd), 40u);
  EXPECT_EQ(offsetof(Plan, inline_fd), 44u);
  EXPECT_EQ(offsetof(Plan, inline_fallback_fd), 48u);
  EXPECT_EQ(offsetof(Plan, plt_fd), 52u);
  EXPECT_EQ(offsetof(Plan, plt_fallback_fd), 56u);
  EXPECT_EQ(offsetof(Plan, inline_engine), 60u);
  EXPECT_EQ(offsetof(Plan, inline_fallback_engine), 68u);
  EXPECT_EQ(offsetof(Plan, plt_engine), 76u);
  EXPECT_EQ(offsetof(Plan, plt_fallback_engine), 84u);
  EXPECT_EQ(offsetof(Plan, debugdata), 92u);
  EXPECT_EQ(offsetof(Plan, linker), 100u);
  EXPECT_EQ(offsetof(Plan, options), 108u);

  EXPECT_EQ(znn::hook::backend::kBackendAbiVersion, 4u);
  EXPECT_EQ(static_cast<uint32_t>(znn::hook::backend::kCapSupportsUnhook), 1u);
  EXPECT_EQ(static_cast<uint32_t>(znn::hook::backend::kCapRequiresSingleThread),
            2u);
  EXPECT_EQ(static_cast<uint32_t>(znn::hook::backend::kCapSupportsChaining),
            4u);
  EXPECT_EQ(
      static_cast<uint32_t>(znn::hook::backend::kCapUnhookRequiresSingleThread),
      8u);
}

// --- Test 1: LP32 64-bit StagedFd dev/ino comparison ---
void testStagedFd64BitInode() {
  struct StagedFd {
    int fd = -1;
    uint64_t dev = 0;
    uint64_t ino = 0;
  };
  const uint64_t st_dev = 0x0000000100000015ULL;
  const uint64_t st_ino = 0x0000000512345678ULL;

  StagedFd staged{512, st_dev, st_ino};
  EXPECT_TRUE(st_dev == staged.dev && st_ino == staged.ino);

  const uint32_t truncated_ino = static_cast<uint32_t>(st_ino);
  EXPECT_FALSE(st_ino == static_cast<uint64_t>(truncated_ino));
}

// --- Test 2: computePageRange wraparound guard (portable, no GNU builtins) ---
bool checkedAddUintptr(uintptr_t a, uintptr_t b, uintptr_t* out) {
  if (a > UINTPTR_MAX - b) return false;
  *out = a + b;
  return true;
}

bool computePageRangeRef(uintptr_t addr, size_t len, uintptr_t ps,
                         uintptr_t* out_begin, size_t* out_len) {
  if (addr == 0 || len == 0 || ps == 0 || (ps & (ps - 1)) != 0) return false;
  const uintptr_t mask = ps - 1;
  uintptr_t last_byte = 0;
  if (!checkedAddUintptr(addr, static_cast<uintptr_t>(len - 1), &last_byte)) {
    return false;
  }
  const uintptr_t begin = addr & ~mask;
  const uintptr_t last_page = last_byte & ~mask;
  uintptr_t span = 0;
  if (!checkedAddUintptr(last_page - begin, ps, &span)) return false;
  if (begin > UINTPTR_MAX - span) return false;
  if (out_begin) *out_begin = begin;
  if (out_len) *out_len = static_cast<size_t>(span);
  return true;
}

void testComputePageRangeTopPage() {
  const uintptr_t ps = 4096;
  const uintptr_t top_page = UINTPTR_MAX & ~(ps - 1);
  uintptr_t begin = 0;
  size_t span = 0;
  EXPECT_FALSE(computePageRangeRef(0, 16, ps, &begin, &span));
  EXPECT_FALSE(computePageRangeRef(0x1000, 0, ps, &begin, &span));
  EXPECT_FALSE(computePageRangeRef(0x1000, 16, 3000, &begin, &span));
  EXPECT_FALSE(computePageRangeRef(top_page, 16, ps, &begin, &span));
  EXPECT_FALSE(computePageRangeRef(top_page - 8, 32, ps, &begin, &span));

  EXPECT_TRUE(computePageRangeRef(top_page - ps, 16, ps, &begin, &span));
  EXPECT_EQ(begin, top_page - ps);
  EXPECT_EQ(span, ps);

  EXPECT_TRUE(computePageRangeRef(0x10ff8, 16, ps, &begin, &span));
  EXPECT_EQ(begin, static_cast<uintptr_t>(0x10000));
  EXPECT_EQ(span, static_cast<size_t>(2 * ps));
}

void testApplyFailureReleasesWriter() {
#if defined(__linux__)
  const long raw_ps = sysconf(_SC_PAGESIZE);
  const size_t ps = raw_ps > 0 ? static_cast<size_t>(raw_ps) : 4096u;
  void* page = mmap(nullptr, ps, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  REQUIRE_TRUE(page != MAP_FAILED);
  const uintptr_t addr = reinterpret_cast<uintptr_t>(page);
  const int orig = PROT_READ | PROT_EXEC;
  EXPECT_TRUE(mprotect(page, ps, orig) == 0);
  EXPECT_TRUE(znn::process::makeCodePagesWritable(addr, 4, orig, true));
  znn::process::detail::g_prot_epoch.fetch_add(1, std::memory_order_acq_rel);
  EXPECT_FALSE(
      znn::process::applyCodePageProtection(addr, 4, orig, false, true));
  const uintptr_t page_base = addr & ~(ps - 1);
  auto it = znn::process::detail::g_bti_pages.find(page_base);
  EXPECT_TRUE(it == znn::process::detail::g_bti_pages.end() ||
              it->second.active_writers == 0);
#if defined(__aarch64__)
  REQUIRE_TRUE(it != znn::process::detail::g_bti_pages.end());
  EXPECT_EQ(it->second.non_bti_targets.count(addr), static_cast<size_t>(1));
#endif
  while ((znn::process::detail::g_prot_epoch.load(std::memory_order_acquire) &
          1u) != 0) {
    znn::process::detail::g_prot_epoch.fetch_add(1, std::memory_order_acq_rel);
  }
  int prot = 0;
  bool exec = false;
  EXPECT_TRUE(znn::process::findMemoryProtection(addr, 4, &prot, &exec));
  EXPECT_TRUE(exec);
  EXPECT_EQ(prot & PROT_WRITE, 0);

  // Verify RAII CodePageWriteGuard releases writer and restores RX on early
  // scope exit without explicit finish().
  {
    znn::process::CodePageWriteGuard guard(addr, 4, orig, true, true);
    EXPECT_TRUE(guard.writable());
    auto active_it = znn::process::detail::g_bti_pages.find(page_base);
    REQUIRE_TRUE(active_it != znn::process::detail::g_bti_pages.end());
    EXPECT_EQ(active_it->second.active_writers, 1u);
  }
  auto post_it = znn::process::detail::g_bti_pages.find(page_base);
  EXPECT_TRUE(post_it == znn::process::detail::g_bti_pages.end() ||
              post_it->second.active_writers == 0);
  EXPECT_TRUE(znn::process::findMemoryProtection(addr, 4, &prot, &exec));
  EXPECT_TRUE(exec);
  EXPECT_EQ(prot & PROT_WRITE, 0);

  znn::process::detail::g_bti_pages.erase(page_base);
  munmap(page, ps);
#endif
}

void testSyncMapsWithEpochHighContention() {
#if defined(__linux__)
  const long raw_ps = sysconf(_SC_PAGESIZE);
  const size_t ps = raw_ps > 0 ? static_cast<size_t>(raw_ps) : 4096u;
  constexpr int kPages = 4;
  void* region = mmap(nullptr, ps * kPages, PROT_READ | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  REQUIRE_TRUE(region != MAP_FAILED);
  const uintptr_t base = reinterpret_cast<uintptr_t>(region);

  std::atomic<bool> stop{false};
  std::atomic<int> unexpected_failures{0};
  std::vector<std::thread> churners;
  for (int i = 0; i < 4; ++i) {
    churners.emplace_back([&, i]() {
      const uintptr_t p = base + static_cast<size_t>(i) * ps;
      while (!stop.load(std::memory_order_relaxed)) {
        std::lock_guard<std::mutex> lk(znn::process::detail::g_bti_mutex);
        znn::process::detail::ProtEpochWriterGuard eg;
        (void)mprotect(reinterpret_cast<void*>(p), ps, PROT_READ | PROT_EXEC);
      }
    });
  }

  std::vector<std::thread> readers;
  for (int t = 0; t < 4; ++t) {
    readers.emplace_back([&, t]() {
      const uintptr_t addr = base + static_cast<size_t>(t % kPages) * ps;
      for (int iter = 0; iter < 40; ++iter) {
        int prot = 0;
        bool exec = false;
        if (!znn::process::findMemoryProtection(addr, 4, &prot, &exec) ||
            !exec) {
          unexpected_failures.fetch_add(1, std::memory_order_relaxed);
          continue;
        }
        znn::process::CodePageWriteGuard wg(addr, 4, prot, true, true);
        if (!wg.writable() || !wg.finish(true)) {
          unexpected_failures.fetch_add(1, std::memory_order_relaxed);
        }
      }
    });
  }

  for (auto& r : readers) r.join();
  stop.store(true, std::memory_order_relaxed);
  for (auto& c : churners) c.join();

  EXPECT_EQ(unexpected_failures.load(), 0);
  for (int i = 0; i < kPages; ++i) {
    const uintptr_t p = base + static_cast<size_t>(i) * ps;
    auto it = znn::process::detail::g_bti_pages.find(p);
    EXPECT_TRUE(it == znn::process::detail::g_bti_pages.end() ||
                it->second.active_writers == 0);
  }
  munmap(region, ps * kPages);
#endif
}

// --- Test 3: Chained inline hook state machine concurrency & exception ---
struct HookSlotInfo {
  uint64_t identity = 0;
  uint32_t active_count = 0;
  uint32_t installing_count = 0;
  uint32_t unhooking_count = 0;
  uint32_t pending_self_unhook = 0;
  std::vector<const void*> deferred_owners;
};

void testChainedInlineHookStateMachine() {
  std::mutex mtx;
  std::map<uintptr_t, HookSlotInfo> states;
  std::atomic<int> backend_unhooks{0};
  std::atomic<bool> throw_on_unhook{false};

  auto drainDeferred = [&](uintptr_t key) {
    std::vector<const void*> deferred;
    {
      std::lock_guard<std::mutex> lk(mtx);
      auto it = states.find(key);
      if (it == states.end() || it->second.installing_count != 0 ||
          it->second.active_count == 0 || it->second.pending_self_unhook == 0) {
        return;
      }
      deferred.swap(it->second.deferred_owners);
      it->second.pending_self_unhook = 0;
      it->second.unhooking_count += static_cast<uint32_t>(deferred.size());
    }
    size_t remaining = deferred.size();
    struct Guard {
      std::mutex* m;
      std::map<uintptr_t, HookSlotInfo>* s;
      uintptr_t k;
      size_t* left;
      ~Guard() {
        if (*left == 0) return;
        std::lock_guard<std::mutex> lk(*m);
        auto it = s->find(k);
        if (it != s->end()) {
          const uint32_t dec = static_cast<uint32_t>(
              std::min<size_t>(*left, it->second.unhooking_count));
          it->second.unhooking_count -= dec;
          if (it->second.active_count == 0 &&
              it->second.installing_count == 0 &&
              it->second.unhooking_count == 0) {
            s->erase(it);
          }
        }
      }
    } guard{&mtx, &states, key, &remaining};

    for (const void* owner : deferred) {
      (void)owner;
      if (throw_on_unhook.load()) {
        throw std::runtime_error("simulated backend exception");
      }
      backend_unhooks.fetch_add(1);
      std::lock_guard<std::mutex> lk(mtx);
      --remaining;
      auto it = states.find(key);
      if (it != states.end()) {
        if (it->second.unhooking_count > 0) --it->second.unhooking_count;
        if (it->second.active_count > 0) --it->second.active_count;
        if (it->second.active_count == 0 && it->second.installing_count == 0 &&
            it->second.unhooking_count == 0) {
          states.erase(it);
        }
      }
    }
  };

  // Scenario A: Thread 1 succeeds while Thread 2 is still installing;
  // self-unhook queued; Thread 2 fails -> InstallGuard must drain it.
  const uintptr_t kKey = 0x10000;
  {
    HookSlotInfo slot{};
    slot.identity = 1;
    slot.installing_count = 2;
    states[kKey] = slot;
  }
  {
    std::lock_guard<std::mutex> lk(mtx);
    auto& st = states[kKey];
    --st.installing_count;
    ++st.active_count;
    EXPECT_TRUE(st.installing_count > 0);
    ++st.pending_self_unhook;
    st.deferred_owners.push_back(reinterpret_cast<const void*>(0x1));
  }
  {
    bool should_drain = false;
    {
      std::lock_guard<std::mutex> lk(mtx);
      auto& st = states[kKey];
      --st.installing_count;
      should_drain = (st.installing_count == 0 && st.active_count > 0 &&
                      st.pending_self_unhook > 0);
    }
    EXPECT_TRUE(should_drain);
    if (should_drain) drainDeferred(kKey);
  }
  EXPECT_EQ(backend_unhooks.load(), 1);
  EXPECT_TRUE(states.find(kKey) == states.end());

  // Scenario B: Exception in deferred unhook must not leak unhooking_count.
  {
    HookSlotInfo slot{};
    slot.identity = 1;
    slot.active_count = 2;
    slot.pending_self_unhook = 2;
    slot.deferred_owners = {reinterpret_cast<const void*>(0x1),
                            reinterpret_cast<const void*>(0x2)};
    states[kKey] = slot;
  }
  throw_on_unhook.store(true);
  bool caught = false;
  try {
    drainDeferred(kKey);
  } catch (const std::runtime_error&) {
    caught = true;
  }
  EXPECT_TRUE(caught);
  auto ex_it = states.find(kKey);
  REQUIRE_TRUE(ex_it != states.end());
  EXPECT_EQ(ex_it->second.unhooking_count, 0u);
  EXPECT_EQ(ex_it->second.active_count, 2u);
  states.erase(ex_it);

  // Scenario C: Real multithreaded contention across installs and deferred
  // self-unhooks on shared hook slots.
  throw_on_unhook.store(false);
  backend_unhooks.store(0);
  constexpr int kThreads = 8;
  constexpr int kIterations = 200;
  constexpr uintptr_t kSlotCount = 4;
  std::atomic<int> start_barrier{0};

  std::vector<std::thread> workers;
  workers.reserve(kThreads);
  for (int tid = 0; tid < kThreads; ++tid) {
    workers.emplace_back([&, tid]() {
      start_barrier.fetch_add(1, std::memory_order_acq_rel);
      while (start_barrier.load(std::memory_order_acquire) < kThreads) {
        std::this_thread::yield();
      }
      const void* owner =
          reinterpret_cast<const void*>(static_cast<uintptr_t>(tid + 1));
      for (int iter = 0; iter < kIterations; ++iter) {
        const uintptr_t key =
            0x20000 + static_cast<uintptr_t>((iter + tid) % kSlotCount) * 0x100;
        {
          std::lock_guard<std::mutex> lk(mtx);
          auto& st = states[key];
          st.identity = 1;
          ++st.installing_count;
        }
        if ((iter & 3) == 0) {
          std::this_thread::yield();
        }
        bool should_drain = false;
        {
          std::lock_guard<std::mutex> lk(mtx);
          auto& st = states[key];
          --st.installing_count;
          ++st.active_count;
          ++st.pending_self_unhook;
          st.deferred_owners.push_back(owner);
          should_drain = (st.installing_count == 0 && st.active_count > 0 &&
                          st.pending_self_unhook > 0);
        }
        if (should_drain) {
          drainDeferred(key);
        }
      }
    });
  }
  for (auto& worker : workers) {
    worker.join();
  }
  for (uintptr_t s = 0; s < kSlotCount; ++s) {
    drainDeferred(0x20000 + s * 0x100);
  }
  EXPECT_EQ(backend_unhooks.load(), kThreads * kIterations);
  EXPECT_TRUE(states.empty());
}

// --- Test 4: BTI page identity across multi-VMA & reload ---
void testBtiMultiVmaAndIdentity() {
  enum class EntryBtiKind { kNone, kBtiC, kBtiJ, kBtiJC };
  struct MapEntry {
    uintptr_t start;
    uintptr_t end;
    uintptr_t offset;
    uint64_t dev;
    uint64_t inode;
  };
  struct BtiPageState {
    uint64_t dev = 0;
    uint64_t inode = 0;
    uintptr_t offset = 0;
    bool has_identity = false;
    bool bti_probed = false;
    bool had_bti = false;
    std::map<uintptr_t, EntryBtiKind> orig_entry_kinds;
    std::set<uintptr_t> non_bti_targets;
  };

  std::vector<MapEntry> maps = {
      {0x10000, 0x11000, 0x0000, 7, 999},
      {0x11000, 0x12000, 0x0800, 7, 999},
  };
  auto findMap = [&](uintptr_t page) -> const MapEntry* {
    for (const auto& m : maps) {
      if (page >= m.start && page + 0x1000 <= m.end) return &m;
    }
    return nullptr;
  };
  auto pageOff = [](const MapEntry& m, uintptr_t page) {
    return m.offset + (page - m.start);
  };

  std::map<uintptr_t, BtiPageState> bti_pages;
  BtiPageState st{};
  st.dev = 7;
  st.inode = 999;
  st.offset = 0x0800;
  st.has_identity = true;
  st.bti_probed = true;
  st.had_bti = true;
  st.non_bti_targets.insert(0x11004);
  bti_pages[0x11000] = st;

  const MapEntry* m1 = findMap(0x11000);
  REQUIRE_TRUE(m1 != nullptr);
  EXPECT_EQ(pageOff(*m1, 0x11000), static_cast<uintptr_t>(0x0800));
  EXPECT_EQ(bti_pages[0x11000].offset, pageOff(*m1, 0x11000));

  MapEntry reloaded{0x11000, 0x12000, 0x0000, 7, 1000};
  auto& entry = bti_pages[0x11000];
  entry.orig_entry_kinds[0x11004] = EntryBtiKind::kBtiC;
  const uintptr_t new_off = pageOff(reloaded, 0x11000);
  if (entry.has_identity &&
      (entry.dev != reloaded.dev || entry.inode != reloaded.inode ||
       entry.offset != new_off)) {
    entry = BtiPageState{};
  }
  entry.dev = reloaded.dev;
  entry.inode = reloaded.inode;
  entry.offset = new_off;
  entry.has_identity = (reloaded.inode != 0);
  entry.orig_entry_kinds[0x11004] = EntryBtiKind::kBtiJC;
  EXPECT_EQ(entry.orig_entry_kinds[0x11004], EntryBtiKind::kBtiJC);
  EXPECT_TRUE(entry.non_bti_targets.empty());
}

// --- Test 5: fileRangeForTarget non-page-aligned PT_LOAD & binary search ---
void testPltAlignedPhdrAndBinarySearch() {
  const uintptr_t page_mask = 0xFFF;
  const uintptr_t load_bias = 0x70000000;
  const uintptr_t p_vaddr = 0x2234;
  const uintptr_t p_offset = 0x1234;
  const uintptr_t p_memsz = 0x4000;

  const uintptr_t apk_base = 0x40000;
  const uintptr_t backing_start = load_bias + 0x2000;
  const uintptr_t backing_offset = apk_base + 0x1000;

  const uintptr_t seg_start = load_bias + p_vaddr;
  const uintptr_t seg_end = seg_start + p_memsz;
  const uintptr_t aligned_seg_start = seg_start & ~page_mask;
  const uintptr_t padded_seg_end = (seg_end + page_mask) & ~page_mask;
  EXPECT_TRUE(backing_start >= aligned_seg_start &&
              backing_start < padded_seg_end);

  const uintptr_t seg_delta = backing_start - aligned_seg_start;
  const uintptr_t aligned_p_offset = p_offset & ~page_mask;
  const uintptr_t total_delta = aligned_p_offset + seg_delta;
  EXPECT_EQ(backing_offset - total_delta, apk_base);

  struct Vma {
    uintptr_t start;
    uintptr_t end;
  };
  std::vector<Vma> maps;
  maps.reserve(8192);
  for (size_t i = 0; i < 8192; ++i) {
    maps.push_back({0x100000 + i * 0x2000, 0x100000 + i * 0x2000 + 0x1000});
  }
  const uintptr_t target = 0x100000 + 6000 * 0x2000 + 0x100;
  auto it = std::upper_bound(
      maps.begin(), maps.end(), target,
      [](uintptr_t addr, const Vma& m) { return addr < m.end; });
  REQUIRE_TRUE(it != maps.end());
  EXPECT_TRUE(target >= it->start && target < it->end);
}

// --- Test 6: channel retry timeout clamping ---
void testChannelTimeoutClamping() {
  constexpr int kChannelSendTimeoutMs = 2000;
  auto computeTimeout = [](int64_t rem) -> int {
    if (rem <= 0) return -1;
    return static_cast<int>(
        rem < kChannelSendTimeoutMs ? rem : kChannelSendTimeoutMs);
  };
  EXPECT_EQ(computeTimeout(1500), 1500);
  EXPECT_EQ(computeTimeout(250), 250);
  EXPECT_EQ(computeTimeout(3000), 2000);
  EXPECT_EQ(computeTimeout(0), -1);
  EXPECT_EQ(computeTimeout(-10), -1);
}

// --- Test 7: Instruction prologue bitmask regression table ---
void testPrologueBitmasks() {
  // 7a. Dobby T32 ADR.W must reject Rn==PC (0xF) and allow SUBW SP / ADDW SP.
  auto dobbyRejectsT32Adr = [](uint16_t h0, uint16_t h1) {
    return ((h0 & 0xFBFFu) == 0xF20Fu || (h0 & 0xFBFFu) == 0xF2AFu) &&
           (h1 & 0x8000u) == 0x0000u;
  };
  EXPECT_TRUE(dobbyRejectsT32Adr(0xF20Fu, 0x0004u));
  EXPECT_TRUE(dobbyRejectsT32Adr(0xF2AFu, 0x0004u));
  EXPECT_FALSE(dobbyRejectsT32Adr(0xF2ADu, 0x0D10u));
  EXPECT_FALSE(dobbyRejectsT32Adr(0xF20Du, 0x0010u));

  // 7b. BaaadHook T32 LDRD (literal): 0xE95F (U=0) and 0xE9DF (U=1).
  auto baaadhookRejectsLdrdLiteral = [](uint16_t h0) {
    return (h0 & 0xFF7Fu) == 0xE95Fu;
  };
  EXPECT_TRUE(baaadhookRejectsLdrdLiteral(0xE95Fu));
  EXPECT_TRUE(baaadhookRejectsLdrdLiteral(0xE9DFu));
  EXPECT_FALSE(baaadhookRejectsLdrdLiteral(0xE950u));

  // 7c. Production ARM32 A32 & Thumb prologue screeners.
  using namespace znn::hook::prologue;
  // ARM32 A32: reject Rm==15 (add r0, r1, pc = 0xE081000F) and B/BX/UDF/POP pc.
  EXPECT_FALSE(isSafeArm32A32Insn(0xE081000Fu));
  EXPECT_FALSE(isSafeArm32A32Insn(0xEA000004u));
  EXPECT_FALSE(isSafeArm32A32Insn(0xE12FFF1Eu));
  EXPECT_FALSE(isSafeArm32A32Insn(0xE7F000F0u));
  EXPECT_FALSE(isSafeArm32A32Insn(0xE8BD8010u));
  EXPECT_FALSE(isSafeArm32A32Insn(0xE1200070u));  // BKPT
  EXPECT_FALSE(isSafeArm32A32Insn(0xEF000000u));  // SVC #0
  EXPECT_FALSE(isSafeArm32A32Insn(0xE12FFF20u));  // BXJ r0
  EXPECT_FALSE(isSafeArm32A32Insn(0xE92D8001u));  // STMDB sp!, {r0, pc}
  EXPECT_FALSE(isSafeArm32A32Insn(0xF5DF0000u));  // PLD [pc, #0]
  EXPECT_FALSE(isSafeArm32A32Insn(0xED9F0A04u));  // VLDR s0, [pc, #16]
  EXPECT_TRUE(isSafeArm32A32Insn(0xE92D4800u));   // push {fp, lr}
  EXPECT_TRUE(isSafeArm32A32Insn(0xE28DB004u));   // add fp, sp, #4
  EXPECT_TRUE(isSafeArm32A32Insn(0xE320F000u));   // NOP
  EXPECT_TRUE(isSafeArm32A32Insn(0xE3010234u));   // MOVW r0, #0x1234
  EXPECT_TRUE(isSafeArm32A32Insn(0xE730F211u));   // UDIV r0, r1, r2
  EXPECT_FALSE(isSafeArm32A32Insn(0xE73FF211u));  // UDIV pc, r1, r2
  EXPECT_TRUE(isSafeArm32A32Insn(0xE7EF0051u));   // UBFX r0, r1, #0, #16
  EXPECT_FALSE(isSafeArm32A32Insn(0xE7E7005Fu));  // UBFX r0, pc, #0, #8
  EXPECT_FALSE(isSafeArm32A32Insn(0xE1C0E0D0u));  // LDRD r14, r15, [r0]
  EXPECT_FALSE(isSafeArm32A32Insn(0xFD9F0A04u));  // LDC2 literal [pc, #16]
  EXPECT_FALSE(isSafeArm32A32Insn(0xE1000070u));  // HLT #0

  // Thumb: reject T16 B<cond>, IT, LDR literal, T32 B.W/BL/BLX, ADR.W, LDRD,
  // VLDR (all U/D bits), LDRB/H literal, POP.W {pc}, LDM.W {pc}, TBB/TBH,
  // and truncated 32-bit halfwords at buffer boundary.
  auto thumbSafe = [](const std::vector<uint16_t>& hw, size_t min_hw) {
    return isSafeThumbPrologueHalfwords(hw.data(), min_hw, hw.size());
  };
  EXPECT_FALSE(thumbSafe({0xD004u, 0xBF00u}, 1));          // T16 BEQ
  EXPECT_FALSE(thumbSafe({0xD104u, 0xBF00u}, 1));          // T16 BNE
  EXPECT_FALSE(thumbSafe({0xDF00u, 0xBF00u}, 1));          // T16 SVC
  EXPECT_FALSE(thumbSafe({0xDE00u, 0xBF00u}, 1));          // T16 UDF #0
  EXPECT_TRUE(thumbSafe({0xED2Du, 0x8B04u, 0xB580u}, 3));  // VPUSH {d8, d9}
  EXPECT_FALSE(thumbSafe({0xBF08u, 0x4600u}, 1));          // IT EQ
  EXPECT_FALSE(thumbSafe({0x4802u, 0xBF00u}, 1));          // T16 LDR literal
  EXPECT_FALSE(thumbSafe({0xF000u, 0xB804u}, 2));          // T32 B.W
  EXPECT_FALSE(thumbSafe({0xF000u, 0xF804u}, 2));          // T32 BL
  EXPECT_FALSE(thumbSafe({0xF000u, 0xE804u}, 2));          // T32 BLX
  EXPECT_FALSE(thumbSafe({0xF20Fu, 0x0004u}, 2));          // T32 ADR.W add
  EXPECT_FALSE(thumbSafe({0xF2AFu, 0x0004u}, 2));          // T32 ADR.W sub
  EXPECT_FALSE(thumbSafe({0xE95Fu, 0x0104u}, 2));          // T32 LDRD literal
  EXPECT_FALSE(thumbSafe({0xED9Fu, 0x0A04u}, 2));  // T32 VLDR literal (D=0)
  EXPECT_FALSE(thumbSafe({0xEDDFu, 0x0A04u}, 2));  // T32 VLDR literal (D=1)
  EXPECT_FALSE(thumbSafe({0xED5Fu, 0x0A04u}, 2));  // T32 VLDR literal (U=0,D=1)
  EXPECT_FALSE(thumbSafe({0xF89Fu, 0x0004u}, 2));  // T32 LDRB.W literal
  EXPECT_FALSE(thumbSafe({0xF8BFu, 0x0004u}, 2));  // T32 LDRH.W literal
  EXPECT_FALSE(thumbSafe({0xE8DFu, 0xF000u}, 2));  // T32 TBB [pc, r0]
  EXPECT_FALSE(thumbSafe({0xE8D1u, 0xF000u}, 2));  // T32 TBB [r1, r0]
  EXPECT_FALSE(thumbSafe({0xE8D2u, 0xF010u}, 2));  // T32 TBH [r2, r0, lsl #1]
  EXPECT_FALSE(thumbSafe({0xF8D0u, 0xF004u}, 2));  // T32 LDR.W pc, [r0, #4]
  EXPECT_FALSE(thumbSafe({0xE92Du, 0x8001u}, 2));  // T32 PUSH.W {r0, pc}
  EXPECT_FALSE(thumbSafe({0xE8BDu, 0x8010u}, 2));  // T32 POP.W pc
  EXPECT_FALSE(thumbSafe({0xF85Du, 0xFB04u}, 2));  // T32 POP.W {pc}
  EXPECT_FALSE(thumbSafe({0xE890u, 0x8001u}, 2));  // T32 LDM.W r0, {r0, pc}
  EXPECT_FALSE(thumbSafe({0xB580u, 0xF04Fu}, 2));  // Truncated 32-bit tail
  EXPECT_TRUE(thumbSafe({0xB580u, 0xAF00u, 0xF04Fu, 0x0000u}, 4));
  EXPECT_TRUE(thumbSafe({0xF2ADu, 0x0D10u, 0xF20Du, 0x0010u}, 4));
  EXPECT_FALSE(thumbSafe({0xFD9Fu, 0x0901u}, 2));  // T32 VLDR.16 / LDC2 literal
  {
    const uint16_t t16_r12[] = {0x4460u, 0xBF00u};         // ADD r0, r12
    const uint16_t t32_ldr_r12[] = {0xF8DCu, 0x0000u};     // LDR.W r0, [r12]
    const uint16_t t32_movw_imm12[] = {0xF24Cu, 0x0000u};  // MOVW r0, #0xC000
    EXPECT_TRUE(isThumbPrologueTouchingGpr(t16_r12, 1, 2, 12u));
    EXPECT_TRUE(isThumbPrologueTouchingGpr(t32_ldr_r12, 2, 2, 12u));
    EXPECT_FALSE(isThumbPrologueTouchingGpr(t32_movw_imm12, 2, 2, 12u));
  }

  // 7d. Production RV64 prologue screener (16-bit RVC + 32-bit base/FP/RVV).
  auto rv64Safe16 = [](const std::vector<uint16_t>& hws) {
    std::vector<uint8_t> bytes(hws.size() * 2);
    std::memcpy(bytes.data(), hws.data(), bytes.size());
    return isSafeRv64PrologueBytes(bytes.data(), bytes.size(), bytes.size());
  };
  auto rv64Safe32 = [](const std::vector<uint32_t>& ws) {
    std::vector<uint8_t> bytes(ws.size() * 4);
    std::memcpy(bytes.data(), ws.data(), bytes.size());
    return isSafeRv64PrologueBytes(bytes.data(), bytes.size(), bytes.size());
  };
  EXPECT_TRUE(rv64Safe16({0x2505u, 0x1141u}));  // c.addiw a0,1; c.addi sp,-16
  EXPECT_TRUE(rv64Safe16({0x0001u, 0x1141u}));  // c.nop; c.addi sp,-16
  EXPECT_FALSE(rv64Safe16({0x0081u}));          // c.addi x1, 0 (HINT)
  EXPECT_FALSE(rv64Safe16({0x8082u}));          // c.jr ra (ret)
  EXPECT_FALSE(rv64Safe16({0x8502u}));          // c.jr a0
  EXPECT_FALSE(rv64Safe16({0x9E02u}));          // c.jalr t3
  EXPECT_FALSE(rv64Safe16({0x9002u}));          // c.ebreak
  EXPECT_FALSE(rv64Safe16({0x8572u}));          // c.mv a0, t3
  // Any write to t3 must also be rejected because the relocation tail jump
  // clobbers t3 before resuming the original body.
  EXPECT_FALSE(rv64Safe16({0x4E05u, 0x8572u}));  // c.li t3,1; c.mv a0, t3
  EXPECT_FALSE(rv64Safe32({0x00100E13u}));       // addi t3, x0, 1
  EXPECT_FALSE(rv64Safe32({0x00100073u}));       // EBREAK
  EXPECT_FALSE(rv64Safe32({0x00000073u}));       // ECALL
  EXPECT_FALSE(rv64Safe32({0x00000017u}));       // AUIPC x0, 0
  EXPECT_FALSE(
      rv64Safe32({0x004000EFu, 0x00000013u}));  // JAL ra, +4 (inside 8B window)
  EXPECT_FALSE(rv64Safe32({0x008000EFu, 0x00000013u,
                           0x00000013u}));  // JAL ra, +8 (inside 12B window)
  EXPECT_TRUE(rv64Safe32(
      {0x010000EFu, 0x00000013u}));  // JAL ra, +16 (outside 8B+2B window)
  // JAL ra, +8 inside an 8-byte max_bytes window must be rejected because a
  // 4-byte instruction at offset max_bytes - 2 can overrun by 2 bytes.
  EXPECT_FALSE(rv64Safe32({0x008000EFu, 0x00000013u}));
  // RVV strided load (opcode 0x07, mop=2 -> bits[27:26]=2, rs2=28/t3) rejected.
  EXPECT_FALSE(rv64Safe32({0x09C10007u}));
  // RVV strided store (opcode 0x27, mop=2 -> bits[27:26]=2, rs2=28/t3)
  // rejected.
  EXPECT_FALSE(rv64Safe32({0x09C10027u}));
  // OP-FP reading t3 (rs1=28) (fcvt.s.w f0, t3 -> opcode 0x53)
  EXPECT_FALSE(rv64Safe32({0xD00E0053u}));
  // OP-FP writing f28 (fadd.s f28, f0, f1) must NOT be treated as writing t3
  EXPECT_TRUE(rv64Safe32({0x00100E53u}));
  // LOAD-FP (flw f0, 28(sp) -> opcode 0x07, imm[4:0]=28) must NOT be rejected
  EXPECT_TRUE(rv64Safe32({0x01C12007u}));
  // RVV reading t3 (rs1=28) (vsetvli x0, t3, e8 -> opcode 0x57)
  EXPECT_FALSE(rv64Safe32({0x000E7057u}));
  // RVV vcpop.m / vfirst.m writing t3 (rd=28, vs1=16 or 17)
  EXPECT_FALSE(rv64Safe32({0x40182E57u}));
  EXPECT_FALSE(rv64Safe32({0x4018AE57u}));

  // 7e. Production ARM64 early terminator / trap screener + SRX literal screen.
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0xD65F03C0u));  // RET
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0xD65F0BFFu));  // RETAA
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0xD65F0FFFu));  // RETAB
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0x14000004u));  // B
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0xD61F0200u));  // BR x16
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0xD61F0A1Fu));  // BRAAZ x16
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0xD61F0E1Fu));  // BRABZ x16
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0xD71F0A11u));  // BRAA x16, x17
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0xD71F0E11u));  // BRAB x16, x17
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0x00000000u));  // UDF #0
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0xD4200020u));  // BRK #1
  EXPECT_TRUE(isArm64EarlyTerminatorOrTrap(0xD4400000u));  // HLT #0
  EXPECT_FALSE(
      isArm64EarlyTerminatorOrTrap(0xA9BF7BFDu));  // STP x29, x30, [sp, #-16]!
  auto srxRejectsWord = [](uint32_t w) {
    return (w & 0x3B000000u) == 0x18000000u && (w & 0xBF000000u) != 0x18000000u;
  };
  EXPECT_TRUE(srxRejectsWord(0x1C000040u));
  EXPECT_TRUE(srxRejectsWord(0xD8000040u));
  EXPECT_FALSE(srxRejectsWord(0x58000040u));

  // 7f. Frida-Gum ARM64 4-insn & BTI PLT stub matcher.
  auto matchesPltStub = [](const std::vector<uint32_t>& insn) {
    size_t idx = 0;
    if (idx < insn.size() &&
        (insn[idx] == 0xd503245fu || insn[idx] == 0xd50324dfu)) {
      ++idx;
    }
    if (idx + 2 >= insn.size()) return false;
    if ((insn[idx] & 0x9f000000u) != 0x90000000u) return false;
    const uint32_t r1 = insn[idx] & 0x1fu;
    const uint32_t ldr = insn[idx + 1];
    if (r1 == 31u || (ldr & 0xffc00000u) != 0xf9400000u ||
        ((ldr >> 5) & 0x1fu) != r1) {
      return false;
    }
    const uint32_t r2 = ldr & 0x1fu;
    if (r2 == 31u) return false;
    size_t br_idx = idx + 2;
    if (br_idx + 1 < insn.size() &&
        (insn[br_idx] & 0xff800000u) == 0x91000000u &&
        (insn[br_idx] & 0x1fu) == r1 && ((insn[br_idx] >> 5) & 0x1fu) == r1) {
      ++br_idx;
    }
    return br_idx < insn.size() &&
           (insn[br_idx] & 0xfffffc1fu) == 0xd61f0000u &&
           ((insn[br_idx] >> 5) & 0x1fu) == r2;
  };
  EXPECT_TRUE(matchesPltStub(
      {0xd503245fu, 0x90000010u, 0xf9400211u, 0x91000210u, 0xd61f0220u}));
  EXPECT_TRUE(matchesPltStub({0x90000010u, 0xf9400210u, 0xd61f0200u}));
  EXPECT_FALSE(matchesPltStub({0xa9bf7bfdu, 0x910003fdu, 0xd65f03c0u}));

  // 7g. Production x86_64 decoder: ENDBR64, REX.W + 0x66 override, SIB/disp,
  // RIP-relative, INT3, UD2, JMP/RET.
  auto x8664SafePrologue = [](const std::vector<uint8_t>& code) {
    size_t off = 0;
    while (off < code.size()) {
      size_t len = 0;
      if (!decodeSafeX8664Insn(code.data() + off, code.size() - off, &len) ||
          len == 0) {
        return false;
      }
      off += len;
    }
    return true;
  };
  // endbr64; push rbp; mov rbp, rsp; sub rsp, 0x20
  EXPECT_TRUE(x8664SafePrologue({0xF3, 0x0F, 0x1E, 0xFA, 0x55, 0x48, 0x89, 0xE5,
                                 0x48, 0x83, 0xEC, 0x20}));
  // 66 48 81 EC 00 01 00 00 (REX.W overrides 0x66 -> imm32, 8 bytes)
  {
    const uint8_t insn[] = {0x66, 0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00};
    size_t len = 0;
    EXPECT_TRUE(decodeSafeX8664Insn(insn, sizeof(insn), &len));
    EXPECT_EQ(len, 8u);
  }
  // 66 81 EC 00 01 (no REX.W -> imm16, 5 bytes)
  {
    const uint8_t insn[] = {0x66, 0x81, 0xEC, 0x00, 0x01};
    size_t len = 0;
    EXPECT_TRUE(decodeSafeX8664Insn(insn, sizeof(insn), &len));
    EXPECT_EQ(len, 5u);
  }
  // 48 83 44 24 08 01 (add qword ptr [rsp+8], 1 -> SIB + disp8 + imm8, 6 bytes)
  {
    const uint8_t insn[] = {0x48, 0x83, 0x44, 0x24, 0x08, 0x01};
    size_t len = 0;
    EXPECT_TRUE(decodeSafeX8664Insn(insn, sizeof(insn), &len));
    EXPECT_EQ(len, 6u);
  }
  // lea rax, [rip + 0x10]
  EXPECT_FALSE(x8664SafePrologue({0x48, 0x8D, 0x05, 0x10, 0x00, 0x00, 0x00}));
  // jmp rel8, ret, int3, ud2, xbegin rel32
  EXPECT_FALSE(x8664SafePrologue({0xEB, 0x08}));
  EXPECT_FALSE(x8664SafePrologue({0xC3}));
  EXPECT_FALSE(x8664SafePrologue({0xCC}));
  EXPECT_FALSE(x8664SafePrologue({0x0F, 0x0B}));
  EXPECT_FALSE(x8664SafePrologue({0xC7, 0xF8, 0x04, 0x00, 0x00, 0x00}));
  // mov dword ptr [rsp+8], 42 (0xC7 /0 is allowed)
  EXPECT_TRUE(
      x8664SafePrologue({0xC7, 0x44, 0x24, 0x08, 0x2A, 0x00, 0x00, 0x00}));
  // >15B redundant prefixes, LOCK MOV, LEA reg,reg, prefixed ENDBR64 rejected
  EXPECT_FALSE(
      x8664SafePrologue({0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
                         0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x90}));
  EXPECT_FALSE(x8664SafePrologue({0xF0, 0x48, 0x89, 0x04, 0x24}));
  EXPECT_TRUE(x8664SafePrologue({0xF0, 0x48, 0x01, 0x04, 0x24}));
  EXPECT_FALSE(x8664SafePrologue({0x48, 0x8D, 0xC3}));
  EXPECT_FALSE(x8664SafePrologue({0x66, 0xF3, 0x0F, 0x1E, 0xFA}));
#if defined(__linux__)
  EXPECT_TRUE(znn::hook::elfscan::isAnonymousTransitionMap(0, 0, ""));
  EXPECT_TRUE(
      znn::hook::elfscan::isAnonymousTransitionMap(0, 0, "[anon:.bss]"));
  EXPECT_TRUE(znn::hook::elfscan::isAnonymousTransitionMap(
      0, 0, "[anon:page size compat]"));
  EXPECT_TRUE(znn::hook::elfscan::isAnonymousTransitionMap(
      0, 0, "[anon:16k:/data/local/tmp/libcompat_a.so]"));
  EXPECT_FALSE(znn::hook::elfscan::isAnonymousTransitionMap(0, 0, "[stack]"));
  EXPECT_FALSE(
      znn::hook::elfscan::isAnonymousTransitionMap(1, 2, "[anon:.bss]"));
  auto makeMap = [](int perms, uint64_t inode, const char* path,
                    bool is_private = true) {
    znn::process::MapEntry m{};
    m.perms = perms;
    m.inode = inode;
    m.is_private = is_private;
    m.path = path;
    return m;
  };
  EXPECT_TRUE(znn::hook::elfscan::isCompat16kExecMap(
      makeMap(PROT_READ | PROT_EXEC, 0, "[anon:page size compat]")));
  EXPECT_TRUE(znn::hook::elfscan::isCompat16kExecMap(makeMap(
      PROT_READ | PROT_EXEC, 0, "[anon:16k:/data/local/tmp/libcompat_a.so]")));
  EXPECT_FALSE(znn::hook::elfscan::isCompat16kExecMap(
      makeMap(PROT_READ | PROT_EXEC, 0, "[anon:page size compat]", false)));
  EXPECT_FALSE(znn::hook::elfscan::isCompat16kExecMap(
      makeMap(PROT_READ | PROT_EXEC, 0, "[anon:.bss]")));
  EXPECT_FALSE(znn::hook::elfscan::isCompat16kExecMap(
      makeMap(PROT_READ | PROT_EXEC, 42, "/system/lib64/libc.so")));
  EXPECT_FALSE(znn::hook::elfscan::isCompat16kExecMap(
      makeMap(PROT_READ, 0, "[anon:16k:/data/local/tmp/libcompat_a.so]")));
#endif

  // 7h. ARM64 prologue helpers: GPR touch, PC branch decode, BTI landing pad.
  EXPECT_TRUE(isArm64Trap(0x00000000u));
  EXPECT_TRUE(isArm64Trap(0xD4200000u));
  EXPECT_TRUE(isArm64Trap(0xD4400000u));
  EXPECT_FALSE(isArm64Trap(0xD503201Fu));  // NOP

  EXPECT_TRUE(isArm64BcCond(0x54000050u));   // BC.EQ +8
  EXPECT_FALSE(isArm64BcCond(0x54000040u));  // B.EQ +8

  EXPECT_TRUE(isArm64BtiCallLandingPad(0xD503245Fu));   // BTI c
  EXPECT_TRUE(isArm64BtiCallLandingPad(0xD50324DFu));   // BTI jc
  EXPECT_TRUE(isArm64BtiCallLandingPad(0xD503233Fu));   // PACIASP
  EXPECT_TRUE(isArm64BtiCallLandingPad(0xD503237Fu));   // PACIBSP
  EXPECT_FALSE(isArm64BtiCallLandingPad(0xD503249Fu));  // BTI j (not c)
  EXPECT_FALSE(isArm64BtiCallLandingPad(0xD503201Fu));  // NOP

  {
    uintptr_t dst = 0;
    EXPECT_TRUE(
        decodeArm64PcBranchTarget(0x10000, 0x14000400u, &dst));  // B +0x1000
    EXPECT_EQ(dst, static_cast<uintptr_t>(0x11000));
    EXPECT_TRUE(
        decodeArm64PcBranchTarget(0x10000, 0x94000400u, &dst));  // BL +0x1000
    EXPECT_EQ(dst, static_cast<uintptr_t>(0x11000));
    EXPECT_TRUE(
        decodeArm64PcBranchTarget(0x10000, 0x54000040u, &dst));  // B.EQ +8
    EXPECT_EQ(dst, static_cast<uintptr_t>(0x10008));
    EXPECT_TRUE(
        decodeArm64PcBranchTarget(0x10000, 0x54000050u, &dst));  // BC.EQ +8
    EXPECT_EQ(dst, static_cast<uintptr_t>(0x10008));
    EXPECT_TRUE(
        decodeArm64PcBranchTarget(0x10000, 0xB4FFFFE0u, &dst));  // CBZ -4
    EXPECT_EQ(dst, static_cast<uintptr_t>(0x0FFFC));
    EXPECT_TRUE(
        decodeArm64PcBranchTarget(0x10000, 0x36000040u, &dst));  // TBZ +8
    EXPECT_EQ(dst, static_cast<uintptr_t>(0x10008));
    EXPECT_FALSE(decodeArm64PcBranchTarget(0x10000, 0xD503201Fu, &dst));
  }

  EXPECT_FALSE(isArm64InsnTouchingGpr(0xD503201Fu, 17u));  // NOP
  EXPECT_FALSE(isArm64InsnTouchingGpr(0x54000050u, 16u));  // BC.EQ +8
  EXPECT_FALSE(
      isArm64InsnTouchingGpr(0xA9BF7BFDu, 17u));  // STP x29, x30, [sp, #-16]!
  EXPECT_FALSE(isArm64InsnTouchingGpr(0x910003FDu, 17u));  // MOV x29, sp
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x91004231u, 17u));   // ADD x17, x17, #16
  EXPECT_TRUE(isArm64InsnTouchingGpr(0xAA1103E0u, 17u));   // MOV x0, x17
  EXPECT_TRUE(isArm64InsnTouchingGpr(0xF9400220u, 17u));   // LDR x0, [x17]
  EXPECT_TRUE(isArm64InsnTouchingGpr(0xB4000050u, 16u));   // CBZ x16, +8
  EXPECT_FALSE(
      isArm64InsnTouchingGpr(0xB4000050u, 17u));  // CBZ x16, +8 (not x17)
  EXPECT_TRUE(isArm64InsnTouchingGpr(0xD503211Fu, 16u));   // PACIA1716 -> x16
  EXPECT_TRUE(isArm64InsnTouchingGpr(0xD503211Fu, 17u));   // PACIA1716 -> x17
  EXPECT_FALSE(isArm64InsnTouchingGpr(0xD503233Fu, 16u));  // PACIASP != x16
  EXPECT_TRUE(isArm64InsnTouchingGpr(0xD503233Fu, 30u));   // PACIASP -> x30
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x94000002u, 30u));   // BL -> x30
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x93D11020u, 17u));   // EXTR Rm=x17
  EXPECT_TRUE(isArm64InsnTouchingGpr(0xF831005Fu, 17u));   // STADD x17, [x2]
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x48307C40u, 17u));   // CASP pair x16/x17
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x48707C40u, 17u));   // CASPA pair x16/x17
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x4830FC40u, 17u));   // CASPL pair x16/x17
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x4870FC40u, 17u));   // CASPAL x16/x17
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x0870FC40u, 17u));   // CASPAL w16/w17
  EXPECT_FALSE(isArm64InsnTouchingGpr(0x4870FC40u, 18u));  // CASPAL != x18
  EXPECT_FALSE(isArm64InsnTouchingGpr(0x58000220u, 17u));  // LDR x0, lit (imm)
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x58000220u, 0u));    // LDR x0, lit -> x0
  EXPECT_FALSE(isArm64InsnTouchingGpr(0x5C000231u, 17u));  // LDR d17, lit
  EXPECT_FALSE(isArm64InsnTouchingGpr(0xD8000220u, 17u));  // PRFM lit (imm)
  EXPECT_FALSE(isArm64InsnTouchingGpr(0xD8000220u, 0u));   // PRFM lit (!GPR)
  EXPECT_FALSE(isArm64InsnTouchingGpr(0x3DC00011u, 17u));  // LDR q17, [x0]
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x9E42F200u, 16u));   // SCVTF d0, x16, #4
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x4E080E00u, 16u));   // DUP v0.2d, x16
  EXPECT_TRUE(isArm64InsnTouchingGpr(0x4E083C10u, 16u));   // UMOV x16, v0.d[0]
}

#if defined(__linux__)
// --- Test 8: Production process/self.cpp (H2, H3, computePageRange) ---
void testProductionProcessSelf() {
  const long raw_ps = sysconf(_SC_PAGESIZE);
  REQUIRE_TRUE(raw_ps > 0);
  const size_t ps = static_cast<size_t>(raw_ps);

  // 8a. Production computePageRange
  {
    uintptr_t begin = 0;
    size_t span = 0;
    const uintptr_t top_page = UINTPTR_MAX & ~(static_cast<uintptr_t>(ps) - 1u);
    EXPECT_FALSE(znn::process::computePageRange(0, 16, &begin, &span));
    EXPECT_FALSE(znn::process::computePageRange(top_page, 16, &begin, &span));
    EXPECT_TRUE(znn::process::computePageRange(ps * 4 - 8, 16, &begin, &span));
    EXPECT_EQ(begin, static_cast<uintptr_t>(ps * 3));
    EXPECT_EQ(span, ps * 2);
  }

  // 8b. H2: patchGotSlots across rw-p -> r--p and r--p -> rw-p transitions
  {
    void* mem = mmap(nullptr, ps, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE_TRUE(mem != MAP_FAILED);
    auto* slot = reinterpret_cast<void**>(mem);
    void* v0 = reinterpret_cast<void*>(0x1111);
    void* v1 = reinterpret_cast<void*>(0x2222);
    void* v2 = reinterpret_cast<void*>(0x3333);
    *slot = v0;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(slot);

    void* old_val = nullptr;
    EXPECT_TRUE(znn::process::patchGotSlots(&addr, 1, v1, false, nullptr, false,
                                            &old_val));
    EXPECT_EQ(old_val, v0);
    EXPECT_EQ(*slot, v1);

    EXPECT_EQ(mprotect(mem, ps, PROT_READ), 0);
    EXPECT_TRUE(
        znn::process::patchGotSlots(&addr, 1, v2, true, v1, false, &old_val));
    EXPECT_EQ(old_val, v1);
    EXPECT_EQ(*slot, v2);
    int prot_after_ro = 0;
    EXPECT_TRUE(znn::process::findMemoryProtection(addr, sizeof(void*),
                                                   &prot_after_ro));
    EXPECT_EQ(prot_after_ro & (PROT_READ | PROT_WRITE | PROT_EXEC), PROT_READ);

    EXPECT_EQ(mprotect(mem, ps, PROT_READ | PROT_WRITE), 0);
    EXPECT_TRUE(
        znn::process::patchGotSlots(&addr, 1, v0, true, v2, false, &old_val));
    EXPECT_EQ(*slot, v0);
    int prot_after_rw = 0;
    EXPECT_TRUE(znn::process::findMemoryProtection(addr, sizeof(void*),
                                                   &prot_after_rw));
    EXPECT_EQ(prot_after_rw & (PROT_READ | PROT_WRITE | PROT_EXEC),
              PROT_READ | PROT_WRITE);

    munmap(mem, ps);
  }

  // 8c. H3: makeCodePagesWritable rollback restores RX when second page fails
  {
    void* two = mmap(nullptr, ps * 2, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE_TRUE(two != MAP_FAILED);
    auto* p0 = static_cast<uint8_t*>(two);
    auto* p1 = p0 + ps;
    EXPECT_EQ(mprotect(p0, ps, PROT_READ | PROT_EXEC), 0);
    EXPECT_EQ(munmap(p1, ps), 0);

    const uintptr_t span_addr = reinterpret_cast<uintptr_t>(p0) + ps - 8;
    EXPECT_FALSE(znn::process::makeCodePagesWritable(
        span_addr, 16, PROT_READ | PROT_EXEC, true));

    int prot_p0 = 0;
    bool exec_p0 = false;
    EXPECT_TRUE(znn::process::findMemoryProtection(
        reinterpret_cast<uintptr_t>(p0), 16, &prot_p0, &exec_p0));
    EXPECT_TRUE(exec_p0);
    EXPECT_EQ(prot_p0 & (PROT_READ | PROT_WRITE | PROT_EXEC),
              PROT_READ | PROT_EXEC);
    munmap(p0, ps);
  }

  // 8d. writeCodeBytes + self-bind hostServices guard
  {
    znn::process::bindHostServices(znn::process::hostServices());
    void* code_page = mmap(nullptr, ps, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    REQUIRE_TRUE(code_page != MAP_FAILED);
    const uint32_t orig_word = 0xD503201Fu;
    const uint32_t patch_word = 0x14000001u;
    std::memcpy(code_page, &orig_word, sizeof(orig_word));
    EXPECT_EQ(mprotect(code_page, ps, PROT_READ | PROT_EXEC), 0);

    const uintptr_t caddr = reinterpret_cast<uintptr_t>(code_page);
    EXPECT_TRUE(znn::process::writeCodeBytes(
        caddr, &patch_word, sizeof(patch_word), PROT_READ | PROT_EXEC, false));
    uint32_t readback = 0;
    std::memcpy(&readback, code_page, sizeof(readback));
    EXPECT_EQ(readback, patch_word);
    EXPECT_TRUE(znn::process::writeCodeBytes(
        caddr, &orig_word, sizeof(orig_word), PROT_READ | PROT_EXEC, true));
    std::memcpy(&readback, code_page, sizeof(readback));
    EXPECT_EQ(readback, orig_word);
    munmap(code_page, ps);
  }
}

// --- Test 9: Production plt_elf_scan.h (H12 & L1) ---
void testProductionElfScan() {
  // 9a. 16KB page kernel + 4KB-aligned APK embedded .so exact file_offset
  {
    ElfW(Phdr) ph0{};
    ph0.p_type = PT_LOAD;
    ph0.p_offset = 0;
    ph0.p_vaddr = 0;
    ph0.p_filesz = 0x3000;
    ph0.p_memsz = 0x3000;

    ElfW(Phdr) ph1{};
    ph1.p_type = PT_LOAD;
    ph1.p_offset = 0x4000;
    ph1.p_vaddr = 0x4000;
    ph1.p_filesz = 0x2000;
    ph1.p_memsz = 0x2000;

    const std::vector<ElfW(Phdr)> phdrs = {ph0, ph1};
    const uintptr_t load_bias = 0x70001000u;
    znn::process::MapEntry hdr_vma{};
    hdr_vma.start = 0x70000000u;
    hdr_vma.end = 0x70004000u;
    hdr_vma.offset = 0x50000u;

    uint64_t derived = 0;
    EXPECT_TRUE(znn::hook::elfscan::deriveElfFileOffsetForMapping(
        phdrs, load_bias, load_bias, hdr_vma, true, &derived));
    EXPECT_EQ(derived, static_cast<uint64_t>(0x51000u));

    znn::process::MapEntry seg1_vma{};
    seg1_vma.start = 0x70004000u;
    seg1_vma.end = 0x70008000u;
    seg1_vma.offset = 0x54000u;
    uint64_t derived1 = 0;
    EXPECT_TRUE(znn::hook::elfscan::deriveElfFileOffsetForMapping(
        phdrs, load_bias, load_bias, seg1_vma, false, &derived1));
    EXPECT_EQ(derived1, static_cast<uint64_t>(0x51000u));
  }

  // 9b. Synthetic in-memory ELF: real "foo" relocation, version validation,
  // invalid DT_PLTREL, and invalid/zero DT_RELENT/DT_RELAENT.
  const long raw_ps = sysconf(_SC_PAGESIZE);
  REQUIRE_TRUE(raw_ps > 0);
  const size_t ps = static_cast<size_t>(raw_ps);
  void* img = mmap(nullptr, ps, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  REQUIRE_TRUE(img != MAP_FAILED);
  auto* base = static_cast<uint8_t*>(img);
  const uintptr_t base_addr = reinterpret_cast<uintptr_t>(base);
  const size_t got_off = 0x800;
  void* const foo_sentinel =
      reinterpret_cast<void*>(static_cast<uintptr_t>(0x12345678u));

  struct SyntheticElfOpts {
    bool emit_rela = true;
    size_t relasz = sizeof(ElfW(Rela));
    size_t relaent = sizeof(ElfW(Rela));
    bool emit_rel = false;
    size_t relsz = 0;
    size_t relent = 0;
    bool emit_pltrel = false;
    uint64_t pltrel_kind = 0;
    bool with_empty_aps2 = false;
    bool with_foo_reloc = false;
  };

  auto makeRelocInfo = [](uint32_t sym_idx,
                          uint32_t rtype) -> decltype(ElfW(Rela)::r_info) {
#if defined(__LP64__)
    return (static_cast<uint64_t>(sym_idx) << 32) | rtype;
#else
    return (static_cast<uint32_t>(sym_idx) << 8) | (rtype & 0xffu);
#endif
  };
#if defined(__aarch64__)
  constexpr uint32_t kJumpSlotRelocType = 1026u;
#elif defined(__arm__)
  constexpr uint32_t kJumpSlotRelocType = 22u;
#elif defined(__x86_64__) || defined(__i386__)
  constexpr uint32_t kJumpSlotRelocType = 7u;
#elif defined(__riscv)
  constexpr uint32_t kJumpSlotRelocType = 5u;
#else
  constexpr uint32_t kJumpSlotRelocType = 0u;
#endif

  auto buildSyntheticElf = [&](const SyntheticElfOpts& opts) {
    std::memset(base, 0, ps);
    auto* eh = reinterpret_cast<ElfW(Ehdr)*>(base);
    std::memcpy(eh->e_ident, ELFMAG, SELFMAG);
    eh->e_ident[EI_CLASS] = sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32;
    eh->e_ident[EI_DATA] = ELFDATA2LSB;
    eh->e_ident[EI_VERSION] = EV_CURRENT;
    eh->e_type = ET_DYN;
    eh->e_phoff = sizeof(ElfW(Ehdr));
    eh->e_phentsize = sizeof(ElfW(Phdr));
    eh->e_phnum = 2;

    auto* ph = reinterpret_cast<ElfW(Phdr)*>(base + eh->e_phoff);
    const size_t dyn_off = 0x200;
    const size_t sym_off = 0x400;
    const size_t str_off = 0x500;
    const size_t rel_off = 0x600;
    const size_t aps_off = 0x700;

    ph[0].p_type = PT_LOAD;
    ph[0].p_flags = PF_R | PF_W;
    ph[0].p_offset = 0;
    ph[0].p_vaddr = 0;
    ph[0].p_filesz = ps;
    ph[0].p_memsz = ps;

    ph[1].p_type = PT_DYNAMIC;
    ph[1].p_flags = PF_R | PF_W;
    ph[1].p_offset = dyn_off;
    ph[1].p_vaddr = dyn_off;
    ph[1].p_filesz = sizeof(ElfW(Dyn)) * 16;
    ph[1].p_memsz = sizeof(ElfW(Dyn)) * 16;

    std::memcpy(base + str_off, "\0foo\0", 5);
    auto* syms = reinterpret_cast<ElfW(Sym)*>(base + sym_off);
    syms[1].st_name = 1;
    syms[1].st_info = static_cast<unsigned char>((STB_GLOBAL << 4) | STT_FUNC);

    if (opts.with_foo_reloc) {
      std::memcpy(base + got_off, &foo_sentinel, sizeof(foo_sentinel));
      auto* rela = reinterpret_cast<ElfW(Rela)*>(base + rel_off);
      rela[0].r_offset = static_cast<decltype(rela[0].r_offset)>(got_off);
      rela[0].r_info = makeRelocInfo(1u, kJumpSlotRelocType);
      rela[0].r_addend = 0;
    }

    if (opts.with_empty_aps2) {
      // "APS2" + SLEB128(0 total_relocs) + SLEB128(0 base_offset)
      const uint8_t aps2[6] = {'A', 'P', 'S', '2', 0x00, 0x00};
      std::memcpy(base + aps_off, aps2, sizeof(aps2));
    }

    auto* dyn = reinterpret_cast<ElfW(Dyn)*>(base + dyn_off);
    using DynTag = decltype(dyn[0].d_tag);
    using DynVal = decltype(dyn[0].d_un.d_val);
    size_t di = 0;
    auto pushDyn = [&](DynTag tag, DynVal val) {
      dyn[di].d_tag = tag;
      dyn[di].d_un.d_val = val;
      ++di;
    };
    pushDyn(DT_STRTAB, static_cast<DynVal>(base_addr + str_off));
    pushDyn(DT_STRSZ, 16);
    pushDyn(DT_SYMTAB, static_cast<DynVal>(base_addr + sym_off));
    pushDyn(DT_SYMENT, static_cast<DynVal>(sizeof(ElfW(Sym))));
    if (opts.emit_rela) {
      pushDyn(DT_RELA, static_cast<DynVal>(base_addr + rel_off));
      pushDyn(DT_RELASZ, static_cast<DynVal>(opts.relasz));
      pushDyn(DT_RELAENT, static_cast<DynVal>(opts.relaent));
    }
    if (opts.emit_rel) {
      pushDyn(DT_REL, static_cast<DynVal>(base_addr + rel_off));
      pushDyn(DT_RELSZ, static_cast<DynVal>(opts.relsz));
      pushDyn(DT_RELENT, static_cast<DynVal>(opts.relent));
    }
    if (opts.emit_pltrel) {
      pushDyn(DT_PLTREL, static_cast<DynVal>(opts.pltrel_kind));
    }
    if (opts.with_empty_aps2) {
      pushDyn(DT_ANDROID_RELA, static_cast<DynVal>(base_addr + aps_off));
      pushDyn(DT_ANDROID_RELASZ, 6);
    }
    pushDyn(DT_NULL, 0);
  };

  // Invalid non-zero DT_RELAENT rejected.
  {
    SyntheticElfOpts opts{};
    opts.relaent = 1u;
    buildSyntheticElf(opts);
    const auto res = znn::hook::elfscan::inspectSymbolSlotsLen(
        base_addr, base_addr, "foo", 3);
    EXPECT_FALSE(res.valid_elf);
    EXPECT_TRUE(res.has_invalid_relent);
    EXPECT_TRUE(res.slots.empty());
  }

  // DT_RELAENT == 0 rejected even when DT_RELASZ == 0.
  {
    SyntheticElfOpts opts{};
    opts.relasz = 0;
    opts.relaent = 0;
    buildSyntheticElf(opts);
    const auto res = znn::hook::elfscan::inspectSymbolSlotsLen(
        base_addr, base_addr, "foo", 3);
    EXPECT_FALSE(res.valid_elf);
    EXPECT_TRUE(res.has_invalid_relent);
    EXPECT_TRUE(res.slots.empty());
  }

  // DT_RELENT == 0 rejected even when DT_RELSZ == 0.
  {
    SyntheticElfOpts opts{};
    opts.emit_rela = false;
    opts.emit_rel = true;
    opts.relsz = 0;
    opts.relent = 0;
    buildSyntheticElf(opts);
    const auto res = znn::hook::elfscan::inspectSymbolSlotsLen(
        base_addr, base_addr, "foo", 3);
    EXPECT_FALSE(res.valid_elf);
    EXPECT_TRUE(res.has_invalid_relent);
    EXPECT_TRUE(res.slots.empty());
  }

  // Invalid DT_PLTREL (neither DT_REL nor DT_RELA) rejected.
  {
    SyntheticElfOpts opts{};
    opts.emit_pltrel = true;
    opts.pltrel_kind = 999u;
    buildSyntheticElf(opts);
    const auto res = znn::hook::elfscan::inspectSymbolSlotsLen(
        base_addr, base_addr, "foo", 3);
    EXPECT_FALSE(res.valid_elf);
    EXPECT_TRUE(res.has_invalid_relent);
    EXPECT_TRUE(res.slots.empty());
  }

  // Valid ELF with real "foo" relocation + empty APS2: "foo" hits, while
  // empty version suffixes "foo@" and "foo@@" are rejected.
  {
    SyntheticElfOpts opts{};
    opts.with_empty_aps2 = true;
    opts.with_foo_reloc = true;
    buildSyntheticElf(opts);

    const auto res = znn::hook::elfscan::inspectSymbolSlotsLen(
        base_addr, base_addr, "foo", 3);
    EXPECT_TRUE(res.valid_elf);
    EXPECT_FALSE(res.has_invalid_relent);
    EXPECT_TRUE(res.has_android_packed_relocs);
    EXPECT_FALSE(res.android_packed_error);
    if (kJumpSlotRelocType != 0u) {
      REQUIRE_TRUE(res.slots.size() == 1u);
      EXPECT_EQ(res.slots[0], base_addr + got_off);
      REQUIRE_TRUE(res.values.size() == 1u);
      EXPECT_EQ(res.values[0], foo_sentinel);
    }

    const auto bad_ver =
        znn::hook::elfscan::inspectSymbolSlots(base_addr, base_addr, "foo@");
    EXPECT_TRUE(bad_ver.slots.empty());
    const auto bad_ver2 =
        znn::hook::elfscan::inspectSymbolSlots(base_addr, base_addr, "foo@@");
    EXPECT_TRUE(bad_ver2.slots.empty());
  }

  munmap(img, ps);
}
#endif

}  // namespace

int main() {
  testProductionPlanAndBackendAbi();
  testStagedFd64BitInode();
  testComputePageRangeTopPage();
  testApplyFailureReleasesWriter();
  testSyncMapsWithEpochHighContention();
  testChainedInlineHookStateMachine();
  testBtiMultiVmaAndIdentity();
  testPltAlignedPhdrAndBinarySearch();
  testChannelTimeoutClamping();
  testPrologueBitmasks();
#if defined(__linux__)
  testProductionProcessSelf();
  testProductionElfScan();
#endif
  if (g_failures != 0) {
    std::fprintf(stderr, "FAILED: %d assertion(s)\n", g_failures);
    return 1;
  }
  std::printf("PASS: all host regression tests passed\n");
  return 0;
}
