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

#include <dlfcn.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

#include "hook/backend.h"
#include "hook/backend/yukiihook_patch.h"
#include "ihook_chain.hpp"
#include "inline_hook.hpp"
#include "log.h"
#include "process/self.h"

extern "C" uint8_t yz_patch_text_checked(uintptr_t addr, const void* expected,
                                         const void* replacement,
                                         unsigned int len) {
  return znn::hook::backend::yuki_patch::patchTextCheckedSignalSafe(
      addr, expected, replacement, len);
}

namespace znn::hook::backend {
namespace {

using yuki_patch::g_patch_ctx;
using yuki_patch::kMaxSpanBytes;
using yuki_patch::PendingPatchContext;

struct CodeIdentity {
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  uintptr_t dli_fbase = 0;
};

struct TargetState {
  int orig_prot = 0;
  size_t count = 0;
  size_t span = 4;
  void* orig_target = nullptr;
  CodeIdentity identity{};
  std::vector<const void*> owners;
};

struct BusyPageRange {
  uintptr_t begin = 0;
  uintptr_t end = 0;
  pid_t owner_tid = 0;
};

std::once_flag g_init_once;
std::mutex g_state_mutex;
std::condition_variable g_state_cv;
pthread_mutex_t g_patch_ctx_mutex = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, TargetState> g_target_states;
std::vector<std::pair<uintptr_t, uintptr_t>> g_unmapped_retired_ranges;
std::vector<BusyPageRange> g_busy_pages;
uint32_t g_active_ops = 0;
bool g_fork_waiting = false;
bool g_fork_child_dirty = false;
uint64_t g_fork_epoch = 0;
thread_local uint32_t t_op_rdlock_depth = 0;

void cleanPostForkStateLocked() {
  if (g_fork_child_dirty) {
    g_busy_pages.clear();
    g_fork_child_dirty = false;
  }
}

struct OpReadLock {
  uint64_t epoch;
  OpReadLock() : epoch(__atomic_load_n(&g_fork_epoch, __ATOMIC_RELAXED)) {
    if (t_op_rdlock_depth++ == 0) {
      std::unique_lock<std::mutex> lk(g_state_mutex);
      g_state_cv.wait(lk, [] { return !g_fork_waiting; });
      ++g_active_ops;
    }
  }
  ~OpReadLock() {
    if (__atomic_load_n(&g_fork_epoch, __ATOMIC_RELAXED) != epoch) {
      return;
    }
    if (t_op_rdlock_depth > 0 && --t_op_rdlock_depth == 0) {
      bool notify = false;
      {
        std::lock_guard<std::mutex> lk(g_state_mutex);
        if (g_active_ops > 0) --g_active_ops;
        notify = (g_active_ops == 0 && g_fork_waiting);
      }
      if (notify) g_state_cv.notify_all();
    }
  }
};

void yukiihookAtforkPrepare() {
  std::unique_lock<std::mutex> lk(g_state_mutex);
  if (t_op_rdlock_depth == 0) {
    g_fork_waiting = true;
    g_state_cv.wait(lk, [] { return g_active_ops == 0; });
    pthread_mutex_lock(&g_patch_ctx_mutex);
  }
  lk.release();
}

void yukiihookAtforkParent() {
  if (t_op_rdlock_depth == 0) {
    pthread_mutex_unlock(&g_patch_ctx_mutex);
  }
  g_fork_waiting = false;
  g_state_mutex.unlock();
  g_state_cv.notify_all();
}

void yukiihookAtforkChild() {
  const bool held_patch_ctx = (t_op_rdlock_depth == 0);
  g_fork_waiting = false;
  g_active_ops = 0;
  g_fork_child_dirty = true;
  g_patch_ctx = PendingPatchContext{};
  __atomic_add_fetch(&g_fork_epoch, 1, __ATOMIC_RELAXED);
  t_op_rdlock_depth = 0;
  if (held_patch_ctx) {
    pthread_mutex_unlock(&g_patch_ctx_mutex);
  } else {
    pthread_mutex_init(&g_patch_ctx_mutex, nullptr);
  }
  g_state_mutex.unlock();
}

bool overlapsRetiredRangeLocked(uintptr_t addr, size_t span) {
  const uintptr_t end =
      addr <= UINTPTR_MAX - span ? (addr + span) : UINTPTR_MAX;
  for (const auto& r : g_unmapped_retired_ranges) {
    if (addr < r.second && r.first < end) return true;
  }
  return false;
}

void recordRetiredRangeLocked(uintptr_t addr, size_t span) {
  const size_t len = span > 0 ? span : kMaxSpanBytes;
  const uintptr_t end = addr <= UINTPTR_MAX - len ? (addr + len) : UINTPTR_MAX;
  g_unmapped_retired_ranges.emplace_back(addr, end);
}

bool pagesOverlap(uintptr_t a_begin, uintptr_t a_end, uintptr_t b_begin,
                  uintptr_t b_end) {
  return a_begin < b_end && b_begin < a_end;
}

class PageOpLock {
 public:
  PageOpLock(uintptr_t addr, size_t span) {
    uintptr_t begin = 0;
    size_t len = 0;
    if (process::computePageRange(addr, span, &begin, &len)) {
      begin_ = begin;
      end_ = begin + len;
      owner_tid_ = gettid();
      std::unique_lock<std::mutex> lk(g_state_mutex);
      cleanPostForkStateLocked();
      for (;;) {
        bool blocked = false;
        for (const auto& r : g_busy_pages) {
          if (!pagesOverlap(begin_, end_, r.begin, r.end)) continue;
          if (r.owner_tid == owner_tid_) {
            reentrant_conflict_ = true;
            return;
          }
          blocked = true;
          break;
        }
        if (!blocked) break;
        g_state_cv.wait(lk);
      }
      g_busy_pages.push_back(BusyPageRange{begin_, end_, owner_tid_});
      locked_ = true;
    }
  }
  bool acquired() const { return !reentrant_conflict_; }
  ~PageOpLock() {
    if (!locked_) return;
    std::lock_guard<std::mutex> lk(g_state_mutex);
    cleanPostForkStateLocked();
    for (auto it = g_busy_pages.begin(); it != g_busy_pages.end(); ++it) {
      if (it->begin == begin_ && it->end == end_ &&
          it->owner_tid == owner_tid_) {
        g_busy_pages.erase(it);
        break;
      }
    }
    g_state_cv.notify_all();
  }

 private:
  uintptr_t begin_ = 0;
  uintptr_t end_ = 0;
  pid_t owner_tid_ = 0;
  bool locked_ = false;
  bool reentrant_conflict_ = false;
};

bool captureCodeIdentity(uintptr_t code_addr, CodeIdentity* out) {
  const auto maps = process::parseMaps("self");
  for (const auto& m : maps) {
    if (code_addr >= m.start && code_addr < m.end) {
      out->dev = m.dev;
      out->inode = m.inode;
      out->map_offset = m.offset + (code_addr - m.start);
      out->dli_fbase = 0;
      Dl_info dl_info{};
      if (dladdr(reinterpret_cast<const void*>(code_addr), &dl_info) != 0 &&
          dl_info.dli_fbase != nullptr) {
        out->dli_fbase = reinterpret_cast<uintptr_t>(dl_info.dli_fbase);
      }
      return true;
    }
  }
  return false;
}

bool sameCodeIdentity(const CodeIdentity& saved, const CodeIdentity& live) {
  if (saved.dev == live.dev && saved.inode == live.inode &&
      saved.map_offset == live.map_offset) {
    return true;
  }
  if (live.dev == 0 && live.inode == 0 && saved.dli_fbase != 0 &&
      live.dli_fbase == saved.dli_fbase) {
    return true;
  }
  return false;
}

uintptr_t canonicalAddr(void* target) {
  uintptr_t addr = reinterpret_cast<uintptr_t>(target);
#if defined(__arm__)
  addr &= ~static_cast<uintptr_t>(1);
#endif
  return addr;
}

#if defined(__arm__)
bool hasUnsafeArm32ThumbTbSp(void* target, uintptr_t code_addr,
                             size_t exec_span) {
  if ((reinterpret_cast<uintptr_t>(target) & 1u) == 0) return false;
  const size_t scan_hw = std::min<size_t>(exec_span, 16u) / sizeof(uint16_t);
  const auto* hw = reinterpret_cast<const uint16_t*>(code_addr);
  size_t off = 0;
  while (off < scan_hw) {
    const uint16_t h0 = hw[off];
    const bool is_32bit = (h0 & 0xF800u) == 0xE800u ||
                          (h0 & 0xF800u) == 0xF000u ||
                          (h0 & 0xF800u) == 0xF800u;
    if (!is_32bit) {
      off += 1;
    } else {
      if (off + 1 >= scan_hw) break;
      const uint16_t h1 = hw[off + 1];
      if (h0 == 0xE8DDu && (h1 & 0xFFE0u) == 0xF000u) {
        return true;  // TBB / TBH [sp, rm]
      }
      off += 2;
    }
  }
  return false;
}
#endif

bool preparePatchContext(uintptr_t code_addr, PendingPatchContext* out,
                         int* out_orig_prot, size_t* out_span) {
  const long raw_ps = sysconf(_SC_PAGESIZE);
  if (raw_ps <= 0 || (raw_ps & (raw_ps - 1)) != 0) return false;
  const uintptr_t ps = static_cast<uintptr_t>(raw_ps);

  const size_t exec_span =
      process::queryExecutableSpan(code_addr, kMaxSpanBytes, out_orig_prot);
  if (exec_span < 4) return false;

  const uintptr_t page0 = code_addr & ~(ps - 1);
  int prot0 = 0;
  bool exec0 = false;
  if (!process::findMemoryProtection(code_addr, 4, &prot0, &exec0) || !exec0) {
    return false;
  }

  PendingPatchContext ctx{};
  ctx.active = true;
  ctx.page_size = ps;
  ctx.page0 = page0;
  ctx.prot0 = prot0;

  const uintptr_t last_byte = code_addr + exec_span - 1;
  const uintptr_t page1 = last_byte & ~(ps - 1);
  if (page1 != page0) {
    int prot1 = 0;
    bool exec1 = false;
    if (process::findMemoryProtection(page1, 4, &prot1, &exec1) && exec1) {
      ctx.page1 = page1;
      ctx.prot1 = prot1;
    }
  }
  *out = ctx;
  if (out_span) *out_span = exec_span;
  return true;
}

class PatchContextGuard {
 public:
  explicit PatchContextGuard(const PendingPatchContext& ctx) {
    pthread_mutex_lock(&g_patch_ctx_mutex);
    g_patch_ctx = ctx;
  }
  ~PatchContextGuard() {
    g_patch_ctx = PendingPatchContext{};
    pthread_mutex_unlock(&g_patch_ctx_mutex);
  }
  PatchContextGuard(const PatchContextGuard&) = delete;
  PatchContextGuard& operator=(const PatchContextGuard&) = delete;
};

bool canAllocateTrampolinePool() {
  if (process::probeAnonymousExecmem()) return true;
  const long raw_ps = sysconf(_SC_PAGESIZE);
  const size_t ps = (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
                        ? static_cast<size_t>(raw_ps)
                        : 4096u;
  const int fd = yuki::ihook::alloc_detail::create_memfd(ps);
  if (fd < 0) return false;
  void* rx = mmap(nullptr, ps, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
  bool ok = false;
  if (rx != MAP_FAILED) {
    void* rw = mmap(nullptr, ps, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (rw != MAP_FAILED) {
      ok = true;
      munmap(rw, ps);
    }
    munmap(rx, ps);
  }
  close(fd);
  return ok;
}

void maybeReclaimIdlePools(bool allow_unmap_pools) {
  if (!process::isSingleThreadedSelf()) return;
  {
    std::lock_guard<std::mutex> lk(g_state_mutex);
    if (!g_target_states.empty()) return;
  }
  yuki::ihook::chain_manager().reclaim_quiescent();
  if (allow_unmap_pools) {
    yuki::ihook::reclaim_quiescent_pools();
  }
  if (allow_unmap_pools && yuki::ihook::chain_manager().idle()) {
    std::lock_guard<std::mutex> lk(g_state_mutex);
    if (g_target_states.empty()) {
      g_unmapped_retired_ranges.clear();
    }
  }
}

bool dropOldChainForTarget(void* old_target,
                           const std::vector<const void*>& old_owners) {
  if (!old_target) return true;
  bool all_dropped = true;
  if (old_owners.empty()) {
    all_dropped =
        yuki::ihook::chain_manager().drop_unmapped(old_target, nullptr);
  } else {
    for (const void* old_owner : old_owners) {
      if (!yuki::ihook::chain_manager().drop_unmapped(old_target, old_owner)) {
        all_dropped = false;
      }
    }
  }
  return all_dropped;
}

bool yukiihookInit() {
  std::call_once(g_init_once, [] {
    pthread_atfork(yukiihookAtforkPrepare, yukiihookAtforkParent,
                   yukiihookAtforkChild);
  });
  return canAllocateTrampolinePool();
}

bool yukiihookHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  std::call_once(g_init_once, [] {
    pthread_atfork(yukiihookAtforkPrepare, yukiihookAtforkParent,
                   yukiihookAtforkChild);
  });
  OpReadLock op_lock;
  maybeReclaimIdlePools(true);

  const uintptr_t code_addr = canonicalAddr(target);
  PageOpLock page_lock(code_addr, kMaxSpanBytes);
  if (!page_lock.acquired()) {
    LOGE("yukiihook: re-entrant same-page inlineHook %p refused", target);
    return false;
  }

  PendingPatchContext ctx{};
  int orig_prot = 0;
  size_t exec_span = 8;
  if (!preparePatchContext(code_addr, &ctx, &orig_prot, &exec_span)) {
    LOGE("yukiihook: target %p is not mapped executable", target);
    return false;
  }

#if defined(__arm__)
  if (hasUnsafeArm32ThumbTbSp(target, code_addr, exec_span)) {
    LOGE("yukiihook: Thumb-2 TBB/TBH [sp, rm] at %p is unsupported", target);
    return false;
  }
#endif

  CodeIdentity live_id{};
  if (!captureCodeIdentity(code_addr, &live_id)) {
    return false;
  }

  bool had_mismatch = false;
  void* stale_target = nullptr;
  size_t stale_span = 0;
  std::vector<const void*> stale_owners;
  {
    std::lock_guard<std::mutex> lk(g_state_mutex);
    if (overlapsRetiredRangeLocked(code_addr, exec_span)) {
      LOGE(
          "yukiihook: refusing to reuse VA %p after an active hooked image "
          "unloaded",
          target);
      return false;
    }
    const auto it = g_target_states.find(code_addr);
    if (it != g_target_states.end()) {
      if (!sameCodeIdentity(it->second.identity, live_id)) {
        had_mismatch = true;
        stale_target = it->second.orig_target ? it->second.orig_target : target;
        stale_span = it->second.span;
        stale_owners = std::move(it->second.owners);
        g_target_states.erase(it);
      } else {
        orig_prot = it->second.orig_prot;
        ctx.prot0 = orig_prot;
      }
    }
  }

  if (had_mismatch) {
    if (!dropOldChainForTarget(stale_target, stale_owners)) {
      std::lock_guard<std::mutex> lk(g_state_mutex);
      recordRetiredRangeLocked(code_addr, stale_span);
      LOGE(
          "yukiihook: target %p mapping changed while hooked and stale chain "
          "could not be dropped",
          target);
      return false;
    }
  }

  (void)process::recordCodeEntryBti(code_addr);
  const void* owner = process::currentHookCallerOwner();
  const char* reason = nullptr;
  bool ok = false;
  bool used_mprotect = false;
  size_t actual_span = 4;
  {
    PatchContextGuard guard(ctx);
    ok = yuki::ihook::chain_manager().hook(target, replacement, original, true,
                                           {}, &reason, owner);
    used_mprotect = g_patch_ctx.used_mprotect;
    const size_t code_off = static_cast<size_t>(code_addr - ctx.page0);
    if (g_patch_ctx.max_written_end > code_off) {
      const size_t written_span = g_patch_ctx.max_written_end - code_off;
      actual_span = std::min(exec_span, written_span);
    }
  }
  if (!ok) {
    if (used_mprotect) {
      process::applyCodePageProtection(code_addr, actual_span, orig_prot, true,
                                       false);
    }
    LOGE("yukiihook: inlineHook %p failed: %s", target,
         reason ? reason : "unknown");
    return false;
  }

  if (used_mprotect) {
    process::applyCodePageProtection(code_addr, actual_span, orig_prot, false,
                                     false);
  }
  {
    std::lock_guard<std::mutex> lk(g_state_mutex);
    TargetState& st = g_target_states[code_addr];
    if (st.count == 0) {
      st.orig_prot = orig_prot;
      st.span = actual_span;
      st.orig_target = target;
      st.identity = live_id;
    } else if (actual_span > st.span) {
      st.span = actual_span;
    }
    st.owners.push_back(owner ? owner : replacement);
    ++st.count;
  }
  return true;
}

bool yukiihookUnhook(void* target) {
  if (!target) return false;
  std::call_once(g_init_once, [] {
    pthread_atfork(yukiihookAtforkPrepare, yukiihookAtforkParent,
                   yukiihookAtforkChild);
  });
  OpReadLock op_lock;

  const uintptr_t code_addr = canonicalAddr(target);
  PageOpLock page_lock(code_addr, kMaxSpanBytes);
  if (!page_lock.acquired()) {
    LOGE("yukiihook: re-entrant same-page inlineUnhook %p refused", target);
    return false;
  }

  TargetState saved{};
  {
    std::lock_guard<std::mutex> lk(g_state_mutex);
    const auto it = g_target_states.find(code_addr);
    if (it == g_target_states.end() || it->second.count == 0) {
      LOGE("yukiihook: inlineUnhook %p failed: not hooked", target);
      return false;
    }
    saved = it->second;
  }

  PendingPatchContext ctx{};
  int live_prot = 0;
  size_t live_span = saved.span;
  CodeIdentity live_id{};
  const bool still_mapped =
      preparePatchContext(code_addr, &ctx, &live_prot, &live_span) &&
      captureCodeIdentity(code_addr, &live_id) &&
      sameCodeIdentity(saved.identity, live_id);
  if (still_mapped) {
    ctx.prot0 = saved.orig_prot;
  }

  void* const chain_target = saved.orig_target ? saved.orig_target : target;
  const void* owner = process::currentHookCallerOwner();
  auto eraseOwnerFromStateLocked = [&](TargetState& st) {
    if (owner != nullptr) {
      for (auto oit = st.owners.begin(); oit != st.owners.end(); ++oit) {
        if (*oit == owner) {
          st.owners.erase(oit);
          break;
        }
      }
    } else if (!st.owners.empty()) {
      st.owners.pop_back();
    }
  };

  if (!still_mapped) {
    LOGW("yukiihook: target %p was unmapped before inlineUnhook", target);
    if (!yuki::ihook::chain_manager().drop_unmapped(chain_target, owner)) {
      LOGE("yukiihook: inlineUnhook %p failed: drop_unmapped rejected", target);
      return false;
    }
    {
      std::lock_guard<std::mutex> lk(g_state_mutex);
      const auto it = g_target_states.find(code_addr);
      if (it != g_target_states.end()) {
        eraseOwnerFromStateLocked(it->second);
        if (it->second.count > 1) {
          --it->second.count;
        } else {
          g_target_states.erase(it);
          recordRetiredRangeLocked(code_addr, saved.span);
        }
      }
    }
    maybeReclaimIdlePools(false);
    return true;
  }

  bool ok = false;
  bool used_mprotect = false;
  size_t actual_span = saved.span > 0 ? saved.span : 4;
  {
    PatchContextGuard guard(ctx);
    ok = yuki::ihook::chain_manager().unhook(chain_target, owner);
    used_mprotect = g_patch_ctx.used_mprotect;
    const size_t code_off = static_cast<size_t>(code_addr - ctx.page0);
    if (g_patch_ctx.max_written_end > code_off) {
      const size_t written_span = g_patch_ctx.max_written_end - code_off;
      actual_span = std::min(live_span, written_span);
    }
  }

  if (!ok) {
    if (used_mprotect) {
      process::applyCodePageProtection(code_addr, actual_span, saved.orig_prot,
                                       false, false);
    }
    LOGE("yukiihook: inlineUnhook %p failed", target);
    return false;
  }

  bool last_removed = false;
  {
    std::lock_guard<std::mutex> lk(g_state_mutex);
    const auto it = g_target_states.find(code_addr);
    if (it != g_target_states.end()) {
      eraseOwnerFromStateLocked(it->second);
      if (it->second.count > 1) {
        --it->second.count;
      } else {
        g_target_states.erase(it);
        last_removed = true;
      }
    }
  }
  if (last_removed) {
    const size_t restore_span = saved.span > 0 ? saved.span : 4;
    process::applyCodePageProtection(code_addr, restore_span, saved.orig_prot,
                                     true, false);
    maybeReclaimIdlePools(false);
  }
  return true;
}

const InlineBackendVtable kYukiIhookVtable = {
    kBackendAbiVersion, kCapSupportsUnhook | kCapSupportsChaining,
    "yukiihook",        yukiihookInit,
    yukiihookHook,      yukiihookUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kYukiIhookVtable;
}
