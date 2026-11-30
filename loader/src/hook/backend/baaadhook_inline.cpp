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

#include <bhinline.h>
#include <dlfcn.h>
#include <pthread.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <map>
#include <mutex>
#include <set>

#include "hook/backend.h"
#include "hook/backend/baaadhook_rv64_check.h"
#include "hook/backend/baaadhook_x86_check.h"
#include "hook/prologue_checks.h"
#include "log.h"
#include "process/self.h"

namespace znn::hook::backend {
namespace {

constexpr size_t kMaxPrologueScanBytes = 20;

struct CodeIdentity {
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  uintptr_t dli_fbase = 0;
};

struct InlineEntry {
  int orig_prot = 0;
  CodeIdentity identity{};
  size_t patched_span = 4;
};

pthread_rwlock_t g_inline_op_rwlock = PTHREAD_RWLOCK_INITIALIZER;
pthread_mutex_t g_inline_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_inline_atfork_once;
std::atomic<bool> g_inline_fork_dirty{false};
uint64_t g_inline_fork_epoch = 0;
thread_local uint32_t t_inline_op_depth = 0;
std::map<uintptr_t, InlineEntry> g_inline_entries;
std::set<uintptr_t> g_inline_in_flight;
std::set<uintptr_t> g_inline_unmapped_retired;

struct InlineOpReadLock {
  uint64_t epoch;
  InlineOpReadLock()
      : epoch(__atomic_load_n(&g_inline_fork_epoch, __ATOMIC_RELAXED)) {
    if (t_inline_op_depth++ == 0) {
      pthread_rwlock_rdlock(&g_inline_op_rwlock);
    }
  }
  ~InlineOpReadLock() {
    if (__atomic_load_n(&g_inline_fork_epoch, __ATOMIC_RELAXED) != epoch) {
      return;
    }
    if (t_inline_op_depth > 0 && --t_inline_op_depth == 0) {
      pthread_rwlock_unlock(&g_inline_op_rwlock);
    }
  }
  InlineOpReadLock(const InlineOpReadLock&) = delete;
  InlineOpReadLock& operator=(const InlineOpReadLock&) = delete;
};

struct InlineLock {
  InlineLock() {
    pthread_mutex_lock(&g_inline_mutex);
    if (g_inline_fork_dirty.exchange(false, std::memory_order_acq_rel)) {
      g_inline_in_flight.clear();
    }
  }
  ~InlineLock() { pthread_mutex_unlock(&g_inline_mutex); }
  InlineLock(const InlineLock&) = delete;
  InlineLock& operator=(const InlineLock&) = delete;
};

void inlineAtforkPrepare() {
  if (t_inline_op_depth == 0) {
    pthread_rwlock_wrlock(&g_inline_op_rwlock);
  }
  pthread_mutex_lock(&g_inline_mutex);
}

void inlineAtforkParent() {
  pthread_mutex_unlock(&g_inline_mutex);
  if (t_inline_op_depth == 0) {
    pthread_rwlock_unlock(&g_inline_op_rwlock);
  }
}

void inlineAtforkChild() {
  g_inline_fork_dirty.store(true, std::memory_order_relaxed);
  __atomic_add_fetch(&g_inline_fork_epoch, 1, __ATOMIC_RELAXED);
  t_inline_op_depth = 0;
  pthread_mutex_unlock(&g_inline_mutex);
  pthread_rwlock_init(&g_inline_op_rwlock, nullptr);
}

void ensureInlineAtforkRegistered() {
  std::call_once(g_inline_atfork_once, [] {
    (void)pthread_atfork(inlineAtforkPrepare, inlineAtforkParent,
                         inlineAtforkChild);
  });
}

uintptr_t canonicalAddr(void* target) {
  uintptr_t addr = reinterpret_cast<uintptr_t>(target);
#if defined(__arm__)
  addr &= ~static_cast<uintptr_t>(1);
#endif
  return addr;
}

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

bool isSafeBaaadHookPrologue(void* target, uintptr_t code_addr,
                             size_t readable_bytes, size_t* out_patch_bytes) {
#if defined(__aarch64__)
  (void)target;
  if ((code_addr & 3u) != 0 || readable_bytes < 4u) return false;
  const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
  const uint32_t w0 = words[0];
  const bool has_bti_prefix = ((w0 & 0xFFFFFF3Fu) == 0xD503241Fu);
  const size_t patch_bytes = has_bti_prefix ? 8u : 4u;
  if (readable_bytes < patch_bytes) return false;
  const uint32_t w_reloc = has_bti_prefix ? words[1] : w0;
  if (!process::checkArm64RelocatedBtiSafety(code_addr, patch_bytes)) {
    return false;
  }
  if (prologue::isArm64Trap(w0) || prologue::isArm64Trap(w_reloc) ||
      prologue::isArm64BcCond(w_reloc)) {
    return false;
  }
  if (prologue::isArm64InsnTouchingGpr(w_reloc, 16u) ||
      prologue::isArm64InsnTouchingGpr(w_reloc, 17u)) {
    return false;
  }
  uintptr_t br_target = 0;
  if (prologue::decodeArm64PcBranchTarget(
          code_addr + (has_bti_prefix ? 4u : 0u), w_reloc, &br_target) &&
      br_target >= code_addr && br_target < code_addr + patch_bytes) {
    return false;
  }
  if (out_patch_bytes) *out_patch_bytes = patch_bytes;
  return true;
#elif defined(__arm__)
  const bool is_thumb = (reinterpret_cast<uintptr_t>(target) & 1u) != 0;
  if (!is_thumb) {
    if ((code_addr & 3u) != 0 || readable_bytes < 4u) return false;
    const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
    if (!prologue::isSafeArm32A32Insn(words[0])) return false;
    if (out_patch_bytes) *out_patch_bytes = 4u;
    return true;
  }
  if ((code_addr & 1u) != 0 || readable_bytes < 4u) return false;
  const size_t buf_hw = readable_bytes / sizeof(uint16_t);
  const auto* hw = reinterpret_cast<const uint16_t*>(code_addr);
  if (!prologue::isSafeThumbPrologueHalfwords(hw, 2u, buf_hw)) {
    return false;
  }
  size_t off = 0;
  while (off < 2u) {
    if (off >= buf_hw) return false;
    const uint16_t h0 = hw[off];
    const bool is_32bit = (h0 & 0xE000u) == 0xE000u && (h0 & 0x1800u) != 0;
    if (!is_32bit) {
      off += 1;
    } else {
      if (off + 1u >= buf_hw) return false;
      const uint16_t h1 = hw[off + 1];
      if ((h0 & 0xF800u) != 0xF000u && (h1 & 0x8000u) != 0) return false;
      if ((h0 & 0xFF0Fu) == 0xF20Fu && (h1 & 0x8000u) == 0x0000u) {
        return false;
      }
      off += 2;
    }
  }
  if (out_patch_bytes) *out_patch_bytes = 4u;
  return true;
#elif defined(__i386__) || defined(__x86_64__)
  (void)target;
  return baaad_x86::isSafePrologue(code_addr, readable_bytes, out_patch_bytes);
#elif defined(__riscv) && (__riscv_xlen == 64)
  (void)target;
  return baaad_rv64::isSafePrologue(code_addr, readable_bytes, out_patch_bytes);
#else
  (void)target;
  (void)code_addr;
  if (readable_bytes < 4u) return false;
  if (out_patch_bytes) *out_patch_bytes = 4u;
  return true;
#endif
}

bool baaadhookInlineInit() {
  ensureInlineAtforkRegistered();
  if (!process::probeAnonymousExecmem() || !process::probeAnonymousRwx()) {
    LOGE("baaadhook: anonymous execmem / RWX code patching is unavailable");
    return false;
  }
  return true;
}

bool baaadhookInlineHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!baaadhookInlineInit()) return false;
  InlineOpReadLock op_lock;

  const uintptr_t code_addr = canonicalAddr(target);
  int prot = 0;
  const size_t exec_span =
      process::queryExecutableSpan(code_addr, kMaxPrologueScanBytes, &prot);
  if (exec_span < 4u) {
    LOGE("baaadhook: target %p is not mapped executable", target);
    return false;
  }

  CodeIdentity live_id{};
  if (!captureCodeIdentity(code_addr, &live_id)) return false;

  {
    InlineLock lk;
    if (g_inline_in_flight.find(code_addr) != g_inline_in_flight.end()) {
      LOGE("baaadhook: inlineHook %p is already in flight", target);
      return false;
    }
    if (g_inline_unmapped_retired.find(code_addr) !=
        g_inline_unmapped_retired.end()) {
      LOGE(
          "baaadhook: refusing to reuse VA %p after an active hooked image "
          "unloaded",
          target);
      return false;
    }
    const auto existing = g_inline_entries.find(code_addr);
    if (existing != g_inline_entries.end()) {
      if (sameCodeIdentity(existing->second.identity, live_id)) {
        LOGE("baaadhook: inlineHook %p failed: already hooked", target);
        return false;
      }
      g_inline_entries.erase(existing);
      g_inline_unmapped_retired.insert(code_addr);
      LOGE(
          "baaadhook: target %p mapping changed while hooked; refusing stale "
          "record reuse",
          target);
      return false;
    }
    g_inline_in_flight.insert(code_addr);
  }

  struct InFlightGuard {
    uintptr_t addr;
    ~InFlightGuard() {
      InlineLock lk;
      g_inline_in_flight.erase(addr);
    }
  } in_flight_guard{code_addr};

  size_t expected_patch_bytes = 4u;
  if (!isSafeBaaadHookPrologue(target, code_addr, exec_span,
                               &expected_patch_bytes)) {
    LOGE("baaadhook: prologue at %p uses unsupported PC-relative encoding",
         target);
    return false;
  }

  uint8_t pre_bytes[kMaxPrologueScanBytes]{};
  const size_t snap_len = std::min(exec_span, sizeof(pre_bytes));
  __builtin_memcpy(pre_bytes, reinterpret_cast<const void*>(code_addr),
                   snap_len);

  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  (void)process::recordCodeEntryBti(code_addr);
  void* unused_orig = nullptr;
  void** orig_out = original ? original : &unused_orig;
  const int status = bh_inline_hook(target, replacement, orig_out);
#if defined(__arm__)
  if (status == BH_INLINE_OK &&
      (reinterpret_cast<uintptr_t>(target) & 1u) != 0) {
    const auto* patched_hw = reinterpret_cast<const uint16_t*>(code_addr);
    const uintptr_t tramp_addr = reinterpret_cast<uintptr_t>(__atomic_load_n(
                                     orig_out, __ATOMIC_ACQUIRE)) &
                                 ~static_cast<uintptr_t>(1);
    const uintptr_t tramp_dist = tramp_addr > code_addr
                                     ? (tramp_addr - code_addr)
                                     : (code_addr - tramp_addr);
    if ((patched_hw[0] & 0xF800u) != 0xF000u ||
        (patched_hw[1] & 0xD000u) != 0x9000u || tramp_addr == 0 ||
        tramp_dist >= (4u * 1024u * 1024u - 256u)) {
      (void)bh_inline_unhook(target);
      if (process::isSingleThreadedSelf()) {
        bh_inline_release_trampolines();
      }
      process::applyCodePageProtection(code_addr, expected_patch_bytes, prot,
                                       true, false);
      if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
      LOGE("baaadhook: Thumb branch span out of safe range at %p", target);
      return false;
    }
  }
#endif
  size_t diff_end = 0;
  const auto* cur_bytes = reinterpret_cast<const uint8_t*>(code_addr);
  for (size_t i = 0; i < snap_len; ++i) {
    if (cur_bytes[i] != pre_bytes[i]) diff_end = i + 1;
  }
  const size_t protect_span = std::max(expected_patch_bytes, diff_end);
  process::applyCodePageProtection(code_addr, protect_span, prot,
                                   status != BH_INLINE_OK, false);
  if (status != BH_INLINE_OK) {
    if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    LOGE("baaadhook: inlineHook %p failed: %s", target,
         bh_inline_strerror(status));
    return false;
  }
  {
    InlineLock lk;
    g_inline_entries[code_addr] = InlineEntry{prot, live_id, protect_span};
  }
  return true;
}

bool baaadhookInlineUnhook(void* target) {
  if (!target) return false;
  ensureInlineAtforkRegistered();
  InlineOpReadLock op_lock;

  const uintptr_t code_addr = canonicalAddr(target);
  InlineEntry saved{};
  {
    InlineLock lk;
    if (g_inline_in_flight.find(code_addr) != g_inline_in_flight.end()) {
      LOGE("baaadhook: inlineUnhook %p is already in flight", target);
      return false;
    }
    if (g_inline_unmapped_retired.find(code_addr) !=
        g_inline_unmapped_retired.end()) {
      LOGE("baaadhook: inlineUnhook %p refused for retired unloaded VA",
           target);
      return false;
    }
    const auto entry_it = g_inline_entries.find(code_addr);
    if (entry_it == g_inline_entries.end()) {
      LOGE("baaadhook: inlineUnhook %p failed: not hooked", target);
      return false;
    }
    saved = entry_it->second;
    g_inline_in_flight.insert(code_addr);
  }

  struct InFlightGuard {
    uintptr_t addr;
    ~InFlightGuard() {
      InlineLock lk;
      g_inline_in_flight.erase(addr);
    }
  } in_flight_guard{code_addr};

  CodeIdentity live_id{};
  int live_prot = 0;
  bool exec = false;
  const bool still_same =
      process::findMemoryProtection(code_addr, 4, &live_prot, &exec) && exec &&
      captureCodeIdentity(code_addr, &live_id) &&
      sameCodeIdentity(saved.identity, live_id);
  if (!still_same) {
    LOGW("baaadhook: target %p image was unloaded, dropping hook state",
         target);
    InlineLock lk;
    g_inline_entries.erase(code_addr);
    g_inline_unmapped_retired.insert(code_addr);
    return true;
  }

  if (!process::isSingleThreadedSelf()) {
    LOGE("baaadhook: inlineUnhook %p refused in multi-threaded process",
         target);
    return false;
  }

  const size_t restore_span = saved.patched_span > 0 ? saved.patched_span : 4u;
  const int status = bh_inline_unhook(target);
  if (saved.orig_prot != 0) {
    process::applyCodePageProtection(code_addr, restore_span, saved.orig_prot,
                                     status == BH_INLINE_OK, false);
  }
  if (status != BH_INLINE_OK) {
    LOGE("baaadhook: inlineUnhook %p failed: %s", target,
         bh_inline_strerror(status));
    return false;
  }
  {
    InlineLock lk;
    g_inline_entries.erase(code_addr);
  }
  return true;
}

const InlineBackendVtable kBaaadHookInlineVtable = {
    kBackendAbiVersion,  kCapSupportsUnhook | kCapRequiresSingleThread,
    "baaadhook",         baaadhookInlineInit,
    baaadhookInlineHook, baaadhookInlineUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kBaaadHookInlineVtable;
}
