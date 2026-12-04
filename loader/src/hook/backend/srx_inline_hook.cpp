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

#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "hook/backend.h"
#include "log.h"
#include "process/self.h"
#include "srx_inline_hook_ffi.h"

extern "C" {
int32_t srx_inline_hook_ffi_forget(void* stub);
int32_t srx_inline_hook_ffi_register_dl_callbacks(void* init_pre,
                                                  void* init_post,
                                                  void* fini_pre,
                                                  void* fini_post);
}

#if defined(__x86_64__)
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

namespace {
thread_local uintptr_t t_near_alloc_target = 0;

struct ScopedNearAllocTarget {
  uintptr_t prev;
  explicit ScopedNearAllocTarget(uintptr_t target) : prev(t_near_alloc_target) {
    t_near_alloc_target = target;
  }
  ~ScopedNearAllocTarget() { t_near_alloc_target = prev; }
};
}  // namespace

extern "C" void* __real_mmap(void* addr, size_t len, int prot, int flags,
                             int fd, off_t offset);

extern "C" void* __wrap_mmap(void* addr, size_t len, int prot, int flags,
                             int fd, off_t offset) {
  const uintptr_t target = t_near_alloc_target;
  if (target != 0 && addr == nullptr && (flags & MAP_ANONYMOUS) != 0 &&
      (flags & MAP_FIXED) == 0 && fd == -1 && offset == 0 && len > 0) {
    const int saved_errno = errno;
    const long raw_ps = sysconf(_SC_PAGESIZE);
    const uintptr_t ps = (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
                             ? static_cast<uintptr_t>(raw_ps)
                             : 4096u;
    constexpr uintptr_t kStep = 0x10000u;
    constexpr uintptr_t kMaxSpan = 0x60000000u;
    constexpr uintptr_t kMinAddr = 0x10000u;
    constexpr uintptr_t kMaxAddr = 0x7FFFFFFF0000ULL;
    const uintptr_t base = (target & ~(kStep - 1u));
    auto tryCand = [&](uintptr_t cand, int* out_err) -> void* {
      *out_err = 0;
      if (cand < kMinAddr || cand >= kMaxAddr || len > kMaxAddr - cand) {
        return nullptr;
      }
      if ((cand & (ps - 1u)) != 0) return nullptr;
      errno = 0;
      void* p = __real_mmap(reinterpret_cast<void*>(cand), len, prot,
                            flags | MAP_FIXED_NOREPLACE, fd, offset);
      if (p == MAP_FAILED) {
        *out_err = errno;
        return nullptr;
      }
      const uintptr_t got = reinterpret_cast<uintptr_t>(p);
      const uintptr_t diff = got >= target ? (got - target) : (target - got);
      if (diff <= 0x70000000u) {
        errno = saved_errno;
        return p;
      }
      munmap(p, len);
      return nullptr;
    };
    for (uintptr_t delta = kStep; delta <= kMaxSpan; delta += kStep) {
      if (base <= kMaxAddr - delta) {
        int err = 0;
        if (void* p = tryCand(base + delta, &err)) return p;
        if (err != EEXIST && err != ENOMEM && err != 0) break;
      }
      if (base >= kMinAddr + delta) {
        int err = 0;
        if (void* p = tryCand(base - delta, &err)) return p;
        if (err != EEXIST && err != ENOMEM && err != 0) break;
      }
    }
    errno = saved_errno;
  }
  return __real_mmap(addr, len, prot, flags, fd, offset);
}
#endif

namespace znn::hook::backend {
namespace {

constexpr size_t kMinTargetBytes = 32;
#if defined(__aarch64__)
constexpr size_t kMaxPatchBytes = 16;
#elif defined(__x86_64__)
constexpr size_t kMaxPatchBytes = 14;
#else
constexpr size_t kMaxPatchBytes = 16;
#endif

constexpr int32_t kErrnoUnhookCmpCrash = 28;
constexpr int32_t kErrnoUnhookTrampoMismatch = 29;

struct StubEntry {
  void* stub = nullptr;
  int orig_prot = 0;
  size_t patched_size = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  uint8_t saved_prologue[kMaxPatchBytes]{};
  uint8_t patched_prologue[kMaxPatchBytes]{};
};

std::once_flag g_atfork_once;
std::once_flag g_init_once;
int32_t g_init_result = -1;
pthread_rwlock_t g_op_rwlock = PTHREAD_RWLOCK_INITIALIZER;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, StubEntry> g_stubs;
std::set<uintptr_t> g_unhooking;
uint64_t g_fork_epoch = 0;
thread_local uint32_t t_op_rdlock_depth = 0;
thread_local bool t_atfork_skipped_wrlock = false;

struct OpReadLock {
  uint64_t epoch;
  OpReadLock() : epoch(__atomic_load_n(&g_fork_epoch, __ATOMIC_RELAXED)) {
    if (t_op_rdlock_depth++ == 0) {
      pthread_rwlock_rdlock(&g_op_rwlock);
    }
  }
  ~OpReadLock() {
    if (__atomic_load_n(&g_fork_epoch, __ATOMIC_RELAXED) != epoch) {
      return;
    }
    if (t_op_rdlock_depth > 0 && --t_op_rdlock_depth == 0) {
      pthread_rwlock_unlock(&g_op_rwlock);
    }
  }
};

struct SrxInlineLock {
  SrxInlineLock() { pthread_mutex_lock(&g_mutex); }
  ~SrxInlineLock() { pthread_mutex_unlock(&g_mutex); }
};

void srxDlCallbackPre(struct dl_phdr_info* info, size_t, void*) {
  if (!info || !info->dlpi_name) return;
  if (t_op_rdlock_depth++ == 0) {
    pthread_rwlock_rdlock(&g_op_rwlock);
  }
}

void srxDlCallbackPost(struct dl_phdr_info* info, size_t, void*) {
  if (!info || !info->dlpi_name) return;
  if (t_op_rdlock_depth > 0 && --t_op_rdlock_depth == 0) {
    pthread_rwlock_unlock(&g_op_rwlock);
  }
}

void srxInlineAtforkPrepare() {
  t_atfork_skipped_wrlock = (t_op_rdlock_depth > 0);
  if (!t_atfork_skipped_wrlock) {
    pthread_rwlock_wrlock(&g_op_rwlock);
  }
  pthread_mutex_lock(&g_mutex);
}

void srxInlineAtforkParent() {
  pthread_mutex_unlock(&g_mutex);
  if (!t_atfork_skipped_wrlock) {
    pthread_rwlock_unlock(&g_op_rwlock);
  }
  t_atfork_skipped_wrlock = false;
}

void srxInlineAtforkChild() {
  pthread_mutex_unlock(&g_mutex);
  __atomic_add_fetch(&g_fork_epoch, 1, __ATOMIC_RELAXED);
  t_op_rdlock_depth = 0;
  pthread_rwlock_init(&g_op_rwlock, nullptr);
  t_atfork_skipped_wrlock = false;
}

void ensureSrxAtforkRegistered() {
  std::call_once(g_atfork_once, [] {
    pthread_atfork(srxInlineAtforkPrepare, srxInlineAtforkParent,
                   srxInlineAtforkChild);
  });
}

bool isLinkerVmaPath(const std::string& path) {
  auto endsWith = [&](const char* suffix) {
    const size_t slen = strlen(suffix);
    return path.size() >= slen &&
           path.compare(path.size() - slen, slen, suffix) == 0;
  };
  return path == "linker" || path == "linker64" || endsWith("/linker") ||
         endsWith("/linker64");
}

uintptr_t canonicalAddr(void* target) {
  uintptr_t addr = reinterpret_cast<uintptr_t>(target);
#if defined(__arm__)
  addr &= ~static_cast<uintptr_t>(1);
#endif
  return addr;
}

bool captureCodeIdentity(uintptr_t code_addr, dev_t* out_dev,
                         uint64_t* out_inode, uint64_t* out_offset) {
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

void restoreTargetProt(uintptr_t addr, size_t span, int orig_prot,
                       bool is_unhook, bool release_writer) {
  if (!process::applyCodePageProtection(addr, span, orig_prot, is_unhook,
                                        release_writer)) {
    LOGW("srxinlinehook: cannot restore protection at %p",
         reinterpret_cast<void*>(addr));
  }
}

bool srxinlinehookInit() {
  ensureSrxAtforkRegistered();
  std::call_once(g_init_once, [] {
    if (!process::probeAnonymousRwx()) {
      LOGW("srx_inline_hook: anonymous RWX denied by SELinux");
      g_init_result = -1;
      return;
    }
    std::vector<std::pair<uintptr_t, uintptr_t>> linker_rx_ranges;
    const auto pre_maps = process::parseMaps("self");
    for (const auto& m : pre_maps) {
      if (isLinkerVmaPath(m.path) && (m.perms & PROT_EXEC) != 0 &&
          (m.perms & PROT_WRITE) == 0 && m.end > m.start) {
        linker_rx_ranges.emplace_back(m.start, m.end);
      }
    }
    if (!linker_rx_ranges.empty()) {
      const uintptr_t probe_addr = linker_rx_ranges.front().first;
      int probe_prot = PROT_READ | PROT_EXEC;
      bool probe_exec = false;
      if (!process::findMemoryProtection(probe_addr, 16, &probe_prot,
                                         &probe_exec) ||
          !probe_exec) {
        LOGW("srx_inline_hook: linker RWX patching denied by SELinux");
        g_init_result = -1;
        return;
      }
      process::CodePageWriteGuard probe_guard(probe_addr, 16, probe_prot, true,
                                              true);
      if (!probe_guard.writable()) {
        LOGW("srx_inline_hook: linker RWX patching denied by SELinux");
        g_init_result = -1;
        return;
      }
      (void)probe_guard.finish(true);
    }

    {
      OpReadLock op_lock;
      SrxInlineLock lk;
      g_init_result = srx_inline_hook_ffi_init();
      if (g_init_result == 0) {
        const int32_t cb_rc = srx_inline_hook_ffi_register_dl_callbacks(
            reinterpret_cast<void*>(&srxDlCallbackPre),
            reinterpret_cast<void*>(&srxDlCallbackPost),
            reinterpret_cast<void*>(&srxDlCallbackPre),
            reinterpret_cast<void*>(&srxDlCallbackPost));
        if (cb_rc != 0) {
          LOGW("srx_inline_hook: dl callback registration returned %d", cb_rc);
        }
      }
    }

    if (!linker_rx_ranges.empty()) {
      const auto post_maps = process::parseMaps("self");
      for (const auto& m : post_maps) {
        if (!isLinkerVmaPath(m.path) ||
            (m.perms & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC)) {
          continue;
        }
        for (const auto& rx : linker_rx_ranges) {
          const uintptr_t s = std::max(m.start, rx.first);
          const uintptr_t e = std::min(m.end, rx.second);
          if (e > s) {
            (void)process::applyCodePageProtection(
                s, e - s, PROT_READ | PROT_EXEC, false, false);
          }
        }
      }
    }

    if (g_init_result == 0) {
      LOGI("srx_inline_hook engine ready (mode: unique)");
    } else {
      LOGE("srx_inline_hook init failed (%d)", g_init_result);
    }
  });
  return g_init_result == 0;
}

bool srxinlinehookHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!srxinlinehookInit()) return false;

  const uintptr_t key = canonicalAddr(target);
  OpReadLock op_lock;
  SrxInlineLock lk;
  int orig_prot = 0;
  bool exec = false;
  if (!process::findMemoryProtection(key, kMinTargetBytes, &orig_prot, &exec) ||
      !exec) {
    LOGE("srxinlinehook: target %p is not mapped executable", target);
    return false;
  }
  if ((orig_prot & PROT_WRITE) != 0) {
    LOGE("srxinlinehook: refusing writable code page at %p", target);
    return false;
  }

#if defined(__aarch64__)
  if (!process::checkArm64RelocatedBtiSafety(key, 24u) ||
      !process::checkArm64RelocatedBtiSafety(key, 16u)) {
    LOGE("srxinlinehook: target %p failed ARM64 BTI relocation check", target);
    return false;
  }
  {
    const long raw_ps = sysconf(_SC_PAGESIZE);
    const uintptr_t ps = (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
                             ? static_cast<uintptr_t>(raw_ps)
                             : 4096u;
    if (((key + 4u) & ~(ps - 1)) != (key & ~(ps - 1)) &&
        !process::checkArm64RelocatedBtiSafety(key, 4u)) {
      LOGE("srxinlinehook: target %p failed ARM64 near-BTI check", target);
      return false;
    }
  }
#endif

  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  if (!captureCodeIdentity(key, &dev, &inode, &map_offset)) return false;

  if (g_unhooking.find(key) != g_unhooking.end()) {
    LOGE("srxinlinehook: inlineHook %p refused while unhook is in progress",
         target);
    return false;
  }

  const auto existing = g_stubs.find(key);
  if (existing != g_stubs.end()) {
    if (existing->second.dev == dev && existing->second.inode == inode &&
        existing->second.map_offset == map_offset) {
      LOGE("srxinlinehook: inlineHook %p already hooked", target);
      return false;
    }
    srx_inline_hook_ffi_retire_unloaded(existing->second.stub);
    g_stubs.erase(existing);
  }

  {
    process::CodePageWriteGuard probe_guard(key, kMaxPatchBytes, orig_prot,
                                            true, true);
    if (!probe_guard.writable()) {
      LOGE("srxinlinehook: SELinux W^X policy forbids RWX patching %p", target);
      return false;
    }
    if (!probe_guard.finish(true)) {
      LOGW("srxinlinehook: cannot restore protection at %p",
           reinterpret_cast<void*>(key));
    }
  }

  (void)process::recordCodeEntryBti(key);
  uint8_t saved_prologue[kMaxPatchBytes]{};
  memcpy(saved_prologue, reinterpret_cast<const void*>(key),
         sizeof(saved_prologue));
  void* stub = nullptr;
  int32_t status = -1;
  {
#if defined(__x86_64__)
    ScopedNearAllocTarget near_scope(key);
#endif
    status = srx_inline_hook_ffi_hook(target, replacement, original, &stub);
  }
  const bool ok = (status == 0 && stub != nullptr);
  size_t diff_end = 0;
  const auto* cur_bytes = reinterpret_cast<const uint8_t*>(key);
  for (size_t i = 0; i < kMaxPatchBytes; ++i) {
    if (cur_bytes[i] != saved_prologue[i]) diff_end = i + 1;
  }
  const size_t patched_size = (ok && diff_end > 0) ? diff_end : kMaxPatchBytes;
  restoreTargetProt(key, ok ? patched_size : kMaxPatchBytes, orig_prot, !ok,
                    false);
  if (!ok) {
    LOGE("srxinlinehook: inlineHook %p failed: errno=%d", target, status);
    return false;
  }

  StubEntry new_entry{};
  new_entry.stub = stub;
  new_entry.orig_prot = orig_prot;
  new_entry.patched_size = patched_size;
  new_entry.dev = dev;
  new_entry.inode = inode;
  new_entry.map_offset = map_offset;
  memcpy(new_entry.saved_prologue, saved_prologue, patched_size);
  memcpy(new_entry.patched_prologue, cur_bytes, patched_size);
  g_stubs.emplace(key, new_entry);
  return true;
}

bool srxinlinehookUnhook(void* target) {
  if (!target) return false;
  if (!srxinlinehookInit()) return false;

  const uintptr_t key = canonicalAddr(target);
  OpReadLock op_lock;
  int live_prot = 0;
  bool exec = false;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  const bool mapped =
      process::findMemoryProtection(key, 4, &live_prot, &exec) && exec &&
      captureCodeIdentity(key, &dev, &inode, &map_offset);

  SrxInlineLock lk;
  const auto it = g_stubs.find(key);
  if (it == g_stubs.end()) {
    LOGE("srxinlinehook: inlineUnhook %p has no such hook", target);
    return false;
  }
  if (!mapped || it->second.dev != dev || it->second.inode != inode ||
      it->second.map_offset != map_offset) {
    LOGW("srxinlinehook: target %p image was unloaded, dropping hook state",
         target);
    srx_inline_hook_ffi_retire_unloaded(it->second.stub);
    g_stubs.erase(it);
    return true;
  }
  if (!process::isSingleThreadedSelf()) {
    LOGE("srxinlinehook: inlineUnhook %p refused in multi-threaded process",
         target);
    return false;
  }
  if (!g_unhooking.insert(key).second) {
    LOGE("srxinlinehook: inlineUnhook %p is already in progress", target);
    return false;
  }
  const StubEntry entry = it->second;
  const size_t patch_len =
      (entry.patched_size > 0 && entry.patched_size <= kMaxPatchBytes)
          ? entry.patched_size
          : kMaxPatchBytes;

  // Pre-probe RWX before calling srx_inline_hook_ffi_unhook: upstream unhook()
  // frees the trampoline slot BEFORE returning Err(Errno::Mprot), which would
  // cause a UAF SIGSEGV if mprotect(RWX) failed while the jump stayed live.
  {
    process::CodePageWriteGuard probe_guard(key, patch_len, entry.orig_prot,
                                            true, false);
    if (!probe_guard.writable()) {
      const bool matches_patch = memcmp(reinterpret_cast<const void*>(key),
                                        entry.patched_prologue, patch_len) == 0;
      if (!matches_patch) {
        g_unhooking.erase(key);
        LOGE(
            "srxinlinehook: inlineUnhook %p refused under W^X: target prologue "
            "modified externally",
            target);
        return false;
      }
      const bool restored =
          process::writeCodeBytes(key, entry.saved_prologue, patch_len,
                                  entry.orig_prot, /*is_unhook=*/true);
      g_unhooking.erase(key);
      if (restored) {
        const int32_t forget_rc = srx_inline_hook_ffi_forget(entry.stub);
        g_stubs.erase(key);
        LOGW(
            "srxinlinehook: inlineUnhook %p restored %zu bytes via "
            "writeCodeBytes (forget=%d)",
            target, patch_len, forget_rc);
        return true;
      }
      LOGE("srxinlinehook: inlineUnhook %p failed under W^X", target);
      return false;
    }
    if (!probe_guard.finish(false)) {
      LOGW("srxinlinehook: cannot restore protection at %p",
           reinterpret_cast<void*>(key));
    }
  }

  const int32_t status = srx_inline_hook_ffi_unhook(entry.stub);
  if (status == 0) {
    restoreTargetProt(key, patch_len, entry.orig_prot, true, false);
    g_unhooking.erase(key);
    g_stubs.erase(key);
    return true;
  }

  if (status == kErrnoUnhookTrampoMismatch || status == kErrnoUnhookCmpCrash) {
    restoreTargetProt(key, patch_len, entry.orig_prot, false, false);
    srx_inline_hook_ffi_retire_unloaded(entry.stub);
    g_unhooking.erase(key);
    g_stubs.erase(key);
    LOGE(
        "srxinlinehook: inlineUnhook %p aborted (errno=%d), preserving "
        "external prologue modification",
        target, status);
    return false;
  }

  const bool prologue_dirty = memcmp(reinterpret_cast<const void*>(key),
                                     entry.saved_prologue, patch_len) != 0;
  bool fallback_restored = !prologue_dirty;
  if (prologue_dirty) {
    if (memcmp(reinterpret_cast<const void*>(key), entry.patched_prologue,
               patch_len) == 0) {
      fallback_restored =
          process::writeCodeBytes(key, entry.saved_prologue, patch_len,
                                  entry.orig_prot, /*is_unhook=*/true);
    }
  }
  restoreTargetProt(key, patch_len, entry.orig_prot, fallback_restored, false);
  g_unhooking.erase(key);
  if (fallback_restored) {
    (void)srx_inline_hook_ffi_forget(entry.stub);
    g_stubs.erase(key);
    LOGW(
        "srxinlinehook: inlineUnhook %p failed (errno=%d), restored %zu bytes "
        "and forgot stub",
        target, status, patch_len);
  } else {
    LOGE("srxinlinehook: inlineUnhook %p failed: errno=%d", target, status);
  }
  return fallback_restored;
}

const InlineBackendVtable kSrxInlineHookVtable = {
    kBackendAbiVersion, kCapSupportsUnhook | kCapRequiresSingleThread,
    "srxinlinehook",    srxinlinehookInit,
    srxinlinehookHook,  srxinlinehookUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kSrxInlineHookVtable;
}
