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
#include <rv64hook.h>
#include <string.h>
#include <sys/mman.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <mutex>

#include "hook/backend.h"
#include "log.h"
#include "process/self.h"

extern "C" {
void znn_rv64hook_discard(void* address);
size_t znn_rv64hook_patched_size(void* address);
}

namespace znn::hook::backend {
namespace {

constexpr size_t kMaxTargetBytes = 32;
constexpr size_t kMinTargetBytes = 4;

struct HookEntry {
  int orig_prot = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  size_t patched_bytes = kMinTargetBytes;
};

std::once_flag g_init_once;
bool g_init_ok = false;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, HookEntry> g_hooked;

struct Rv64Lock {
  Rv64Lock() { pthread_mutex_lock(&g_mutex); }
  ~Rv64Lock() { pthread_mutex_unlock(&g_mutex); }
};

void rv64AtforkPrepare() { pthread_mutex_lock(&g_mutex); }
void rv64AtforkParent() { pthread_mutex_unlock(&g_mutex); }
void rv64AtforkChild() { pthread_mutex_unlock(&g_mutex); }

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

bool rv64hookInit() {
  std::call_once(g_init_once, [] {
    pthread_atfork(rv64AtforkPrepare, rv64AtforkParent, rv64AtforkChild);
    if (!process::probeAnonymousExecmem()) {
      LOGW("rv64hook: anonymous EXECMEM denied by SELinux");
      g_init_ok = false;
      return;
    }
    g_init_ok = true;
  });
  return g_init_ok;
}

bool rv64hookHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!rv64hookInit()) return false;

  const uintptr_t key = reinterpret_cast<uintptr_t>(target);
  if ((key & 1u) != 0) {
    LOGE("rv64hook: unaligned target %p", target);
    return false;
  }

  Rv64Lock lk;
  int prot = 0;
  const size_t span = process::queryExecutableSpan(key, kMaxTargetBytes, &prot);
  if (span < kMinTargetBytes) {
    LOGE("rv64hook: target %p is not mapped executable", target);
    return false;
  }

  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  if (!captureCodeIdentity(key, &dev, &inode, &map_offset)) return false;

  const auto existing = g_hooked.find(key);
  if (existing != g_hooked.end()) {
    if (existing->second.dev == dev && existing->second.inode == inode &&
        existing->second.map_offset == map_offset) {
      LOGE("rv64hook: inlineHook %p failed: already hooked", target);
      return false;
    }
    znn_rv64hook_discard(target);
    g_hooked.erase(existing);
  }

  uint8_t pre_bytes[kMaxTargetBytes]{};
  const size_t snap_len = std::min(span, kMaxTargetBytes);
  memcpy(pre_bytes, reinterpret_cast<const void*>(key), snap_len);

  (void)process::recordCodeEntryBti(key);
  const bool ok =
      (rv64hook::InlineHook(target, replacement, original) != nullptr);
  if (!ok) {
    LOGE("rv64hook: inlineHook %p failed: %s", target,
         rv64hook::GetLastError());
    return false;
  }

  size_t diff_end = 0;
  const auto* cur_bytes = reinterpret_cast<const uint8_t*>(key);
  for (size_t i = 0; i < snap_len; ++i) {
    if (cur_bytes[i] != pre_bytes[i]) diff_end = i + 1;
  }
  const size_t reported_bytes = znn_rv64hook_patched_size(target);
  size_t patched_bytes = std::max(diff_end, reported_bytes);
  if (patched_bytes < kMinTargetBytes) patched_bytes = kMinTargetBytes;
  if (patched_bytes > snap_len) patched_bytes = snap_len;

  g_hooked.emplace(key, HookEntry{prot, dev, inode, map_offset, patched_bytes});
  return true;
}

bool rv64hookUnhook(void* target) {
  if (!target) return false;
  if (!rv64hookInit()) return false;

  const uintptr_t key = reinterpret_cast<uintptr_t>(target);
  Rv64Lock lk;
  const auto it = g_hooked.find(key);
  if (it == g_hooked.end()) {
    LOGE("rv64hook: inlineUnhook %p failed: not hooked", target);
    return false;
  }

  const size_t span = it->second.patched_bytes >= kMinTargetBytes
                          ? it->second.patched_bytes
                          : kMinTargetBytes;
  int prot = 0;
  bool exec = false;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  const bool still_same =
      process::findMemoryProtection(key, span, &prot, &exec) && exec &&
      captureCodeIdentity(key, &dev, &inode, &map_offset) &&
      dev == it->second.dev && inode == it->second.inode &&
      map_offset == it->second.map_offset;
  if (!still_same) {
    LOGW("rv64hook: target %p image was unloaded, dropping hook state", target);
    znn_rv64hook_discard(target);
    g_hooked.erase(it);
    return true;
  }
  if (!process::isSingleThreadedSelf()) {
    LOGE("rv64hook: inlineUnhook %p refused in multi-threaded process", target);
    return false;
  }

  const bool ok = rv64hook::InlineUnhook(target);
  if (!ok) {
    LOGE("rv64hook: inlineUnhook %p failed: %s", target,
         rv64hook::GetLastError());
    return false;
  }
  g_hooked.erase(it);
  return true;
}

const InlineBackendVtable kRv64HookVtable = {
    kBackendAbiVersion, kCapSupportsUnhook | kCapRequiresSingleThread,
    "rv64hook",         rv64hookInit,
    rv64hookHook,       rv64hookUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kRv64HookVtable;
}
