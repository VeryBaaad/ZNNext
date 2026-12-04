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
#include <znn_whale.h>

#include <cstdint>
#include <map>
#include <mutex>

#include "hook/backend.h"
#include "log.h"
#include "process/self.h"

namespace znn::hook::backend {
namespace {

constexpr size_t kMinTargetBytes = 32;

struct HookRecord {
  znn_whale_hook_t* hook = nullptr;
  int orig_prot = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
};

std::once_flag g_init_once;
bool g_init_ok = false;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, HookRecord> g_hooks;

struct WhaleLock {
  WhaleLock() { pthread_mutex_lock(&g_mutex); }
  ~WhaleLock() { pthread_mutex_unlock(&g_mutex); }
};

void whaleAtforkPrepare() { pthread_mutex_lock(&g_mutex); }
void whaleAtforkParent() { pthread_mutex_unlock(&g_mutex); }
void whaleAtforkChild() { pthread_mutex_unlock(&g_mutex); }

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

bool whaleInit() {
  std::call_once(g_init_once, [] {
    pthread_atfork(whaleAtforkPrepare, whaleAtforkParent, whaleAtforkChild);
    if (!process::probeAnonymousExecmem()) {
      LOGW("whale: anonymous EXECMEM denied by SELinux");
      g_init_ok = false;
      return;
    }
    g_init_ok = true;
  });
  return g_init_ok;
}

bool whaleHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!whaleInit()) return false;

  const uintptr_t key = canonicalAddr(target);
  WhaleLock lk;
  int orig_prot = 0;
  bool exec = false;
  if (!process::findMemoryProtection(key, kMinTargetBytes, &orig_prot, &exec) ||
      !exec || (orig_prot & PROT_READ) == 0) {
    LOGE("whale: target %p is not mapped readable+executable", target);
    return false;
  }

  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  if (!captureCodeIdentity(key, &dev, &inode, &map_offset)) return false;

  const auto existing = g_hooks.find(key);
  if (existing != g_hooks.end()) {
    if (existing->second.dev == dev && existing->second.inode == inode &&
        existing->second.map_offset == map_offset) {
      LOGE("whale: inlineHook %p failed: already hooked", target);
      return false;
    }
    znn_whale_hook_retire_unloaded(existing->second.hook);
    g_hooks.erase(existing);
  }

  (void)process::recordCodeEntryBti(key);
  znn_whale_hook_t* hook =
      znn_whale_hook_create(target, replacement, orig_prot, original);
  if (!hook) {
    LOGE("whale: inlineHook %p failed", target);
    return false;
  }

  g_hooks.emplace(key, HookRecord{hook, orig_prot, dev, inode, map_offset});
  return true;
}

bool whaleUnhook(void* target) {
  if (!target) return false;
  if (!whaleInit()) return false;

  const uintptr_t key = canonicalAddr(target);
  WhaleLock lk;
  const auto it = g_hooks.find(key);
  if (it == g_hooks.end()) {
    LOGE("whale: inlineUnhook %p failed: not hooked", target);
    return false;
  }

  int live_prot = 0;
  bool exec = false;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  const bool still_same =
      process::findMemoryProtection(key, 4, &live_prot, &exec) && exec &&
      captureCodeIdentity(key, &dev, &inode, &map_offset) &&
      dev == it->second.dev && inode == it->second.inode &&
      map_offset == it->second.map_offset;
  if (!still_same) {
    LOGW("whale: target %p image was unloaded, dropping hook state", target);
    znn_whale_hook_retire_unloaded(it->second.hook);
    g_hooks.erase(it);
    return true;
  }
  if (!process::isSingleThreadedSelf()) {
    LOGE("whale: inlineUnhook %p refused in multi-threaded process", target);
    return false;
  }

  const bool unhooked = znn_whale_hook_unhook(it->second.hook) != 0;
  if (!unhooked) {
    LOGE("whale: inlineUnhook %p failed", target);
    return false;
  }
  g_hooks.erase(it);
  return true;
}

const InlineBackendVtable kWhaleVtable = {
    kBackendAbiVersion,
    kCapSupportsUnhook | kCapRequiresSingleThread,
    "whale",
    whaleInit,
    whaleHook,
    whaleUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kWhaleVtable;
}
