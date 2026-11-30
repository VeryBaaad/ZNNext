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
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <And64InlineHook.hpp>
#include <cstdint>
#include <cstdlib>
#include <map>
#include <mutex>

#include "hook/backend.h"
#include "hook/prologue_checks.h"
#include "log.h"
#include "process/self.h"

using ZnnA64MakeWritableFn = bool (*)(uintptr_t addr, size_t len,
                                      int orig_prot);
extern "C" void znn_a64_set_patch_context(bool active, uintptr_t target,
                                          size_t len, int orig_prot,
                                          ZnnA64MakeWritableFn make_writable,
                                          void* trampoline, size_t tramp_len,
                                          void** orig_out);
extern "C" size_t znn_a64_last_mprotect_len();

namespace znn::hook::backend {
namespace {

constexpr size_t kPatchBytes = 20;

struct HookIdentity {
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
};

std::once_flag g_atfork_once;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, HookIdentity> g_hooked;
thread_local bool t_rwx_denied = false;

struct A64Lock {
  A64Lock() { pthread_mutex_lock(&g_mutex); }
  ~A64Lock() { pthread_mutex_unlock(&g_mutex); }
};

void a64AtforkPrepare() { pthread_mutex_lock(&g_mutex); }
void a64AtforkParent() { pthread_mutex_unlock(&g_mutex); }
void a64AtforkChild() { pthread_mutex_unlock(&g_mutex); }

bool captureCodeIdentity(uintptr_t code_addr, HookIdentity* out) {
  const auto maps = process::parseMaps("self");
  for (const auto& m : maps) {
    if (code_addr >= m.start && code_addr < m.end) {
      out->dev = m.dev;
      out->inode = m.inode;
      out->map_offset = m.offset + static_cast<uint64_t>(code_addr - m.start);
      return true;
    }
  }
  return false;
}

bool makeA64TargetWritable(uintptr_t addr, size_t len, int orig_prot) {
  // Never drop PROT_EXEC via keep_exec=false (which strands file-backed COW
  // pages rw-p under SELinux FILE__EXECMOD). If RWX mprotect is denied, record
  // t_rwx_denied so and64inlinehookHook applies the finalized patch via
  // process::writeCodeBytes after A64HookFunctionV finishes trampoline setup.
  if (process::makeCodePagesWritable(addr, len, orig_prot, true)) {
    return true;
  }
  t_rwx_denied = true;
  return false;
}

void restoreTargetProtection(uintptr_t addr, size_t span, int prot,
                             bool is_unhook, bool release_writer) {
  if (!process::applyCodePageProtection(addr, span, prot, is_unhook,
                                        release_writer)) {
    LOGW("and64inlinehook: cannot restore protection at %p",
         reinterpret_cast<void*>(addr));
  }
}

size_t computeA64PatchBytes(uintptr_t sym_addr, uintptr_t repl_addr) {
  constexpr int64_t kB26HalfMask = static_cast<int64_t>(0x03ffffffu >> 1);
  const int64_t pc_offset =
      (static_cast<int64_t>(repl_addr) - static_cast<int64_t>(sym_addr)) >> 2;
  if (llabs(pc_offset) < kB26HalfMask) {
    return 4u;
  }
  return ((sym_addr + 8u) & 7u) != 0u ? 20u : 16u;
}

size_t buildA64FallbackPatch(uintptr_t sym_addr, uintptr_t repl_addr,
                             uint8_t out_patch[kPatchBytes]) {
  constexpr uint32_t kMask26 = 0x03ffffffu;
  constexpr int64_t kB26HalfMask = static_cast<int64_t>(kMask26 >> 1);
  const int64_t pc_offset =
      (static_cast<int64_t>(repl_addr) - static_cast<int64_t>(sym_addr)) >> 2;
  if (llabs(pc_offset) < kB26HalfMask) {
    const uint32_t b_insn =
        0x14000000u | (static_cast<uint32_t>(pc_offset) & kMask26);
    memcpy(out_patch, &b_insn, sizeof(b_insn));
    return sizeof(b_insn);
  }
  size_t off = 0;
  if (((sym_addr + 8u) & 7u) != 0u) {
    const uint32_t nop = 0xd503201fu;
    memcpy(out_patch + off, &nop, sizeof(nop));
    off += sizeof(nop);
  }
  const uint32_t ldr_x17 = 0x58000051u;
  const uint32_t br_x17 = 0xd61f0220u;
  const uint64_t repl_u64 = static_cast<uint64_t>(repl_addr);
  memcpy(out_patch + off, &ldr_x17, sizeof(ldr_x17));
  off += sizeof(ldr_x17);
  memcpy(out_patch + off, &br_x17, sizeof(br_x17));
  off += sizeof(br_x17);
  memcpy(out_patch + off, &repl_u64, sizeof(repl_u64));
  off += sizeof(repl_u64);
  return off;
}

bool and64inlinehookInit() {
  const long page_size = sysconf(_SC_PAGESIZE);
  if (page_size <= 0) return false;
  if (page_size > 4096) {
    LOGE(
        "and64inlinehook: upstream 4 KB page alignment is invalid with "
        "%ld-byte pages",
        page_size);
    return false;
  }
  if (!process::probeAnonymousExecmem()) {
    LOGE("and64inlinehook: anonymous executable memory is denied by SELinux");
    return false;
  }
  std::call_once(g_atfork_once, [] {
    pthread_atfork(a64AtforkPrepare, a64AtforkParent, a64AtforkChild);
  });
  return true;
}

bool isSafeArm64Prologue(uintptr_t code_addr, size_t expected_patch_bytes) {
  const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
  for (size_t i = 0; i < 5; ++i) {
    const uint32_t w = words[i];
    if (prologue::isArm64InsnTouchingGpr(w, 17u)) return false;
    if (prologue::isArm64Trap(w) || prologue::isArm64BcCond(w)) return false;
    // Reject early RET / RETAA / RETAB, unconditional B, or
    // BR/BRAAZ/BRABZ/BRAA/BRAB before end of 20-byte patch window.
    if (i < 4 && prologue::isArm64EarlyTerminatorOrTrap(w)) {
      return false;
    }
    // Reject LDRSW literal (relocated as 32-bit unsigned LDR upstream).
    if ((w & 0xFF000000u) == 0x98000000u) {
      return false;
    }
    // Reject both ADR and ADRP (upstream ADR relocation corrupts Rd/immlo for
    // non-4-byte offsets and ADRP fails across 4 GiB / page boundaries).
    if ((w & 0x1F000000u) == 0x10000000u) {
      return false;
    }
  }
  if (!process::checkArm64RelocatedBtiSafety(code_addr, 20u)) {
    return false;
  }
  if (expected_patch_bytes != 20u &&
      !process::checkArm64RelocatedBtiSafety(code_addr, expected_patch_bytes)) {
    return false;
  }
  return true;
}

bool and64inlinehookHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!and64inlinehookInit()) return false;

  const uintptr_t key = reinterpret_cast<uintptr_t>(target);
  if ((key & 3u) != 0) {
    LOGE("and64inlinehook: target %p is not 4-byte aligned", target);
    return false;
  }

  const long page_size = sysconf(_SC_PAGESIZE);
  if (page_size <= 0) return false;
  const size_t tramp_bytes = static_cast<size_t>(page_size);

  A64Lock lk;
  int orig_prot = 0;
  bool exec = false;
  if (!process::findMemoryProtection(key, kPatchBytes, &orig_prot, &exec) ||
      !exec) {
    LOGE("and64inlinehook: target %p is not mapped executable", target);
    return false;
  }

  HookIdentity live_id{};
  if (!captureCodeIdentity(key, &live_id)) return false;

  const auto existing = g_hooked.find(key);
  if (existing != g_hooked.end()) {
    if (existing->second.dev == live_id.dev &&
        existing->second.inode == live_id.inode &&
        existing->second.map_offset == live_id.map_offset) {
      LOGE("and64inlinehook: inlineHook %p failed: already hooked", target);
      return false;
    }
    g_hooked.erase(existing);
  }

  const size_t expected_patch_bytes =
      computeA64PatchBytes(key, reinterpret_cast<uintptr_t>(replacement));
  if (!isSafeArm64Prologue(key, expected_patch_bytes)) {
    LOGE("and64inlinehook: prologue at %p is unsupported", target);
    return false;
  }

  void* trampoline = mmap(nullptr, tramp_bytes, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (trampoline == MAP_FAILED) {
    LOGE("and64inlinehook: inlineHook %p failed: no trampoline memory", target);
    return false;
  }

  if (mprotect(trampoline, tramp_bytes, PROT_READ | PROT_EXEC) != 0 ||
      mprotect(trampoline, tramp_bytes, PROT_READ | PROT_WRITE) != 0) {
    munmap(trampoline, tramp_bytes);
    LOGE("and64inlinehook: inlineHook %p failed: cannot make trampoline RX",
         target);
    return false;
  }

  (void)process::recordCodeEntryBti(key);

  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;

  t_rwx_denied = false;
  znn_a64_set_patch_context(true, key, expected_patch_bytes, orig_prot,
                            makeA64TargetWritable, trampoline, tramp_bytes,
                            original);
  void* result = A64HookFunctionV(target, replacement, trampoline, tramp_bytes);
  znn_a64_set_patch_context(false, 0, 0, orig_prot, nullptr, nullptr, 0,
                            nullptr);
  const bool rwx_denied = t_rwx_denied;
  t_rwx_denied = false;

  if (result == nullptr && rwx_denied) {
    int tramp_prot = 0;
    bool tramp_exec = false;
    const bool tramp_ready =
        process::findMemoryProtection(reinterpret_cast<uintptr_t>(trampoline),
                                      tramp_bytes, &tramp_prot, &tramp_exec) &&
        tramp_exec;
    uint8_t patch_buf[kPatchBytes]{};
    const size_t fallback_len = buildA64FallbackPatch(
        key, reinterpret_cast<uintptr_t>(replacement), patch_buf);
    if (tramp_ready && fallback_len > 0) {
      if (original) __atomic_store_n(original, trampoline, __ATOMIC_RELEASE);
      if (process::writeCodeBytes(key, patch_buf, fallback_len, orig_prot,
                                  false)) {
        g_hooked[key] = live_id;
        return true;
      }
      if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    }
  }

  const size_t mprotected_len = znn_a64_last_mprotect_len();
  if (result == nullptr) {
    if (mprotected_len > 0) {
      restoreTargetProtection(key, mprotected_len, orig_prot, true, true);
    }
    if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    munmap(trampoline, tramp_bytes);
    LOGE("and64inlinehook: inlineHook %p failed", target);
    return false;
  }
  if (mprotected_len > 0) {
    restoreTargetProtection(key, mprotected_len, orig_prot, false, true);
  } else {
    restoreTargetProtection(key, expected_patch_bytes, orig_prot, false, false);
  }

  if (original) __atomic_store_n(original, result, __ATOMIC_RELEASE);
  g_hooked[key] = live_id;
  return true;
}

bool and64inlinehookUnhook(void* target) {
  LOGW("and64inlinehook: inlineUnhook %p is not supported by And64InlineHook",
       target);
  return false;
}

const InlineBackendVtable kAnd64InlineHookVtable = {
    kBackendAbiVersion,  kCapRequiresSingleThread, "and64inlinehook",
    and64inlinehookInit, and64inlinehookHook,      and64inlinehookUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kAnd64InlineHookVtable;
}
