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
#include <sandhook_native.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <exception>
#include <map>
#include <mutex>
#include <new>
#include <vector>

#include "hook/backend.h"
#include "hook/prologue_checks.h"
#include "log.h"
#include "process/self.h"

using ZnnSandHookWriteCodeFn = bool (*)(uintptr_t code_addr, const void* data,
                                        size_t len, void* ctx);

extern "C" void znn_sandhook_install_backup_interceptor();
extern "C" void* znn_sandhook_inline_hook_capturing_backup(
    void* origin, void* replace, std::atomic<uintptr_t>* backup_slot,
    uintptr_t thumb_bit, ZnnSandHookWriteCodeFn write_code_fn, void* write_ctx);

namespace znn::hook::backend {
namespace {

constexpr size_t kMinTargetBytes = 20;
#if defined(__aarch64__)
constexpr size_t kArm64PatchBytes = 16;
#endif
constexpr size_t kMaxCachedGates = 8;

struct SandGateControl {
  std::atomic<uintptr_t> ready_repl{0};
  std::atomic<uintptr_t> backup{0};
};

static_assert(offsetof(SandGateControl, ready_repl) == 0,
              "ready_repl must be at offset 0");
static_assert(offsetof(SandGateControl, backup) == sizeof(uintptr_t),
              "backup must be at offset sizeof(uintptr_t)");

struct GateAllocation {
  SandGateControl* ctrl = nullptr;
  void* stub = nullptr;
  size_t page_len = 0;
};

struct HookEntry {
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  GateAllocation gate{};
};

std::once_flag g_atfork_once;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, HookEntry> g_hooked;
std::vector<GateAllocation> g_free_gates;

struct SandLock {
  SandLock() { pthread_mutex_lock(&g_mutex); }
  ~SandLock() { pthread_mutex_unlock(&g_mutex); }
};

void sandAtforkPrepare() { pthread_mutex_lock(&g_mutex); }
void sandAtforkParent() { pthread_mutex_unlock(&g_mutex); }
void sandAtforkChild() { pthread_mutex_unlock(&g_mutex); }

uintptr_t codeAddress(void* target) {
  uintptr_t address = reinterpret_cast<uintptr_t>(target);
#if defined(__arm__)
  address &= ~static_cast<uintptr_t>(1);
#endif
  return address;
}

bool captureCodeIdentityInMaps(const std::vector<process::MapEntry>& maps,
                               uintptr_t code_addr, dev_t* out_dev,
                               uint64_t* out_inode, uint64_t* out_offset,
                               bool* out_exec = nullptr) {
  for (const auto& m : maps) {
    if (code_addr >= m.start && code_addr < m.end) {
      *out_dev = m.dev;
      *out_inode = m.inode;
      *out_offset = m.offset + (code_addr - m.start);
      if (out_exec) *out_exec = (m.perms & PROT_EXEC) != 0;
      return true;
    }
  }
  return false;
}

void* allocSandGateStub(SandGateControl* ctrl, size_t* out_page_len) {
  const long raw_ps = sysconf(_SC_PAGESIZE);
  if (raw_ps <= 0) return nullptr;
  const size_t ps = static_cast<size_t>(raw_ps);
  void* page = mmap(nullptr, ps, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (page == MAP_FAILED) return nullptr;

#if defined(__aarch64__)
  const uint32_t words[6] = {
      0xD503245Fu,  // bti c
      0x580000B0u,  // ldr x16, #20
      0xC8DFFE11u,  // ldar x17, [x16]
      0xB5000051u,  // cbnz x17, #8
      0xF9400611u,  // ldr x17, [x16, #8]
      0xD61F0220u,  // br x17
  };
  const uint64_t ctrl_u64 = reinterpret_cast<uint64_t>(ctrl);
  memcpy(page, words, sizeof(words));
  memcpy(static_cast<uint8_t*>(page) + 24, &ctrl_u64, sizeof(ctrl_u64));
  __builtin___clear_cache(static_cast<char*>(page),
                          static_cast<char*>(page) + 32);
  if (mprotect(page, ps, PROT_READ | PROT_EXEC) != 0) {
    munmap(page, ps);
    return nullptr;
  }
  *out_page_len = ps;
  return page;
#elif defined(__arm__)
  // Keep the gate stub in A32 mode (bit 0 == 0) so SandHook's Thumb-2 inline
  // patcher takes its alignment-independent MOVW/MOVT/BX path instead of its
  // broken ALIGN_FOR_LDR literal-load path at 4k+2 Thumb targets.
  const uint32_t words[7] = {
      0xE59FC014u,  // ldr r12, [pc, #20] -> +28
      0xE59CC000u,  // ldr r12, [r12, #0]
      0xF57FF05Bu,  // dmb ish
      0xE35C0000u,  // cmp r12, #0
      0x059FC004u,  // ldreq r12, [pc, #4] -> +28
      0x059CC004u,  // ldreq r12, [r12, #4]
      0xE12FFF1Cu,  // bx r12
  };
  const uint32_t ctrl_u32 =
      static_cast<uint32_t>(reinterpret_cast<uintptr_t>(ctrl));
  memcpy(page, words, sizeof(words));
  memcpy(static_cast<uint8_t*>(page) + 28, &ctrl_u32, sizeof(ctrl_u32));
  __builtin___clear_cache(static_cast<char*>(page),
                          static_cast<char*>(page) + 32);
  if (mprotect(page, ps, PROT_READ | PROT_EXEC) != 0) {
    munmap(page, ps);
    return nullptr;
  }
  *out_page_len = ps;
  return page;
#else
  munmap(page, ps);
  (void)ctrl;
  (void)out_page_len;
  return nullptr;
#endif
}

void releaseGateAllocationLocked(GateAllocation gate, bool can_recycle) {
  if (!gate.ctrl && !gate.stub) return;
  if (!can_recycle) return;
  if (gate.ctrl && gate.stub && gate.page_len > 0 &&
      g_free_gates.size() < kMaxCachedGates) {
    gate.ctrl->ready_repl.store(0, std::memory_order_relaxed);
    gate.ctrl->backup.store(0, std::memory_order_relaxed);
    g_free_gates.push_back(gate);
    return;
  }
  if (gate.stub && gate.page_len > 0) {
    munmap(reinterpret_cast<void*>(codeAddress(gate.stub)), gate.page_len);
  }
  delete gate.ctrl;
}

GateAllocation acquireGateAllocationLocked() {
  if (!g_free_gates.empty()) {
    GateAllocation reused = g_free_gates.back();
    g_free_gates.pop_back();
    reused.ctrl->ready_repl.store(0, std::memory_order_relaxed);
    reused.ctrl->backup.store(0, std::memory_order_relaxed);
    return reused;
  }
  GateAllocation fresh{};
  fresh.ctrl = new (std::nothrow) SandGateControl{};
  if (!fresh.ctrl) return fresh;
  fresh.stub = allocSandGateStub(fresh.ctrl, &fresh.page_len);
  if (!fresh.stub) {
    delete fresh.ctrl;
    fresh.ctrl = nullptr;
  }
  return fresh;
}

void reclaimUnloadedEntriesLocked(const std::vector<process::MapEntry>& maps,
                                  bool single_threaded) {
  for (auto it = g_hooked.begin(); it != g_hooked.end();) {
    dev_t live_dev = 0;
    uint64_t live_inode = 0;
    uint64_t live_off = 0;
    bool live_exec = false;
    const bool still_live =
        captureCodeIdentityInMaps(maps, it->first, &live_dev, &live_inode,
                                  &live_off, &live_exec) &&
        live_exec && live_dev == it->second.dev &&
        live_inode == it->second.inode && live_off == it->second.map_offset;
    if (!still_live) {
      releaseGateAllocationLocked(it->second.gate, single_threaded);
      it = g_hooked.erase(it);
    } else {
      ++it;
    }
  }
}

bool isSafeSandHookPrologue(void* target, uintptr_t code_addr) {
#if defined(__aarch64__)
  (void)target;
  if ((code_addr & 3u) != 0) return false;
  const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
  for (size_t i = 0; i < 4; ++i) {
    const uint32_t w = words[i];
    if (prologue::isArm64InsnTouchingGpr(w, 16u) ||
        prologue::isArm64InsnTouchingGpr(w, 17u)) {
      return false;
    }
    // Reject B.cond, ARMv8.8 BC.cond, and TBZ/TBNZ.
    if ((w & 0xFF000010u) == 0x54000000u || prologue::isArm64BcCond(w)) {
      return false;
    }
    if ((w & 0x7E000000u) == 0x36000000u) return false;
    // Reject PRFM literal and SIMD/FP literal LDR.
    if ((w & 0xFF000000u) == 0xD8000000u) return false;
    if ((w & 0x3F000000u) == 0x1C000000u) return false;
    if (prologue::isArm64EarlyTerminatorOrTrap(w)) return false;
  }
  return process::checkArm64RelocatedBtiSafety(code_addr, kArm64PatchBytes);
#elif defined(__arm__)
  const bool is_thumb = (reinterpret_cast<uintptr_t>(target) & 1u) != 0;
  if (!is_thumb) {
    if ((code_addr & 3u) != 0) return false;
    const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
    for (size_t i = 0; i < 2; ++i) {
      if (!prologue::isSafeArm32A32Insn(words[i])) return false;
    }
    return true;
  }
  if ((code_addr & 1u) != 0) return false;
  const size_t exec_bytes = process::queryExecutableSpan(code_addr, 32);
  const size_t buf_hw = exec_bytes / 2;
  const auto* hw = reinterpret_cast<const uint16_t*>(code_addr);
  return prologue::isSafeThumbPrologueHalfwords(hw, 5, buf_hw) &&
         !prologue::isThumbPrologueTouchingGpr(hw, 5, buf_hw, 12u);
#else
  (void)target;
  (void)code_addr;
  return true;
#endif
}

#if defined(__arm__) && (!defined(__ARM_ARCH) || __ARM_ARCH < 7)

bool hasThumb2() {
  FILE* file = fopen("/proc/cpuinfo", "re");
  if (!file) return false;

  char line[256];
  bool supported = false;
  while (fgets(line, sizeof(line), file)) {
    if (strncmp(line, "Features", 8) == 0 && strstr(line, "thumb2")) {
      supported = true;
      break;
    }
    if (strncmp(line, "CPU architecture", 16) != 0) continue;
    const char* value = strchr(line, ':');
    if (!value) continue;
    char* end = nullptr;
    const long architecture = strtol(value + 1, &end, 10);
    if (end == value + 1) continue;
    supported = architecture >= 7;
    break;
  }
  fclose(file);
  return supported;
}

#endif

struct WriteTargetContext {
  int orig_prot = 0;
};

bool writeSandHookTargetBytes(uintptr_t code_addr, const void* data, size_t len,
                              void* raw_ctx) {
  const auto* ctx = static_cast<const WriteTargetContext*>(raw_ctx);
  const int orig_prot = ctx ? ctx->orig_prot : (PROT_READ | PROT_EXEC);
  return process::writeCodeBytes(code_addr, data, len, orig_prot, false);
}

bool sandhookInit() {
  try {
#if defined(__arm__) && (!defined(__ARM_ARCH) || __ARM_ARCH < 7)
    static std::once_flag once;
    static bool supported = true;
    std::call_once(once, [] { supported = hasThumb2(); });
    if (!supported) {
      LOGE("sandhook: Thumb-2 is unavailable, so ARMv7 or newer is required");
      return false;
    }
#endif
    if (!process::probeAnonymousExecmem()) {
      LOGE("sandhook: anonymous executable memory is denied by SELinux");
      return false;
    }
    std::call_once(g_atfork_once, [] {
      pthread_atfork(sandAtforkPrepare, sandAtforkParent, sandAtforkChild);
    });
    znn_sandhook_install_backup_interceptor();
    return true;
  } catch (...) {
    LOGE("sandhook: init failed with an exception");
    return false;
  }
}

bool sandhookHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!sandhookInit()) return false;

#if defined(__arm__)
  if ((reinterpret_cast<uintptr_t>(target) & 1u) == 0) {
    LOGE("sandhook: ARM32 mode target %p is unsupported (Thumb-2 required)",
         target);
    return false;
  }
#elif defined(__aarch64__)
  if ((reinterpret_cast<uintptr_t>(target) & 3u) != 0) {
    LOGE("sandhook: unaligned ARM64 target %p", target);
    return false;
  }
#endif

  try {
    const uintptr_t code_addr = codeAddress(target);
    SandLock lk;
    int orig_prot = 0;
    bool exec = false;
    if (!process::findMemoryProtection(code_addr, kMinTargetBytes, &orig_prot,
                                       &exec) ||
        !exec) {
      LOGE("sandhook: target %p is not mapped executable", target);
      return false;
    }

    const auto maps = process::parseMaps("self");
    reclaimUnloadedEntriesLocked(maps, process::isSingleThreadedSelf());

    dev_t dev = 0;
    uint64_t inode = 0;
    uint64_t map_offset = 0;
    if (!captureCodeIdentityInMaps(maps, code_addr, &dev, &inode,
                                   &map_offset)) {
      return false;
    }

    const auto existing = g_hooked.find(code_addr);
    if (existing != g_hooked.end()) {
      LOGE("sandhook: inlineHook %p failed: already hooked", target);
      return false;
    }

    if (!isSafeSandHookPrologue(target, code_addr)) {
      LOGE("sandhook: prologue at %p uses unsupported encoding", target);
      return false;
    }

    (void)process::recordCodeEntryBti(code_addr);

    GateAllocation gate = acquireGateAllocationLocked();
    if (!gate.ctrl || !gate.stub) return false;

    uint8_t saved_prologue[kMinTargetBytes]{};
    memcpy(saved_prologue, reinterpret_cast<const void*>(code_addr),
           sizeof(saved_prologue));

    WriteTargetContext write_ctx{orig_prot};
    const uintptr_t thumb_bit =
        reinterpret_cast<uintptr_t>(target) & static_cast<uintptr_t>(1);
    void* trampoline = nullptr;
    try {
      trampoline = znn_sandhook_inline_hook_capturing_backup(
          target, gate.stub, &gate.ctrl->backup, thumb_bit,
          writeSandHookTargetBytes, &write_ctx);
    } catch (const std::exception& error) {
      LOGE("sandhook: inlineHook %p threw exception: %s", target, error.what());
      trampoline = nullptr;
    } catch (...) {
      LOGE("sandhook: inlineHook %p threw SandHook error exception", target);
      trampoline = nullptr;
    }
    if (!trampoline) {
      if (memcmp(reinterpret_cast<const void*>(code_addr), saved_prologue,
                 sizeof(saved_prologue)) != 0) {
        (void)process::writeCodeBytes(code_addr, saved_prologue,
                                      sizeof(saved_prologue), orig_prot, true);
      }
      releaseGateAllocationLocked(gate, true);
      LOGE("sandhook: inlineHook %p failed: SandHook rejected the target",
           target);
      return false;
    }
    gate.ctrl->backup.store(reinterpret_cast<uintptr_t>(trampoline),
                            std::memory_order_release);
    if (original) {
      __atomic_store_n(original, trampoline, __ATOMIC_RELEASE);
    }
    gate.ctrl->ready_repl.store(reinterpret_cast<uintptr_t>(replacement),
                                std::memory_order_release);

    g_hooked.emplace(code_addr, HookEntry{dev, inode, map_offset, gate});
    return true;
  } catch (...) {
    LOGE("sandhook: inlineHook %p failed with an exception", target);
    return false;
  }
}

bool sandhookUnhook(void* target) {
  LOGW("sandhook: inlineUnhook %p is not supported by SandHook", target);
  return false;
}

const InlineBackendVtable kSandHookVtable = {
    kBackendAbiVersion, kCapRequiresSingleThread, "sandhook", sandhookInit,
    sandhookHook,       sandhookUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kSandHookVtable;
}
