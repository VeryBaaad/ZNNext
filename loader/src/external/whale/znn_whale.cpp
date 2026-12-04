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

#include "znn_whale.h"

#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <new>

#include "hook/prologue_checks.h"
#include "process/self.h"

#if defined(__aarch64__)
#include "dbi/arm64/inline_hook_arm64.h"
#elif defined(__arm__)
#include "dbi/arm/inline_hook_arm.h"
#elif defined(__i386__)
#include "dbi/x86/inline_hook_x86.h"
#elif defined(__x86_64__)
#include "dbi/x86_64/inline_hook_x86_64.h"
#endif

#if defined(__aarch64__) || defined(__arm__) || defined(__i386__) || \
    defined(__x86_64__)

namespace {

constexpr size_t kMaxPrologueBytes = 32;

#if defined(__aarch64__)
constexpr int kClearBti = 0x10;
using WhaleInlineHook = whale::arm64::Arm64InlineHook;
#elif defined(__arm__)
using WhaleInlineHook = whale::arm::ArmInlineHook;
#elif defined(__i386__)
using WhaleInlineHook = whale::x86::X86InlineHook;
#else
using WhaleInlineHook = whale::x86_64::X86_64InlineHook;
#endif

uintptr_t stripThumbBit(uintptr_t addr) {
#if defined(__arm__)
  return addr & ~static_cast<uintptr_t>(1);
#else
  return addr;
#endif
}

bool isSafeWhalePrologue(void* target, uintptr_t code_addr, int orig_prot) {
  if ((orig_prot & PROT_READ) == 0) return false;
#if defined(__aarch64__)
  (void)target;
  if ((code_addr & 3u) != 0) return false;
  const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
  const long raw_ps = sysconf(_SC_PAGESIZE);
  const uintptr_t ps = (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
                           ? static_cast<uintptr_t>(raw_ps)
                           : 4096u;
  const uintptr_t patch_first_page = code_addr & ~(ps - 1);
  const uintptr_t patch_last_page = (code_addr + 20u - 1u) & ~(ps - 1);
  const bool bti_active = (orig_prot & kClearBti) != 0;
  // Screen 5 words (20 bytes) to cover TBI/MTE/52-bit VA Mov+Br patches.
  for (size_t i = 0; i < 5; ++i) {
    const uint32_t w = words[i];
    if (znn::hook::prologue::isArm64InsnTouchingGpr(w, 17u)) return false;
    if (znn::hook::prologue::isArm64Trap(w)) return false;
    // Upstream Whale ARM64 truncates ADR/ADRP offsets to 12 bits, copies
    // backward/intra-window LDR literal verbatim, and lacks SIMD/PRFM literal.
    if ((w & 0x1F000000u) == 0x10000000u) return false;  // ADR / ADRP
    if ((w & 0x3B000000u) == 0x18000000u) {
      // Reject SIMD/FP/LDRSW/PRFM literal and 32-bit Wt LDR literal (debug
      // VIXL_ASSERT); for 64-bit Xt LDR literal reject negative/intra-window.
      if ((w & 0xFF000000u) != 0x58000000u) return false;
      int32_t imm19 = static_cast<int32_t>((w >> 5) & 0x7FFFFu);
      imm19 = (imm19 << 13) >> 13;
      if (imm19 < 0 || static_cast<intptr_t>(i) + imm19 < 5) return false;
    }
    // Reject ARMv8.8 FEAT_HBC BC.cond (upstream DecodeA64 misses bit 4 == 1).
    if ((w & 0xFF000010u) == 0x54000010u) return false;
    // Reject B.cond / CBZ / CBNZ / TBZ / TBNZ / B / BL with negative or
    // intra-window offset.
    if ((w & 0xFE000000u) == 0x54000000u || (w & 0x7E000000u) == 0x34000000u) {
      if ((w & (1u << 23)) != 0 || ((w >> 5) & 0x7FFFFu) < 5u) return false;
    }
    if ((w & 0x7E000000u) == 0x36000000u) {
      if ((w & (1u << 18)) != 0 || ((w >> 5) & 0x3FFFu) < 5u) return false;
    }
    if ((w & 0xFC000000u) == 0x94000000u) {
      return false;
    }
    if ((w & 0x7C000000u) == 0x14000000u) {
      if ((w & (1u << 25)) != 0 || (w & 0x03FFFFFFu) < 5u) return false;
    }
    uintptr_t branch_target = 0;
    if (znn::hook::prologue::decodeArm64PcBranchTarget(code_addr + i * 4u, w,
                                                       &branch_target)) {
      const uintptr_t dst_page = branch_target & ~(ps - 1);
      if (dst_page < patch_first_page || dst_page > patch_last_page) {
        int dst_prot = 0;
        bool dst_exec = false;
        const bool dst_ok = znn::process::findMemoryProtection(
                                branch_target, 4, &dst_prot, &dst_exec) &&
                            dst_exec && (dst_prot & PROT_READ) != 0;
        if (bti_active || (dst_ok && (dst_prot & kClearBti) != 0)) {
          if (!dst_ok) return false;
          uint32_t dst_w = 0;
          memcpy(&dst_w, reinterpret_cast<const void*>(branch_target),
                 sizeof(dst_w));
          if (!znn::hook::prologue::isArm64BtiCallLandingPad(dst_w)) {
            return false;
          }
        }
      }
    }
    // Reject early RET/RETAA/RETAB, unconditional B, BR/BRAA*/BRAB*, or
    // UDF/BRK/HLT before word 4.
    if (i < 4 && znn::hook::prologue::isArm64EarlyTerminatorOrTrap(w)) {
      return false;
    }
  }
  if (!znn::process::checkArm64RelocatedBtiSafety(code_addr, 20u)) {
    return false;
  }
  for (size_t cand_bytes : {8u, 12u, 16u}) {
    if (((code_addr + cand_bytes) & ~(ps - 1)) != patch_first_page &&
        !znn::process::checkArm64RelocatedBtiSafety(code_addr, cand_bytes)) {
      return false;
    }
  }
  return true;
#elif defined(__arm__)
  (void)orig_prot;
  const bool is_thumb = (reinterpret_cast<uintptr_t>(target) & 1u) != 0;
  if (!is_thumb) {
    if ((code_addr & 3u) != 0) return false;
    const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
    for (size_t i = 0; i < 2; ++i) {
      if (!znn::hook::prologue::isSafeArm32A32Insn(words[i])) return false;
    }
    return true;
  }
  if ((code_addr & 1u) != 0) return false;
  const size_t exec_bytes = znn::process::queryExecutableSpan(code_addr, 32);
  const auto* hw = reinterpret_cast<const uint16_t*>(code_addr);
  const size_t avail_hw = exec_bytes / 2;
  if (!znn::hook::prologue::isSafeThumbPrologueHalfwords(hw, 6, avail_hw)) {
    return false;
  }
  size_t idx = 0;
  while (idx < 6 && idx < avail_hw) {
    const uint16_t h0 = hw[idx];
    const bool is32 = (h0 & 0xF800u) == 0xE800u || (h0 & 0xF800u) == 0xF000u ||
                      (h0 & 0xF800u) == 0xF800u;
    if (is32) {
      if (idx + 1 >= avail_hw) return false;
      const uint32_t insn32 = (static_cast<uint32_t>(h0) << 16) |
                              static_cast<uint32_t>(hw[idx + 1]);
      // Upstream DecodeThumb32 masks out Rn in kTHUMB_LDRSBL32 and misrewrites
      // non-PC-relative LDRSB.W Rt, [Rn, Rm, LSL #imm2].
      if ((insn32 & 0xFFF00FC0u) == 0xF9100000u) return false;
      idx += 2;
    } else {
      idx += 1;
    }
  }
  return true;
#else
  (void)target;
  (void)code_addr;
  (void)orig_prot;
  return true;
#endif
}

}  // namespace

struct znn_whale_hook {
  whale::InlineHook* impl;
  uintptr_t code_addr;
  int orig_prot;
  size_t patched_size;
  uint8_t saved_prologue[kMaxPrologueBytes];
};

#endif

extern "C" znn_whale_hook_t* znn_whale_hook_create(void* target,
                                                   void* replacement,
                                                   int orig_prot,
                                                   void** trampoline) {
#if defined(__aarch64__) || defined(__arm__) || defined(__i386__) || \
    defined(__x86_64__)
  if (!target || !replacement) return nullptr;
  const uintptr_t code_addr =
      stripThumbBit(reinterpret_cast<uintptr_t>(target));
  if (!isSafeWhalePrologue(target, code_addr, orig_prot)) return nullptr;
  if (!znn::process::probeAnonymousExecmem()) return nullptr;

  void* const prior_orig =
      trampoline ? __atomic_load_n(trampoline, __ATOMIC_ACQUIRE) : nullptr;
  void* local_trampoline = nullptr;
  void** out_slot = trampoline ? trampoline : &local_trampoline;

  auto* holder = new (std::nothrow) znn_whale_hook{};
  if (!holder) return nullptr;

  holder->code_addr = code_addr;
  holder->orig_prot = orig_prot;

  memcpy(holder->saved_prologue,
         reinterpret_cast<const void*>(holder->code_addr), kMaxPrologueBytes);

  auto* impl = new (std::nothrow)
      WhaleInlineHook(reinterpret_cast<intptr_t>(target),
                      reinterpret_cast<intptr_t>(replacement),
                      reinterpret_cast<intptr_t*>(out_slot));
  if (!impl) {
    delete holder;
    return nullptr;
  }

  impl->StartHook();

  void* const built_trampoline = __atomic_load_n(out_slot, __ATOMIC_ACQUIRE);
  const uintptr_t tramp_code =
      stripThumbBit(reinterpret_cast<uintptr_t>(built_trampoline));
  const bool valid_trampoline =
      built_trampoline != nullptr && built_trampoline != MAP_FAILED &&
      reinterpret_cast<void*>(tramp_code) != MAP_FAILED &&
      built_trampoline != prior_orig;

  if (!valid_trampoline) {
    size_t fail_diff_end = 0;
    const auto* cur = reinterpret_cast<const uint8_t*>(holder->code_addr);
    for (size_t i = 0; i < kMaxPrologueBytes; ++i) {
      if (cur[i] != holder->saved_prologue[i]) fail_diff_end = i + 1;
    }
    if (fail_diff_end > 0) {
      (void)znn::process::writeCodeBytes(holder->code_addr,
                                         holder->saved_prologue, fail_diff_end,
                                         orig_prot, true);
    }
    if (trampoline) __atomic_store_n(trampoline, prior_orig, __ATOMIC_RELEASE);
    delete impl;
    delete holder;
    return nullptr;
  }

  const long page_size = sysconf(_SC_PAGESIZE);
  const size_t max_flush =
      page_size > 0 ? static_cast<size_t>(page_size) : 4096;
  const size_t tramp_exec_span =
      znn::process::queryExecutableSpan(tramp_code, max_flush);
  const size_t flush_len = tramp_exec_span > 0 ? tramp_exec_span : 64;
  __builtin___clear_cache(reinterpret_cast<char*>(tramp_code),
                          reinterpret_cast<char*>(tramp_code) + flush_len);
  __builtin___clear_cache(
      reinterpret_cast<char*>(holder->code_addr),
      reinterpret_cast<char*>(holder->code_addr) + kMaxPrologueBytes);

  size_t diff_end = 0;
  const auto* current = reinterpret_cast<const uint8_t*>(holder->code_addr);
  for (size_t i = 0; i < kMaxPrologueBytes; ++i) {
    if (current[i] != holder->saved_prologue[i]) diff_end = i + 1;
  }
  if (diff_end == 0) {
    if (tramp_code != 0) {
      const uintptr_t page_mask = static_cast<uintptr_t>(max_flush) - 1;
      if ((tramp_code & page_mask) == 0) {
        munmap(reinterpret_cast<void*>(tramp_code), max_flush);
      }
    }
    if (trampoline) __atomic_store_n(trampoline, prior_orig, __ATOMIC_RELEASE);
    delete impl;
    delete holder;
    return nullptr;
  }

  holder->patched_size = diff_end;
  holder->impl = impl;
  return holder;
#else
  (void)target;
  (void)replacement;
  (void)orig_prot;
  (void)trampoline;
  return nullptr;
#endif
}

extern "C" int znn_whale_hook_unhook(znn_whale_hook_t* hook) {
#if defined(__aarch64__) || defined(__arm__) || defined(__i386__) || \
    defined(__x86_64__)
  if (!hook || hook->patched_size == 0) return 0;
  if (!znn::process::writeCodeBytes(hook->code_addr, hook->saved_prologue,
                                    hook->patched_size, hook->orig_prot,
                                    true)) {
    return 0;
  }
  // Keep Whale's trampoline page mapped so in-flight callers cannot UAF.
  delete hook->impl;
  hook->impl = nullptr;
  delete hook;
  return 1;
#else
  (void)hook;
  return 0;
#endif
}

extern "C" void znn_whale_hook_retire_unloaded(znn_whale_hook_t* hook) {
#if defined(__aarch64__) || defined(__arm__) || defined(__i386__) || \
    defined(__x86_64__)
  if (!hook) return;
  delete hook->impl;
  hook->impl = nullptr;
  delete hook;
#else
  (void)hook;
#endif
}
