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

#include <hookzz.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <map>
#include <mutex>

#include "hook/backend.h"
#include "hook/prologue_checks.h"
#include "log.h"
#include "process/self.h"

namespace znn::hook::backend {
namespace {

#if !defined(__x86_64__)
constexpr size_t kMinTargetBytes = 16;
#endif
constexpr size_t kCheckSpan =
#if defined(__x86_64__)
    32;
#else
    kMinTargetBytes;
#endif

struct HookEntry {
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
};

std::once_flag g_init_once;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, HookEntry> g_hooked;

struct HookZzLock {
  HookZzLock() { pthread_mutex_lock(&g_mutex); }
  ~HookZzLock() { pthread_mutex_unlock(&g_mutex); }
};

void hookzzAtforkPrepare() { pthread_mutex_lock(&g_mutex); }
void hookzzAtforkParent() { pthread_mutex_unlock(&g_mutex); }
void hookzzAtforkChild() { pthread_mutex_unlock(&g_mutex); }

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

#if defined(__aarch64__)
bool isSafeArm64Prologue(uintptr_t code_addr) {
  const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
  for (size_t i = 0; i < 4; ++i) {
    const uint32_t w = words[i];
    // HookZz's ARM64 LiteralLdrBranch (`LDR X17, #8; BR X17`) clobbers X17.
    if (prologue::isArm64InsnTouchingGpr(w, 17u)) return false;
    // Reject ADR/ADRP, B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ, and literal LDR/PRFM.
    if ((w & 0x1F000000u) == 0x10000000u) return false;
    if ((w & 0x7C000000u) == 0x14000000u) return false;
    if ((w & 0xFE000000u) == 0x54000000u) return false;
    if ((w & 0x7E000000u) == 0x34000000u) return false;
    if ((w & 0x7E000000u) == 0x36000000u) return false;
    if ((w & 0x3B000000u) == 0x18000000u) return false;
    if (prologue::isArm64Trap(w)) return false;
    // Reject indirect jumps/returns (including PAC BRAA/BRAB/BRAAZ/BRABZ) in
    // the first 12 bytes before patch end.
    if (i < 3 && (prologue::isArm64EarlyTerminatorOrTrap(w) ||
                  (w & 0xFFFFFC1Fu) == 0xD63F0000u ||
                  (w & 0xFFFFFC1Fu) == 0xD61F0C1Fu)) {
      return false;
    }
  }
  return process::checkArm64RelocatedBtiSafety(code_addr, kMinTargetBytes);
}
#elif defined(__arm__)
bool isSafeArm32Prologue(uintptr_t code_addr) {
  const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
  return prologue::isSafeArm32A32Insn(words[0]) &&
         prologue::isSafeArm32A32Insn(words[1]);
}
#elif defined(__x86_64__)
size_t decodeSafeX8664Insn(const uint8_t* b, size_t max_len) {
  if (max_len > 15u) max_len = 15u;
  size_t p = 0;
  size_t legacy_prefixes = 0;
  bool operand_16 = false;
  bool has_rex_w = false;
  while (p < max_len) {
    const uint8_t pref = b[p];
    if (pref == 0x66) {
      operand_16 = true;
      ++legacy_prefixes;
      ++p;
    } else if (pref == 0x2E || pref == 0x3E || pref == 0x64 || pref == 0x65) {
      ++legacy_prefixes;
      ++p;
    } else if (pref == 0x26 || pref == 0x36 || pref == 0x67 || pref == 0xF0 ||
               pref == 0xF2 || pref == 0xF3) {
      // Reject unsupported segment/addr16/LOCK/REP/SSE prefixes and ENDBR64.
      return 0;
    } else {
      break;
    }
    // Upstream HookZz stores only a single legacy prefix byte; reject multiple
    // legacy prefixes (e.g. 0x66 combined with a segment prefix).
    if (legacy_prefixes > 1) return 0;
  }
  if (p < max_len && b[p] >= 0x40 && b[p] <= 0x4F) {
    has_rex_w = (b[p] & 0x08u) != 0;
    ++p;
  }
  if (p >= max_len) return 0;
  const uint8_t op = b[p++];
  // Reject opcode >= 0xE0 (LOOP/JRCXZ/IN/OUT/CALL/JMP/LOCK/HLT/etc.), RET, Jcc.
  if (op >= 0xE0 || (op >= 0x70 && op <= 0x7F) || op == 0xC2 || op == 0xC3 ||
      op == 0xCA || op == 0xCB || op == 0xCC) {
    return 0;
  }
  // Single-byte PUSH/POP reg (0x50..0x5F) or NOP (0x90).
  if ((op >= 0x50 && op <= 0x5F) || op == 0x90) {
    return p;
  }
  // MOV reg, imm (0xB8..0xBF with REX.W is imm64, else imm32/16; 0xB0..0xB7
  // imm8).
  if (op >= 0xB0 && op <= 0xB7) {
    return (p + 1 <= max_len) ? (p + 1) : 0;
  }
  if (op >= 0xB8 && op <= 0xBF) {
    // Upstream HookZz truncates REX.W MOV r64, imm64 to 4 bytes.
    if (has_rex_w) return 0;
    const size_t imm_len = operand_16 ? 2u : 4u;
    return (p + imm_len <= max_len) ? (p + imm_len) : 0;
  }

  size_t imm_len = 0;
  if (op == 0x0F) {
    // Upstream HookZz treats 0x0F as a plain prefix and hits _xInvalidOpHanlder
    // (len == 0 infinite loop) on 0F 1F multi-byte NOPs as well as 0F 8x / 1E.
    return 0;
  } else if (op == 0x80 || op == 0x83 || op == 0xC0 || op == 0x6A) {
    // Reject 0x82 (invalid in x86_64), 0xC6 (_xUnknownOpHanlder infinite loop),
    // and 0xC1 (mislabeled as ImmSz_16|ImmSz_32 upstream).
    if (op == 0x6A) return (p + 1 <= max_len) ? (p + 1) : 0;
    imm_len = 1;
  } else if (op == 0x81 || op == 0xC7 || op == 0x68) {
    // Upstream HookZz's x86 decoder ignores REX.W override over 0x66 on
    // ImmSz_16|ImmSz_32 opcodes and miscomputes `66 48 81/C7/68` length.
    if (operand_16 && has_rex_w) return 0;
    if (op == 0x68) {
      const size_t push_imm = operand_16 ? 2u : 4u;
      return (p + push_imm <= max_len) ? (p + push_imm) : 0;
    }
    imm_len = operand_16 ? 2u : 4u;
  } else if (op == 0x88 || op == 0x89 || op == 0x8A || op == 0x8B ||
             op == 0x8D || op == 0x31 || op == 0x33 || op == 0x29 ||
             op == 0x2B || op == 0x01 || op == 0x03 || op == 0x39 ||
             op == 0x3B || op == 0x85) {
    imm_len = 0;
  } else {
    return 0;
  }

  if (p >= max_len) return 0;
  const uint8_t modrm = b[p++];
  if (op == 0xC7 && ((modrm >> 3) & 7u) != 0u) return 0;
  const uint8_t mod = (modrm >> 6) & 3u;
  const uint8_t rm = modrm & 7u;
  if (op == 0x8D && mod == 3u) return 0;  // LEA reg, reg is #UD
  // Reject RIP-relative addressing [rip + disp32] (mod == 00 && rm == 101).
  if (mod == 0u && rm == 5u) return 0;
  if (mod != 3u && rm == 4u) {
    if (p >= max_len) return 0;
    const uint8_t sib = b[p++];
    const uint8_t base = sib & 7u;
    // Upstream _DecodeModRM omits disp32 for SIB mod == 0 && base == 5.
    if (mod == 0u && base == 5u) return 0;
  }
  if (mod == 1u) {
    imm_len += 1;
  } else if (mod == 2u) {
    imm_len += 4;
  }
  return (p + imm_len <= max_len) ? (p + imm_len) : 0;
}

bool isSafeX8664Prologue(uintptr_t code_addr) {
  const auto* bytes = reinterpret_cast<const uint8_t*>(code_addr);
  size_t off = 0;
  while (off < 14) {
    const size_t len = decodeSafeX8664Insn(bytes + off, 32 - off);
    if (len == 0) return false;
    off += len;
  }
  // HookZz x86_64 uses a 14B jump and its CodeSlice/origin_instructions buffer
  // overflows if the relocated prologue + 14B tail jump exceeds 32 bytes.
  return off >= 14 && off <= 18;
}
#endif

void restorePageProtection(uintptr_t addr, int prot, bool is_unhook,
                           bool release_writer) {
  if (!process::applyCodePageProtection(addr, kCheckSpan, prot, is_unhook,
                                        release_writer)) {
    LOGW("hookzz: cannot restore protection at %p",
         reinterpret_cast<void*>(addr));
  }
}

bool probeHookZzPermissions(uintptr_t code_addr, int orig_prot) {
  if (!process::probeAnonymousExecmem() || !process::probeAnonymousRwx()) {
    return false;
  }
  process::CodePageWriteGuard probe_guard(code_addr, kCheckSpan, orig_prot,
                                          true, true);
  if (!probe_guard.writable()) {
    return false;
  }
  if (!probe_guard.finish(true)) {
    LOGW("hookzz: cannot restore protection at %p",
         reinterpret_cast<void*>(code_addr));
  }
  return true;
}

bool hookzzInit() {
  if (!process::probeAnonymousExecmem() || !process::probeAnonymousRwx()) {
    LOGE("hookzz: anonymous RWX/execmem is denied by SELinux");
    return false;
  }
  std::call_once(g_init_once, [] {
    pthread_atfork(hookzzAtforkPrepare, hookzzAtforkParent, hookzzAtforkChild);
  });
  return true;
}

bool hookzzHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!hookzzInit()) return false;

#if defined(__arm__)
  if ((reinterpret_cast<uintptr_t>(target) & 3u) != 0) {
    LOGE("hookzz: Thumb or unaligned target %p is unsupported on ARM32",
         target);
    return false;
  }
#elif defined(__aarch64__)
  if ((reinterpret_cast<uintptr_t>(target) & 3u) != 0) {
    LOGE("hookzz: unaligned ARM64 target %p", target);
    return false;
  }
#endif

  const uintptr_t code_addr = canonicalAddr(target);
  if (!process::withinSinglePage(code_addr, kCheckSpan)) {
    LOGE("hookzz: target %p crosses a page boundary", target);
    return false;
  }

  HookZzLock lk;
  int orig_prot = 0;
  bool exec = false;
  if (!process::findMemoryProtection(code_addr, kCheckSpan, &orig_prot,
                                     &exec) ||
      !exec) {
    LOGE("hookzz: target %p is not mapped executable", target);
    return false;
  }

  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  if (!captureCodeIdentity(code_addr, &dev, &inode, &map_offset)) return false;

  const auto existing = g_hooked.find(code_addr);
  if (existing != g_hooked.end()) {
    if (existing->second.dev == dev && existing->second.inode == inode &&
        existing->second.map_offset == map_offset) {
      LOGE("hookzz: inlineHook %p failed: already hooked", target);
      return false;
    }
    g_hooked.erase(existing);
  }

#if defined(__aarch64__)
  if (!isSafeArm64Prologue(code_addr)) {
    LOGE("hookzz: ARM64 prologue at %p uses PC-relative/branch encoding",
         target);
    return false;
  }
#elif defined(__arm__)
  if (!isSafeArm32Prologue(code_addr)) {
    LOGE("hookzz: ARM32 prologue at %p uses PC-relative/branch encoding",
         target);
    return false;
  }
#elif defined(__x86_64__)
  if (!isSafeX8664Prologue(code_addr)) {
    LOGE("hookzz: x86_64 prologue at %p uses unsupported encoding", target);
    return false;
  }
#endif

  // HookZz ignores mprotect failures inside code-patch-tool-posix.cc and writes
  // directly with memcpy; pre-probe RWX permissions first to avoid SIGSEGV.
  if (!probeHookZzPermissions(code_addr, orig_prot)) {
    LOGE("hookzz: W^X policy forbids patching target %p", target);
    return false;
  }
  (void)process::recordCodeEntryBti(code_addr);

  uint8_t prologue_before[kCheckSpan]{};
  memcpy(prologue_before, reinterpret_cast<const void*>(code_addr),
         sizeof(prologue_before));

  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  void* local_orig = nullptr;
  void** orig_out = original ? original : &local_orig;
  const int status = ZzReplace(target, replacement, orig_out);
  void* const relocated = __atomic_load_n(orig_out, __ATOMIC_ACQUIRE);
  const bool target_patched =
      memcmp(prologue_before, reinterpret_cast<const void*>(code_addr),
             sizeof(prologue_before)) != 0;
  const bool ok =
      status == RS_SUCCESS && relocated != nullptr && target_patched;
  restorePageProtection(code_addr, orig_prot, !ok, false);
  if (!ok) {
    if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    LOGE("hookzz: inlineHook %p failed", target);
    return false;
  }

  g_hooked.emplace(code_addr, HookEntry{dev, inode, map_offset});
  return true;
}

bool hookzzUnhook(void* target) {
  LOGW("hookzz: inlineUnhook %p is not supported by HookZz", target);
  return false;
}

const InlineBackendVtable kHookZzVtable = {
    kBackendAbiVersion, kCapRequiresSingleThread,
    "hookzz",           hookzzInit,
    hookzzHook,         hookzzUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kHookZzVtable;
}
