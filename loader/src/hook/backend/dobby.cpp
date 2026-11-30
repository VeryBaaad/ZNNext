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
#include <dobby.h>
#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>

#include "hook/backend.h"
#include "hook/prologue_checks.h"
#include "log.h"
#include "process/self.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif

extern "C" void* __real_mmap(void* addr, size_t len, int prot, int flags,
                             int fd, off_t offset);
extern "C" int __real_mprotect(void* addr, size_t len, int prot);

extern "C" void* __wrap_mmap(void* addr, size_t len, int prot, int flags,
                             int fd, off_t offset) {
  if (addr != nullptr && (flags & MAP_FIXED) != 0 &&
      (flags & MAP_ANONYMOUS) != 0) {
    const int safe_flags = (flags & ~MAP_FIXED) | MAP_FIXED_NOREPLACE;
    void* mapped = __real_mmap(addr, len, prot, safe_flags, fd, offset);
    if (mapped != MAP_FAILED) {
      if (mapped == addr) return mapped;
      munmap(mapped, len);
      errno = EEXIST;
      return MAP_FAILED;
    }
    if (errno != EINVAL && errno != EOPNOTSUPP) {
      return MAP_FAILED;
    }
    void* hinted = __real_mmap(addr, len, prot, flags & ~MAP_FIXED, fd, offset);
    if (hinted == MAP_FAILED) return MAP_FAILED;
    if (hinted == addr) return hinted;
    munmap(hinted, len);
    errno = EEXIST;
    return MAP_FAILED;
  }
  return __real_mmap(addr, len, prot, flags, fd, offset);
}

namespace {

struct DobbyPatchContext {
  bool active = false;
  bool in_code_patch = false;
  uintptr_t target_addr = 0;
  uintptr_t target_page_begin = 0;
  uintptr_t target_page_end = 0;
  int orig_prot = PROT_READ | PROT_EXEC;
  bool is_unhook = false;
  bool target_write_failed = false;
  bool intercepted_target_mprotect = false;
};

thread_local DobbyPatchContext t_patch_ctx{};

}  // namespace

extern "C" int __wrap_mprotect(void* addr, size_t len, int prot) {
  if (t_patch_ctx.active && !t_patch_ctx.in_code_patch && addr != nullptr &&
      len > 0 && t_patch_ctx.target_page_end > t_patch_ctx.target_page_begin) {
    const uintptr_t req_start = reinterpret_cast<uintptr_t>(addr);
    uintptr_t req_end = 0;
    if (!__builtin_add_overflow(req_start, len, &req_end) &&
        req_start < t_patch_ctx.target_page_end &&
        t_patch_ctx.target_page_begin < req_end) {
      t_patch_ctx.intercepted_target_mprotect = true;
      // Block Dobby's unconditional Android entry downgrade to bare RX,
      // preserving orig_prot (RWX JIT pages and ARM64 PROT_BTI) for
      // HostServices to manage atomically.
      if (prot == (PROT_READ | PROT_EXEC) &&
          (t_patch_ctx.orig_prot & PROT_READ) != 0 &&
          (t_patch_ctx.orig_prot & PROT_EXEC) != 0) {
        return 0;
      }
      int adjusted_prot = prot;
      if ((t_patch_ctx.orig_prot & PROT_WRITE) != 0) {
        adjusted_prot |= PROT_WRITE;
      }
#if defined(__aarch64__)
      if ((adjusted_prot & PROT_WRITE) == 0 &&
          (adjusted_prot & PROT_EXEC) != 0 &&
          (t_patch_ctx.orig_prot & PROT_BTI) != 0) {
        adjusted_prot |= PROT_BTI;
      }
#endif
      return __real_mprotect(addr, len, adjusted_prot);
    }
  }
  return __real_mprotect(addr, len, prot);
}

extern "C" MemoryOperationError DobbyCodePatch(void* address, uint8_t* buffer,
                                               uint32_t buffer_size) {
  if (!address || !buffer || buffer_size == 0) {
    if (t_patch_ctx.active) t_patch_ctx.target_write_failed = true;
    return kMemoryOperationError;
  }
  struct InPatchGuard {
    bool prev;
    InPatchGuard() : prev(t_patch_ctx.in_code_patch) {
      t_patch_ctx.in_code_patch = true;
    }
    ~InPatchGuard() { t_patch_ctx.in_code_patch = prev; }
  } in_patch_guard;
  const uintptr_t addr = reinterpret_cast<uintptr_t>(address);
  const bool is_target = t_patch_ctx.active && addr == t_patch_ctx.target_addr;
  int orig_prot = is_target ? t_patch_ctx.orig_prot : (PROT_READ | PROT_EXEC);
  if (!is_target) {
    int queried_prot = 0;
    bool exec = false;
    if (znn::process::findMemoryProtection(addr, buffer_size, &queried_prot,
                                           &exec) &&
        exec) {
      orig_prot = queried_prot;
    }
  }
  const bool is_unhook = is_target && t_patch_ctx.is_unhook;
  __atomic_thread_fence(__ATOMIC_RELEASE);
  if (!znn::process::writeCodeBytes(addr, buffer, buffer_size, orig_prot,
                                    is_unhook)) {
    if (is_target) t_patch_ctx.target_write_failed = true;
    return kMemoryOperationError;
  }
  return kMemoryOperationSuccess;
}

namespace znn::hook::backend {
namespace {

constexpr size_t kPatchSpanBytes = 32;

struct CodeIdentity {
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  uintptr_t dli_fbase = 0;
};

struct HookEntry {
  int orig_prot = 0;
  CodeIdentity identity{};
  size_t patched_span = 4;
  uint8_t saved_prologue[kPatchSpanBytes] = {};
};

std::once_flag g_init_once;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::map<uintptr_t, HookEntry> g_hooked;
std::set<uintptr_t> g_unmapped_retired;

struct DobbyLock {
  DobbyLock() { pthread_mutex_lock(&g_mutex); }
  ~DobbyLock() { pthread_mutex_unlock(&g_mutex); }
};

void dobbyAtforkPrepare() { pthread_mutex_lock(&g_mutex); }
void dobbyAtforkParent() { pthread_mutex_unlock(&g_mutex); }
void dobbyAtforkChild() { pthread_mutex_unlock(&g_mutex); }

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

#if defined(__x86_64__)
bool canAllocateNearStubX64(uintptr_t code_addr) {
  constexpr uintptr_t kNearRange = 0x80000000ULL;
  if (code_addr > UINTPTR_MAX - 6u) return false;
  const uintptr_t jmp_next = code_addr + 6u;
  // NearMemoryAllocator computes `pos - search_range` in unsigned uintptr_t;
  // reject low-2GB addresses before unsigned wraparound can occur.
  if (jmp_next < kNearRange) return false;

  const long raw_ps = sysconf(_SC_PAGESIZE);
  const uintptr_t ps = (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
                           ? static_cast<uintptr_t>(raw_ps)
                           : 4096u;
  const uintptr_t min_addr = std::max<uintptr_t>(ps, jmp_next - kNearRange);
  const uintptr_t max_addr = (jmp_next <= UINTPTR_MAX - kNearRange)
                                 ? (jmp_next + kNearRange)
                                 : (UINTPTR_MAX & ~(ps - 1u));
  const auto maps = process::parseMaps("self");
  if (maps.empty()) return false;

  auto tryProbePage = [&](uintptr_t gap_begin, uintptr_t gap_end) -> bool {
    const uintptr_t lo = (std::max(gap_begin, min_addr) + ps - 1u) & ~(ps - 1u);
    const uintptr_t hi = std::min(gap_end, max_addr) & ~(ps - 1u);
    if (hi <= lo || hi - lo < ps) return false;
    void* p =
        __wrap_mmap(reinterpret_cast<void*>(lo), ps, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (p == MAP_FAILED) return false;
    munmap(p, ps);
    return true;
  };

  for (size_t i = 0; i + 1 < maps.size(); ++i) {
    if (maps[i].end < maps[i + 1].start &&
        tryProbePage(maps[i].end, maps[i + 1].start)) {
      return true;
    }
  }
  return tryProbePage(maps.back().end, max_addr);
}

bool decodeSafeDobbyX64Insn(const uint8_t* code, size_t max_len,
                            size_t* out_len) {
  if (prologue::decodeSafeX8664Insn(code, max_len, out_len)) {
    return true;
  }
  // Also allow non-RIP-relative 2-byte NOP (0F 1F /0) and MOVZX/MOVSX/IMUL
  // (0F AF/B6/B7/BE/BF) within the 15-byte architectural instruction limit.
  if (max_len > 15u) max_len = 15u;
  size_t p = 0;
  bool has_lock = false;
  bool has_f2 = false;
  bool has_f3 = false;
  while (p < max_len) {
    const uint8_t pref = code[p];
    if (pref == 0x66u || pref == 0x67u || pref == 0x2Eu || pref == 0x3Eu ||
        pref == 0x26u || pref == 0x36u || pref == 0x64u || pref == 0x65u) {
      ++p;
      continue;
    }
    if (pref == 0xF0u) {
      has_lock = true;
      ++p;
      continue;
    }
    if (pref == 0xF2u) {
      has_f2 = true;
      ++p;
      continue;
    }
    if (pref == 0xF3u) {
      has_f3 = true;
      ++p;
      continue;
    }
    break;
  }
  if (has_lock || has_f2 || has_f3) return false;
  if (p < max_len && code[p] >= 0x40u && code[p] <= 0x4Fu) ++p;
  if (p + 2u >= max_len || code[p] != 0x0Fu) return false;
  const uint8_t op2 = code[p + 1u];
  if (op2 != 0x1Fu && op2 != 0xAFu && op2 != 0xB6u && op2 != 0xB7u &&
      op2 != 0xBEu && op2 != 0xBFu) {
    return false;
  }
  p += 2u;
  const uint8_t modrm = code[p++];
  if (op2 == 0x1Fu && ((modrm >> 3) & 7u) != 0u) return false;
  const uint8_t mod = static_cast<uint8_t>((modrm >> 6) & 3u);
  const uint8_t rm = static_cast<uint8_t>(modrm & 7u);
  if (mod == 0u && rm == 5u) return false;  // Reject RIP-relative
  if (mod != 3u && rm == 4u) {
    if (p >= max_len) return false;
    const uint8_t sib = code[p++];
    if (mod == 0u && (sib & 7u) == 5u) p += 4u;
  }
  if (mod == 1u) {
    p += 1u;
  } else if (mod == 2u) {
    p += 4u;
  }
  if (p > max_len) return false;
  *out_len = p;
  return true;
}
#elif defined(__i386__)
bool decodeSafeDobbyI386Insn(const uint8_t* code, size_t max_len,
                             size_t* out_len) {
  if (max_len > 15u) max_len = 15u;
  // Exact 4-byte ENDBR32 (F3 0F 1E FB)
  if (max_len >= 4u && code[0] == 0xF3u && code[1] == 0x0Fu &&
      code[2] == 0x1Eu && code[3] == 0xFBu) {
    *out_len = 4u;
    return true;
  }

  size_t pos = 0;
  bool operand_16 = false;
  bool addr_16 = false;
  bool has_lock = false;
  bool has_rep = false;
  while (pos < max_len) {
    const uint8_t b = code[pos];
    if (b == 0x66u) {
      operand_16 = true;
      ++pos;
      continue;
    }
    if (b == 0x67u) {
      addr_16 = true;
      ++pos;
      continue;
    }
    if (b == 0xF0u) {
      has_lock = true;
      ++pos;
      continue;
    }
    if (b == 0xF2u || b == 0xF3u) {
      has_rep = true;
      ++pos;
      continue;
    }
    if (b == 0x2Eu || b == 0x3Eu || b == 0x26u || b == 0x36u || b == 0x64u ||
        b == 0x65u) {
      ++pos;
      continue;
    }
    break;
  }
  if (addr_16 || pos >= max_len) return false;

  const uint8_t op = code[pos++];
  // Reject 0x40..0x4F (INC/DEC reg in IA32): upstream InstructionRelocationX86
  // passes mode=64 to GenRelocateSingleX86Insn, misdecoding 0x40..0x4F as REX.
  if (op >= 0x40u && op <= 0x4Fu) return false;
  // Reject RET/RETF (C2,C3,CA,CB), INT3/INT/INTO/IRET (CC..CF), CALL/JMP/Jcc/
  // LOOP (E8,E9,EB,70..7F,E0..E3), including `CALL rel32; POP reg` and
  // `__x86.get_pc_thunk.*` PIC thunks.
  if ((op >= 0x70u && op <= 0x7Fu) || (op >= 0xE0u && op <= 0xE3u) ||
      op == 0xC2u || op == 0xC3u || op == 0xCAu || op == 0xCBu || op == 0xCCu ||
      op == 0xCDu || op == 0xCEu || op == 0xCFu || op == 0xE8u || op == 0xE9u ||
      op == 0xEBu) {
    return false;
  }

  if (op == 0x0Fu) {
    if (has_lock || has_rep || pos >= max_len) return false;
    const uint8_t op2 = code[pos++];
    // Reject UD2 (0F 0B) and near Jcc (0F 80..8F).
    if (op2 == 0x0Bu || (op2 >= 0x80u && op2 <= 0x8Fu)) return false;
    if (op2 != 0x1Fu && op2 != 0xAFu && op2 != 0xB6u && op2 != 0xB7u &&
        op2 != 0xBEu && op2 != 0xBFu) {
      return false;
    }
    if (pos >= max_len) return false;
    const uint8_t modrm = code[pos++];
    if (op2 == 0x1Fu && ((modrm >> 3) & 7u) != 0u) return false;
    const uint8_t mod = static_cast<uint8_t>((modrm >> 6) & 3u);
    const uint8_t rm = static_cast<uint8_t>(modrm & 7u);
    // Reject mod==0 && rm==5 ([disp32]): Dobby's mode=64 bug treats it as RIP!
    if (mod == 0u && rm == 5u) return false;
    if (mod != 3u && rm == 4u) {
      if (pos >= max_len) return false;
      const uint8_t sib = code[pos++];
      if (mod == 0u && (sib & 7u) == 5u) pos += 4u;
    }
    if (mod == 1u) {
      pos += 1u;
    } else if (mod == 2u) {
      pos += 4u;
    }
    if (pos > max_len) return false;
    *out_len = pos;
    return true;
  }

  if (has_rep && !(op == 0x90u && code[0] == 0xF3u && pos == 2u)) {
    return false;
  }
  if (op == 0x90u || (op >= 0x50u && op <= 0x5Fu)) {
    if (has_lock) return false;
    *out_len = pos;
    return true;
  }
  if (op == 0x6Au) {
    if (has_lock || pos + 1u > max_len) return false;
    *out_len = pos + 1u;
    return true;
  }
  if (op == 0x68u) {
    const size_t imm_len = operand_16 ? 2u : 4u;
    if (has_lock || pos + imm_len > max_len) return false;
    *out_len = pos + imm_len;
    return true;
  }
  if (op >= 0xB0u && op <= 0xB7u) {
    if (has_lock || pos + 1u > max_len) return false;
    *out_len = pos + 1u;
    return true;
  }
  if (op >= 0xB8u && op <= 0xBFu) {
    const size_t imm_len = operand_16 ? 2u : 4u;
    if (has_lock || pos + imm_len > max_len) return false;
    *out_len = pos + imm_len;
    return true;
  }

  auto decodeModRm = [&](size_t imm_size, bool lock_allowed) -> bool {
    if (pos >= max_len) return false;
    const uint8_t modrm = code[pos++];
    const uint8_t mod = static_cast<uint8_t>((modrm >> 6) & 3u);
    const uint8_t reg_op = static_cast<uint8_t>((modrm >> 3) & 7u);
    const uint8_t rm = static_cast<uint8_t>(modrm & 7u);
    if (op == 0x8Du && mod == 3u) return false;
    if (has_lock) {
      if (!lock_allowed || mod == 3u) return false;
      if ((op == 0x80u || op == 0x81u || op == 0x83u) && reg_op == 7u) {
        return false;
      }
    }
    if (mod == 0u && rm == 5u) return false;
    if (mod != 3u && rm == 4u) {
      if (pos >= max_len) return false;
      const uint8_t sib = code[pos++];
      if (mod == 0u && (sib & 7u) == 5u) pos += 4u;
    }
    if (mod == 1u) {
      pos += 1u;
    } else if (mod == 2u) {
      pos += 4u;
    }
    pos += imm_size;
    if (pos > max_len) return false;
    *out_len = pos;
    return true;
  };

  if (op == 0x01u || op == 0x09u || op == 0x21u || op == 0x29u || op == 0x31u) {
    return decodeModRm(0u, true);
  }
  if (op == 0x88u || op == 0x89u || op == 0x8Au || op == 0x8Bu || op == 0x8Du ||
      op == 0x03u || op == 0x0Bu || op == 0x23u || op == 0x2Bu || op == 0x33u ||
      op == 0x39u || op == 0x3Bu || op == 0x84u || op == 0x85u) {
    return decodeModRm(0u, false);
  }
  if (op == 0x80u || op == 0x83u) {
    return decodeModRm(1u, true);
  }
  if (op == 0xC0u || op == 0xC1u) {
    return decodeModRm(1u, false);
  }
  if (op == 0xC6u) {
    if (pos >= max_len || ((code[pos] >> 3) & 7u) != 0u) return false;
    return decodeModRm(1u, false);
  }
  if (op == 0x81u) {
    return decodeModRm(operand_16 ? 2u : 4u, true);
  }
  if (op == 0xC7u) {
    if (pos >= max_len || ((code[pos] >> 3) & 7u) != 0u) return false;
    return decodeModRm(operand_16 ? 2u : 4u, false);
  }
  return false;
}
#endif

bool isSafeDobbyPrologue(void* target, uintptr_t code_addr) {
#if defined(__aarch64__)
  (void)target;
  if ((code_addr & 3u) != 0) return false;
  const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
  for (size_t i = 0; i < 4; ++i) {
    const uint32_t w = words[i];
    // Dobby's ARM64 branch/trampoline and TurboAssembler relocator clobber X17
    // (TMP_REG_0) and X16; reject prologues touching either scratch GPR.
    if (prologue::isArm64InsnTouchingGpr(w, 16u) ||
        prologue::isArm64InsnTouchingGpr(w, 17u)) {
      return false;
    }
    // Upstream Dobby ARM64 only relocates 32/64-bit GPR LDR literal; reject
    // SIMD/FP literal LDR (V=1), LDRSW literal, and PRFM literal.
    if ((w & 0x3B000000u) == 0x18000000u && (w & 0xBF000000u) != 0x18000000u) {
      return false;
    }
    if (prologue::isArm64Trap(w) || prologue::isArm64BcCond(w)) {
      return false;
    }
    if (i < 3 && prologue::isArm64EarlyTerminatorOrTrap(w)) {
      return false;
    }
    // Upstream InstructionRelocationARM64 has intra-window label binding
    // compiled out (#if 0); reject PC-relative branches landing inside [0, 16).
    uintptr_t dst = 0;
    if (prologue::decodeArm64PcBranchTarget(code_addr + i * 4u, w, &dst) &&
        dst >= code_addr && dst < code_addr + 16u) {
      return false;
    }
  }
  // Check both 12-byte (ADRP+ADD+BR) and 16-byte (LDR+BR+.quad) patch spans.
  return process::checkArm64RelocatedBtiSafety(code_addr, 12u) &&
         process::checkArm64RelocatedBtiSafety(code_addr, 16u);
#elif defined(__arm__)
  const bool is_thumb = (reinterpret_cast<uintptr_t>(target) & 1u) != 0;
  if (!is_thumb) {
    if ((code_addr & 3u) != 0) return false;
    const auto* words = reinterpret_cast<const uint32_t*>(code_addr);
    return prologue::isSafeArm32A32Insn(words[0]) &&
           prologue::isSafeArm32A32Insn(words[1]);
  }
  if ((code_addr & 1u) != 0) return false;
  const auto* hw = reinterpret_cast<const uint16_t*>(code_addr);
  constexpr size_t kBufHw = kPatchSpanBytes / sizeof(uint16_t);
  return prologue::isSafeThumbPrologueHalfwords(hw, 6u, kBufHw);
#elif defined(__x86_64__)
  (void)target;
  if (!canAllocateNearStubX64(code_addr)) return false;
  const auto* b = reinterpret_cast<const uint8_t*>(code_addr);
  constexpr size_t kPatchWindow = 14;
  constexpr size_t kMaxScan = 29;
  size_t pos = 0;
  while (pos < kPatchWindow) {
    size_t len = 0;
    if (!decodeSafeDobbyX64Insn(b + pos, kMaxScan - pos, &len) || len == 0) {
      return false;
    }
    pos += len;
  }
  return true;
#elif defined(__i386__)
  (void)target;
  const auto* b = reinterpret_cast<const uint8_t*>(code_addr);
  constexpr size_t kPatchWindow = 5;
  constexpr size_t kMaxScan = 20;
  size_t pos = 0;
  while (pos < kPatchWindow) {
    size_t len = 0;
    if (!decodeSafeDobbyI386Insn(b + pos, kMaxScan - pos, &len) || len == 0) {
      return false;
    }
    pos += len;
  }
  return true;
#else
  (void)target;
  (void)code_addr;
  return true;
#endif
}

bool dobbyInit() {
  if (!process::probeAnonymousExecmem()) {
    LOGE("dobby: anonymous executable memory is denied by SELinux");
    return false;
  }
  std::call_once(g_init_once, [] {
    pthread_atfork(dobbyAtforkPrepare, dobbyAtforkParent, dobbyAtforkChild);
  });
  return true;
}

bool dobbyHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!dobbyInit()) return false;

  const uintptr_t code_addr = canonicalAddr(target);
  DobbyLock lk;
  int orig_prot = 0;
  bool exec = false;
  if (!process::findMemoryProtection(code_addr, kPatchSpanBytes, &orig_prot,
                                     &exec) ||
      !exec) {
    LOGE("dobby: target %p is not mapped executable", target);
    return false;
  }

  CodeIdentity live_id{};
  if (!captureCodeIdentity(code_addr, &live_id)) return false;

  if (g_unmapped_retired.find(code_addr) != g_unmapped_retired.end()) {
    LOGE("dobby: refusing to reuse VA %p after an active hooked image unloaded",
         target);
    return false;
  }

  const auto existing = g_hooked.find(code_addr);
  if (existing != g_hooked.end()) {
    if (sameCodeIdentity(existing->second.identity, live_id)) {
      LOGE("dobby: inlineHook %p failed: already hooked", target);
      return false;
    }
    g_hooked.erase(existing);
    g_unmapped_retired.insert(code_addr);
    LOGE("dobby: refusing to reuse VA %p after an active hooked image unloaded",
         target);
    return false;
  }

  if (!isSafeDobbyPrologue(target, code_addr)) {
    LOGE("dobby: prologue at %p uses unsupported PC-relative encoding", target);
    return false;
  }

  (void)process::recordCodeEntryBti(code_addr);

  uint8_t saved_prologue[kPatchSpanBytes] = {};
  memcpy(saved_prologue, reinterpret_cast<const void*>(code_addr),
         sizeof(saved_prologue));

  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  dobby_dummy_func_t local_orig = nullptr;
  dobby_dummy_func_t* const orig_out =
      original ? reinterpret_cast<dobby_dummy_func_t*>(original) : &local_orig;

  uintptr_t page_begin = 0;
  size_t page_len = 0;
  const uintptr_t page_end =
      process::computePageRange(code_addr, kPatchSpanBytes, &page_begin,
                                &page_len)
          ? (page_begin + page_len)
          : 0;

  int status = RS_FAILED;
  bool patch_failed = false;
  bool intercepted_mprotect = false;
  {
    struct ScopedPatchCtx {
      ScopedPatchCtx(uintptr_t addr, uintptr_t pbegin, uintptr_t pend, int prot,
                     bool unhook) {
        t_patch_ctx = DobbyPatchContext{true, false,  addr,  pbegin, pend,
                                        prot, unhook, false, false};
      }
      ~ScopedPatchCtx() { t_patch_ctx = DobbyPatchContext{}; }
    } scope(code_addr, page_begin, page_end, orig_prot, false);

    status = DobbyHook(
        target, reinterpret_cast<dobby_dummy_func_t>(replacement), orig_out);
    patch_failed = t_patch_ctx.target_write_failed;
    intercepted_mprotect = t_patch_ctx.intercepted_target_mprotect;
  }

  size_t diff_end = 0;
  const auto* cur_bytes = reinterpret_cast<const uint8_t*>(code_addr);
  for (size_t i = 0; i < sizeof(saved_prologue); ++i) {
    if (cur_bytes[i] != saved_prologue[i]) diff_end = i + 1;
  }

  void* const resolved_orig =
      reinterpret_cast<void*>(__atomic_load_n(orig_out, __ATOMIC_ACQUIRE));
  if (status != RS_SUCCESS || patch_failed || resolved_orig == nullptr ||
      diff_end == 0) {
    if (status == RS_SUCCESS) {
      struct ScopedDestroyCtx {
        ScopedDestroyCtx(uintptr_t addr, uintptr_t pbegin, uintptr_t pend,
                         int prot) {
          t_patch_ctx = DobbyPatchContext{true, false, addr,  pbegin, pend,
                                          prot, true,  false, false};
        }
        ~ScopedDestroyCtx() { t_patch_ctx = DobbyPatchContext{}; }
      } destroy_scope(code_addr, page_begin, page_end, orig_prot);
      (void)DobbyDestroy(target);
    }
    if (memcmp(reinterpret_cast<const void*>(code_addr), saved_prologue,
               sizeof(saved_prologue)) != 0) {
      (void)process::writeCodeBytes(code_addr, saved_prologue,
                                    sizeof(saved_prologue), orig_prot, true);
    } else if (intercepted_mprotect || patch_failed) {
      (void)process::applyCodePageProtection(code_addr, kPatchSpanBytes,
                                             orig_prot, true, false);
    }
    if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    LOGE("dobby: inlineHook %p failed", target);
    return false;
  }

  HookEntry entry{};
  entry.orig_prot = orig_prot;
  entry.identity = live_id;
  entry.patched_span = diff_end;
  memcpy(entry.saved_prologue, saved_prologue, sizeof(saved_prologue));
  g_hooked.emplace(code_addr, entry);
  return true;
}

bool dobbyUnhook(void* target) {
  if (!target) return false;
  if (!dobbyInit()) return false;

  const uintptr_t code_addr = canonicalAddr(target);
  DobbyLock lk;
  const auto it = g_hooked.find(code_addr);
  if (it == g_hooked.end()) {
    LOGE("dobby: inlineUnhook %p failed: not hooked", target);
    return false;
  }

  CodeIdentity live_id{};
  int live_prot = 0;
  bool exec = false;
  const bool still_same =
      process::findMemoryProtection(code_addr, 4, &live_prot, &exec) && exec &&
      captureCodeIdentity(code_addr, &live_id) &&
      sameCodeIdentity(it->second.identity, live_id);
  if (!still_same) {
    LOGW("dobby: target %p image was unloaded, dropping hook state", target);
    g_hooked.erase(it);
    g_unmapped_retired.insert(code_addr);
    return true;
  }
  if (!process::isSingleThreadedSelf()) {
    LOGE("dobby: inlineUnhook %p refused in multi-threaded process", target);
    return false;
  }

  const int orig_prot = it->second.orig_prot;
  const size_t restore_len =
      it->second.patched_span > 0
          ? std::min(it->second.patched_span, sizeof(it->second.saved_prologue))
          : 4;
  uintptr_t page_begin = 0;
  size_t page_len = 0;
  const uintptr_t page_end =
      process::computePageRange(code_addr, restore_len, &page_begin, &page_len)
          ? (page_begin + page_len)
          : 0;
  int status = RS_FAILED;
  bool patch_failed = false;
  {
    struct ScopedPatchCtx {
      ScopedPatchCtx(uintptr_t addr, uintptr_t pbegin, uintptr_t pend,
                     int prot) {
        t_patch_ctx = DobbyPatchContext{true, false, addr,  pbegin, pend,
                                        prot, true,  false, false};
      }
      ~ScopedPatchCtx() { t_patch_ctx = DobbyPatchContext{}; }
    } scope(code_addr, page_begin, page_end, orig_prot);
    status = DobbyDestroy(target);
    patch_failed = t_patch_ctx.target_write_failed;
  }
  if (status != RS_SUCCESS) {
    LOGE("dobby: inlineUnhook %p failed", target);
    return false;
  }
  if (patch_failed || memcmp(reinterpret_cast<const void*>(code_addr),
                             it->second.saved_prologue, restore_len) != 0) {
    if (!process::writeCodeBytes(code_addr, it->second.saved_prologue,
                                 restore_len, orig_prot, true)) {
      g_hooked.erase(it);
      g_unmapped_retired.insert(code_addr);
      LOGE("dobby: inlineUnhook %p failed to restore original prologue",
           target);
      return false;
    }
  }
  g_hooked.erase(it);
  return true;
}

const InlineBackendVtable kDobbyVtable = {
    kBackendAbiVersion,
    kCapSupportsUnhook | kCapRequiresSingleThread,
    "dobby",
    dobbyInit,
    dobbyHook,
    dobbyUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kDobbyVtable;
}
