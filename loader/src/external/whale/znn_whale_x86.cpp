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

#include <dbi/x86/distorm/decoder.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>

#include "dbi/x86/distorm/distorm.h"
#include "dbi/x86/distorm/mnemonics.h"
#include "dbi/x86/inline_hook_x86.h"
#include "process/self.h"

namespace whale {
namespace x86 {
namespace {

constexpr size_t kJmpRel32Size = 5;
constexpr size_t kMaxX86InsnBytes = 15;

size_t whalePageSize() {
  const long ps = sysconf(_SC_PAGESIZE);
  return ps > 0 ? static_cast<size_t>(ps) : 4096u;
}

bool writeWhaleX86Code(uintptr_t code_addr, const void* bytes, size_t len,
                       bool is_unhook) {
  int orig_prot = PROT_READ | PROT_EXEC;
  bool exec = false;
  if (!znn::process::findMemoryProtection(code_addr, len, &orig_prot, &exec) ||
      !exec) {
    return false;
  }
  return znn::process::writeCodeBytes(code_addr, bytes, len, orig_prot,
                                      is_unhook);
}

bool decodeOneX86Insn(const u1* code, size_t max_len, _DInst* out) {
  if (!code || max_len == 0 || !out) return false;
  memset(out, 0, sizeof(*out));
  const size_t scan_limit =
      max_len > kMaxX86InsnBytes ? kMaxX86InsnBytes : max_len;
  if (code[0] == 0xF3u && scan_limit >= 3 && code[1] == 0x0Fu &&
      code[2] == 0x1Eu) {
    if (scan_limit < 4 || code[3] != 0xFBu) return false;
    out->opcode = I_NOP;
    out->size = 4;
    out->ops[0].type = O_NONE;
    return true;
  }
  if (code[0] == 0xC7u && scan_limit >= 2 && ((code[1] >> 3) & 7u) == 7u) {
    return false;
  }

  _CodeInfo ci{};
  ci.codeOffset = reinterpret_cast<_OffsetType>(code);
  ci.code = code;
  ci.codeLen = static_cast<int>(scan_limit);
  ci.dt = Decode32Bits;
  ci.features = DF_NONE;

  _DInst buf[16]{};
  unsigned int used = 0;
  const _DecodeResult res = distorm_decompose(&ci, buf, 16, &used);
  if ((res != DECRES_SUCCESS && res != DECRES_MEMORYERR) || used == 0) {
    return false;
  }
  if (buf[0].size == 0 || buf[0].size > scan_limit ||
      buf[0].flags == FLAG_NOT_DECODABLE || buf[0].unusedPrefixesMask != 0) {
    return false;
  }
  if (buf[0].opcode == I_LEA && buf[0].ops[1].type == O_REG) {
    return false;
  }
  if ((buf[0].flags & FLAG_LOCK) != 0 && buf[0].ops[0].type == O_REG) {
    return false;
  }
  *out = buf[0];
  return true;
}

bool isSafeX86Prologue(const u1* code, size_t total_size) {
  size_t pos = 0;
  while (pos < total_size) {
    _DInst insn{};
    if (!decodeOneX86Insn(code + pos, total_size - pos, &insn) ||
        pos + insn.size > total_size) {
      return false;
    }
    if (insn.opcode == I_INT || insn.opcode == I_INT_3 ||
        insn.opcode == I_INTO || insn.opcode == I_UD2 ||
        insn.opcode == I_CALL || insn.opcode == I_CALL_FAR ||
        insn.opcode == I_JMP_FAR) {
      return false;
    }
    const bool is_last = (pos + insn.size == total_size);
    if (!is_last && (insn.opcode == I_RET || insn.opcode == I_RETF ||
                     insn.opcode == I_IRET || insn.opcode == I_JMP)) {
      return false;
    }
    for (unsigned i = 0; i < OPERANDS_NO; ++i) {
      const _Operand& op = insn.ops[i];
      if (op.type == O_NONE) break;
      if (op.type == O_PC) return false;
    }
    pos += insn.size;
  }
  return pos == total_size;
}

}  // namespace

void X86InlineHook::StartHook() {
  backup_code_ = nullptr;
  trampoline_addr_ = nullptr;
  if (address_ == 0 || replace_ == 0) return;

  constexpr size_t kMaxPrologueBytes = 24;
  size_t code_aligned_size = 0;
  while (code_aligned_size < kJmpRel32Size) {
    const size_t remaining = kMaxPrologueBytes - code_aligned_size;
    if (remaining == 0) return;
    const u1* code = reinterpret_cast<const u1*>(address_) + code_aligned_size;
    _DInst insn{};
    if (!decodeOneX86Insn(code, remaining, &insn)) return;
    code_aligned_size += insn.size;
    if (code_aligned_size > kMaxPrologueBytes) return;
  }
  if (!isSafeX86Prologue(GetTarget<const u1*>(), code_aligned_size)) {
    return;
  }

  backup_code_ = new BackupCode(GetTarget<u1*>(), code_aligned_size);
  const intptr_t tail = address_ + static_cast<intptr_t>(code_aligned_size);
  const intptr_t trampoline = BuildTrampoline(static_cast<u4>(tail));
  if (trampoline == 0) {
    delete backup_code_;
    backup_code_ = nullptr;
    return;
  }
  if (backup_ != nullptr) {
    __atomic_store_n(backup_, trampoline, __ATOMIC_RELEASE);
  }

  uint8_t jmp_patch[kJmpRel32Size];
  jmp_patch[0] = 0xE9;
  const int32_t rel = static_cast<int32_t>(
      static_cast<uint32_t>(replace_) -
      static_cast<uint32_t>(address_ + static_cast<intptr_t>(kJmpRel32Size)));
  memcpy(jmp_patch + 1, &rel, sizeof(rel));
  if (!writeWhaleX86Code(static_cast<uintptr_t>(address_), jmp_patch,
                         sizeof(jmp_patch), false)) {
    if (trampoline_addr_ != nullptr) {
      munmap(trampoline_addr_, whalePageSize());
      trampoline_addr_ = nullptr;
    }
    if (backup_ != nullptr) {
      __atomic_store_n(backup_, 0, __ATOMIC_RELEASE);
    }
    delete backup_code_;
    backup_code_ = nullptr;
  }
}

intptr_t X86InlineHook::BuildTrampoline(u4 tail) {
  const size_t copied = backup_code_->GetSizeInBytes();
  const size_t total = copied + kJmpRel32Size;
  const size_t page_size = whalePageSize();
  if (copied == 0 || total > page_size) return 0;

  void* mapped = mmap(nullptr, page_size, PROT_READ | PROT_WRITE,
                      MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (mapped == MAP_FAILED) {
    trampoline_addr_ = nullptr;
    return 0;
  }

  auto* dst = static_cast<uint8_t*>(mapped);
  memcpy(dst, backup_code_->GetInstructions<void>(), copied);
  dst[copied] = 0xE9;
  const uint32_t jmp_next_pc =
      static_cast<uint32_t>(reinterpret_cast<uintptr_t>(dst + total));
  const int32_t rel = static_cast<int32_t>(tail - jmp_next_pc);
  memcpy(dst + copied + 1, &rel, sizeof(rel));

  __builtin___clear_cache(static_cast<char*>(mapped),
                          static_cast<char*>(mapped) + total);
  if (mprotect(mapped, page_size, PROT_READ | PROT_EXEC) != 0) {
    munmap(mapped, page_size);
    trampoline_addr_ = nullptr;
    return 0;
  }

  trampoline_addr_ = mapped;
  return reinterpret_cast<intptr_t>(trampoline_addr_);
}

void X86InlineHook::StopHook() {
  if (!backup_code_) return;
  size_t code_size = backup_code_->GetSizeInBytes();
  void* insns = backup_code_->GetInstructions<void>();
  if (!writeWhaleX86Code(static_cast<uintptr_t>(address_), insns, code_size,
                         true)) {
    return;
  }
  if (trampoline_addr_ != nullptr) {
    munmap(trampoline_addr_, whalePageSize());
    trampoline_addr_ = nullptr;
  }
}

}  // namespace x86
}  // namespace whale
