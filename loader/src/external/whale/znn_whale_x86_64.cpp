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
 *
 * Portions derived from Whale (https://github.com/asLody/whale),
 * licensed under the Apache License, Version 2.0 (see src/LICENSE).
 * Modified by ZNNext to use W^X trampoline allocation, host-coordinated
 * code patching via znn::process::writeCodeBytes, and prologue validation.
 */

#include <dbi/x86/distorm/decoder.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>

#include "assembler/x86_64/assembler_x86_64.h"
#include "dbi/x86/distorm/distorm.h"
#include "dbi/x86/distorm/mnemonics.h"
#include "dbi/x86_64/inline_hook_x86_64.h"
#include "hook/prologue_checks.h"
#include "process/self.h"

namespace whale {
namespace x86_64 {
namespace {

constexpr unsigned kRipRegIndex = 74;
constexpr size_t kMaxPrologueBytes = 32;
constexpr size_t kMaxX8664InsnBytes = 15;

size_t whaleX64PageSize() {
  const long ps = sysconf(_SC_PAGESIZE);
  return ps > 0 ? static_cast<size_t>(ps) : 4096u;
}

bool writeWhaleX8664Code(uintptr_t code_addr, const void* bytes, size_t len,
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

bool isR11Reg(uint8_t idx) {
  return idx == R_R11 || idx == R_R11D || idx == R_R11W || idx == R_R11B;
}

bool hasXbeginEncoding(const u1* code, size_t len) {
  size_t p = 0;
  while (p < len) {
    const uint8_t b = code[p];
    if (b == 0x66u || b == 0xF0u || b == 0xF2u || b == 0xF3u || b == 0x2Eu ||
        b == 0x3Eu || b == 0x26u || b == 0x36u || b == 0x64u || b == 0x65u) {
      ++p;
      continue;
    }
    break;
  }
  if (p < len && code[p] >= 0x40u && code[p] <= 0x4Fu) ++p;
  return p + 1 < len && code[p] == 0xC7u && ((code[p + 1] >> 3) & 7u) == 7u;
}

bool decodeOneX8664Insn(const u1* code, size_t max_len, _DInst* out) {
  if (!code || max_len == 0 || !out) return false;
  memset(out, 0, sizeof(*out));
  const size_t scan_limit =
      max_len > kMaxX8664InsnBytes ? kMaxX8664InsnBytes : max_len;
  if (code[0] == 0xF3u && scan_limit >= 3 && code[1] == 0x0Fu &&
      code[2] == 0x1Eu) {
    if (scan_limit < 4 || code[3] != 0xFAu) return false;
    out->opcode = I_NOP;
    out->size = 4;
    out->ops[0].type = O_NONE;
    return true;
  }
  if (hasXbeginEncoding(code, scan_limit)) {
    return false;
  }

  size_t safe_len = 0;
  const bool has_safe_len =
      znn::hook::prologue::decodeSafeX8664Insn(code, scan_limit, &safe_len);

  _CodeInfo ci{};
  ci.codeOffset = reinterpret_cast<_OffsetType>(code);
  ci.code = code;
  ci.codeLen = static_cast<int>(scan_limit);
  ci.dt = Decode64Bits;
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
  if (has_safe_len && buf[0].size != safe_len) {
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

void emitRawBytes(X86_64Assembler* masm, const u1* bytes, size_t count) {
  for (size_t i = 0; i < count; ++i) {
    AssemblerBuffer::EnsureCapacity ensured(masm->GetBuffer());
    masm->GetBuffer()->Emit<u1>(bytes[i]);
  }
}

bool rewriteX8664Prologue(X86_64Assembler* masm, const BackupCode* backup,
                          u8 origin_pc) {
  auto* mutable_backup = const_cast<BackupCode*>(backup);
  const u1* instructions = mutable_backup->GetInstructions<u1>();
  const size_t total = mutable_backup->GetSizeInBytes();
  size_t pos = 0;
  u8 pc = origin_pc;
  while (pos < total) {
    const u1* current = instructions + pos;
    _DInst insn{};
    if (!decodeOneX8664Insn(current, total - pos, &insn)) return false;
    pc += insn.size;
    if (insn.opcode == I_MOV && SEGMENT_IS_DEFAULT(insn.segment) &&
        insn.ops[0].type == O_REG && insn.ops[1].type == O_SMEM &&
        insn.ops[1].index == kRipRegIndex && insn.ops[0].size == 32 &&
        insn.ops[0].index >= R_EAX && insn.ops[0].index <= R_R15D) {
      const Register rd = static_cast<Register>(insn.ops[0].index % 16);
      masm->movq(rd, Immediate(static_cast<int64_t>(pc + insn.disp)));
      masm->movl(rd, Address(rd, 0));
    } else if (insn.opcode == I_CALL && insn.ops[0].type == O_PC) {
      masm->movq(R11, Immediate(static_cast<int64_t>(pc + insn.imm.qword)));
      masm->call(R11);
    } else if (insn.opcode == I_JMP && insn.ops[0].type == O_PC) {
      masm->movq(R11, Immediate(static_cast<int64_t>(pc + insn.imm.qword)));
      masm->jmp(R11);
    } else {
      emitRawBytes(masm, current, insn.size);
    }
    pos += insn.size;
  }
  return true;
}

bool isSafeX8664Prologue(const u1* code, size_t total_size) {
  size_t pos = 0;
  bool touches_r11 = false;
  bool has_rewritten_pc_branch = false;
  while (pos < total_size) {
    _DInst insn{};
    if (!decodeOneX8664Insn(code + pos, total_size - pos, &insn) ||
        pos + insn.size > total_size) {
      return false;
    }
    if (insn.opcode == I_INT || insn.opcode == I_INT_3 ||
        insn.opcode == I_UD2) {
      return false;
    }
    const bool is_last = (pos + insn.size == total_size);
    if (!is_last && (insn.opcode == I_RET || insn.opcode == I_RETF ||
                     insn.opcode == I_IRET || insn.opcode == I_JMP)) {
      return false;
    }

    if (insn.base != R_NONE && isR11Reg(insn.base)) touches_r11 = true;
    for (unsigned i = 0; i < OPERANDS_NO; ++i) {
      const _Operand& op = insn.ops[i];
      if (op.type == O_NONE) break;
      if ((op.type == O_REG || op.type == O_SMEM || op.type == O_MEM) &&
          isR11Reg(op.index)) {
        touches_r11 = true;
      }
      if (op.type == O_PC) {
        if (insn.opcode != I_CALL && insn.opcode != I_JMP) {
          return false;
        }
        has_rewritten_pc_branch = true;
        const int64_t rel_off = insn.imm.sqword;
        const int64_t dst_off = static_cast<int64_t>(pos + insn.size) + rel_off;
        if (dst_off >= 0 && dst_off < static_cast<int64_t>(total_size)) {
          return false;
        }
      } else if (op.type == O_SMEM && op.index == kRipRegIndex) {
        if (insn.opcode != I_MOV || !SEGMENT_IS_DEFAULT(insn.segment)) {
          return false;
        }
        const _Operand& op0 = insn.ops[0];
        const _Operand& op1 = insn.ops[1];
        const bool ok_load32 = (op0.type == O_REG && op1.type == O_SMEM &&
                                op1.index == kRipRegIndex && op0.size == 32 &&
                                op0.index >= R_EAX && op0.index <= R_R15D);
        if (!ok_load32) return false;
      } else if (op.type == O_MEM && insn.base == kRipRegIndex) {
        return false;
      }
    }
    pos += insn.size;
  }
  if (has_rewritten_pc_branch && touches_r11) return false;
  return pos == total_size;
}

}  // namespace

void X86_64InlineHook::StartHook() {
  backup_code_ = nullptr;
  trampoline_addr_ = nullptr;
  if (address_ == 0 || replace_ == 0) return;
  X86_64Assembler masm;

  masm.movq(R11, Immediate(replace_));
  masm.jmp(R11);
  masm.FinalizeCode();

  const size_t patch_size = masm.GetBuffer()->Size();
  size_t code_aligned_size = 0;
  while (code_aligned_size < patch_size) {
    const size_t remaining = kMaxPrologueBytes - code_aligned_size;
    if (remaining == 0) return;
    const u1* code = reinterpret_cast<const u1*>(address_) + code_aligned_size;
    _DInst insn{};
    if (!decodeOneX8664Insn(code, remaining, &insn)) return;
    code_aligned_size += insn.size;
    if (code_aligned_size > kMaxPrologueBytes) return;
  }
  if (!isSafeX8664Prologue(GetTarget<const u1*>(), code_aligned_size)) {
    return;
  }

  backup_code_ = new BackupCode(GetTarget<u1*>(), code_aligned_size);
  const intptr_t tail = address_ + static_cast<intptr_t>(code_aligned_size);
  const intptr_t trampoline = BuildTrampoline(static_cast<u8>(tail));
  if (trampoline == 0) {
    delete backup_code_;
    backup_code_ = nullptr;
    return;
  }
  if (backup_ != nullptr) {
    __atomic_store_n(backup_, trampoline, __ATOMIC_RELEASE);
  }

  if (!writeWhaleX8664Code(static_cast<uintptr_t>(address_),
                           masm.GetBuffer()->contents(), patch_size, false)) {
    if (trampoline_addr_ != nullptr) {
      munmap(trampoline_addr_, whaleX64PageSize());
      trampoline_addr_ = nullptr;
    }
    if (backup_ != nullptr) {
      __atomic_store_n(backup_, 0, __ATOMIC_RELEASE);
    }
    delete backup_code_;
    backup_code_ = nullptr;
  }
}

intptr_t X86_64InlineHook::BuildTrampoline(u8 tail) {
  X86_64Assembler masm;
  if (!rewriteX8664Prologue(&masm, backup_code_, GetTarget<u8>())) {
    trampoline_addr_ = nullptr;
    return 0;
  }
  masm.FinalizeCode();

  // Emit `jmp qword ptr [rip + 0]; .quad tail` (14 bytes) so no GPR (including
  // R11 written inside the stolen prologue) is clobbered before `tail`.
  uint8_t tail_jmp[14] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
  const uint64_t tail_u64 = static_cast<uint64_t>(tail);
  memcpy(tail_jmp + 6, &tail_u64, sizeof(tail_u64));

  const size_t rewritten_size = masm.GetBuffer()->Size();
  const size_t size = rewritten_size + sizeof(tail_jmp);
  const size_t page_size = whaleX64PageSize();
  if (rewritten_size == 0 || size > page_size) return 0;

  void* mapped = mmap(nullptr, page_size, PROT_READ | PROT_WRITE,
                      MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (mapped == MAP_FAILED) {
    trampoline_addr_ = nullptr;
    return 0;
  }

  memcpy(mapped, masm.GetBuffer()->contents(), rewritten_size);
  memcpy(static_cast<uint8_t*>(mapped) + rewritten_size, tail_jmp,
         sizeof(tail_jmp));
  __builtin___clear_cache(static_cast<char*>(mapped),
                          static_cast<char*>(mapped) + size);
  if (mprotect(mapped, page_size, PROT_READ | PROT_EXEC) != 0) {
    munmap(mapped, page_size);
    trampoline_addr_ = nullptr;
    return 0;
  }

  trampoline_addr_ = mapped;
  return reinterpret_cast<intptr_t>(trampoline_addr_);
}

void X86_64InlineHook::StopHook() {
  if (!backup_code_) return;
  size_t code_size = backup_code_->GetSizeInBytes();
  void* insns = backup_code_->GetInstructions<void>();
  if (!writeWhaleX8664Code(static_cast<uintptr_t>(address_), insns, code_size,
                           true)) {
    return;
  }
  if (trampoline_addr_ != nullptr) {
    munmap(trampoline_addr_, whaleX64PageSize());
    trampoline_addr_ = nullptr;
  }
}

}  // namespace x86_64
}  // namespace whale
