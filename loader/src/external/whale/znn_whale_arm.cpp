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
 * code patching via znn::process::writeCodeBytes, and BackupCode cleanup.
 */

#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>

#include "assembler/vixl/aarch32/macro-assembler-aarch32.h"
#include "base/primitive_types.h"
#include "dbi/arm/decoder_thumb.h"
#include "dbi/arm/inline_hook_arm.h"
#include "dbi/arm/instruction_rewriter_arm.h"
#include "platform/memory.h"
#include "process/self.h"

namespace whale {
namespace arm {
namespace {

size_t whaleArmPageSize() {
  const long ps = sysconf(_SC_PAGESIZE);
  return ps > 0 ? static_cast<size_t>(ps) : 4096u;
}

bool writeCodePatch(void* dst, const void* src, size_t len, bool is_unhook) {
  const uintptr_t addr = reinterpret_cast<uintptr_t>(dst);
  int orig_prot = PROT_READ | PROT_EXEC;
  bool exec = false;
  if (!znn::process::findMemoryProtection(addr, len, &orig_prot, &exec) ||
      !exec) {
    return false;
  }
  return znn::process::writeCodeBytes(addr, src, len, orig_prot, is_unhook);
}

}  // namespace

using namespace vixl::aarch32;  // NOLINT

void ArmInlineHook::StartHook() {
  backup_code_ = nullptr;
  trampoline_addr_ = nullptr;
  if (address_ == 0 || replace_ == 0) return;

  uint8_t patch_bytes[12] = {};
  size_t patch_size = 0;
  const uint32_t target_fn = static_cast<uint32_t>(replace_);

  if (!is_thumb_) {
    if ((static_cast<uintptr_t>(address_) & 3u) != 0) return;
    const uint32_t ldr_pc = 0xE51FF004u;
    memcpy(patch_bytes + 0, &ldr_pc, sizeof(ldr_pc));
    memcpy(patch_bytes + 4, &target_fn, sizeof(target_fn));
    patch_size = 8;
  } else {
    const uintptr_t raw_addr = static_cast<uintptr_t>(address_);
    if ((raw_addr & 1u) != 0) return;
    if ((raw_addr & 3u) == 0) {
      const uint16_t ldr_hi = 0xF8DFu;
      const uint16_t ldr_lo = 0xF000u;
      memcpy(patch_bytes + 0, &ldr_hi, sizeof(ldr_hi));
      memcpy(patch_bytes + 2, &ldr_lo, sizeof(ldr_lo));
      memcpy(patch_bytes + 4, &target_fn, sizeof(target_fn));
      patch_size = 8;
    } else {
      const uint16_t nop16 = 0xBF00u;
      const uint16_t ldr_hi = 0xF8DFu;
      const uint16_t ldr_lo = 0xF000u;
      memcpy(patch_bytes + 0, &nop16, sizeof(nop16));
      memcpy(patch_bytes + 2, &ldr_hi, sizeof(ldr_hi));
      memcpy(patch_bytes + 4, &ldr_lo, sizeof(ldr_lo));
      memcpy(patch_bytes + 6, &target_fn, sizeof(target_fn));
      patch_size = 10;
    }
  }

  size_t backup_size = patch_size;
  if (is_thumb_) {
    const auto* hw = GetTarget<const u2*>();
    size_t hw_idx = 0;
    while (hw_idx * sizeof(u2) < patch_size) {
      hw_idx += Is32BitThumbInstruction(hw[hw_idx]) ? 2u : 1u;
    }
    backup_size = hw_idx * sizeof(u2);
  }

  backup_code_ = new BackupCode(GetTarget<u2*>(), backup_size);
  const intptr_t tail = address_ + static_cast<intptr_t>(backup_size);
  const intptr_t trampoline = BuildTrampoline(static_cast<u4>(tail));
  // Upstream ArmInlineHook lacks a destructor; release backup_code_ here so
  // destroying the hook never leaks BackupCode heap memory.
  delete backup_code_;
  backup_code_ = nullptr;
  if (trampoline == 0) {
    return;
  }
  if (backup_ != nullptr) {
    __atomic_store_n(backup_, trampoline, __ATOMIC_RELEASE);
  }

  if (!writeCodePatch(GetTarget<void*>(), patch_bytes, patch_size, false)) {
    if (trampoline_addr_ != nullptr) {
      munmap(trampoline_addr_, whaleArmPageSize());
      trampoline_addr_ = nullptr;
    }
    if (backup_ != nullptr) {
      __atomic_store_n(backup_, 0, __ATOMIC_RELEASE);
    }
  }
}

intptr_t ArmInlineHook::BuildTrampoline(u4 tail) {
  MacroAssembler masm;
  is_thumb_ ? masm.UseT32() : masm.UseA32();
  ArmInstructionRewriter rewriter(&masm, backup_code_, GetTarget<u4>(), tail,
                                  is_thumb_);
  rewriter.Rewrite();
  if (is_thumb_) {
    tail |= 1u;
  }
  Literal<u4> target_lit(static_cast<const u4>(tail));
  masm.Ldr(pc, &target_lit);
  masm.Place(&target_lit);
  masm.FinalizeCode();

  const size_t size = masm.GetBuffer()->GetSizeInBytes();
  const size_t page_size = whaleArmPageSize();
  if (size == 0 || size > page_size) {
    trampoline_addr_ = nullptr;
    return 0;
  }

  void* mapped = mmap(nullptr, page_size, PROT_READ | PROT_WRITE,
                      MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if (mapped == MAP_FAILED) {
    trampoline_addr_ = nullptr;
    return 0;
  }

  memcpy(mapped, masm.GetBuffer()->GetStartAddress<const void*>(), size);
  __builtin___clear_cache(static_cast<char*>(mapped),
                          static_cast<char*>(mapped) + size);
  if (mprotect(mapped, page_size, PROT_READ | PROT_EXEC) != 0) {
    munmap(mapped, page_size);
    trampoline_addr_ = nullptr;
    return 0;
  }

  trampoline_addr_ = mapped;
  intptr_t result = reinterpret_cast<intptr_t>(trampoline_addr_);
  if (is_thumb_) {
    result |= 1;
  }
  return result;
}

void ArmInlineHook::StopHook() {
  if (!backup_code_) return;
  const size_t code_size = backup_code_->GetSizeInBytes();
  void* insns = backup_code_->GetInstructions<void>();
  (void)writeCodePatch(GetTarget<void*>(), insns, code_size, true);
  if (trampoline_addr_ != nullptr) {
    munmap(trampoline_addr_, whaleArmPageSize());
    trampoline_addr_ = nullptr;
  }
}

}  // namespace arm
}  // namespace whale
