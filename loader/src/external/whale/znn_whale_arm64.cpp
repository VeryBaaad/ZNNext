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
 * code patching via znn::process::writeCodeBytes, and rollback cleanup.
 */

#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>

#include "assembler/vixl/aarch64/macro-assembler-aarch64.h"
#include "dbi/arm64/inline_hook_arm64.h"
#include "dbi/arm64/instruction_rewriter_arm64.h"
#include "dbi/arm64/registers_arm64.h"
#include "process/self.h"

namespace whale {
namespace arm64 {
namespace {

size_t whaleArm64PageSize() {
  const long ps = sysconf(_SC_PAGESIZE);
  return ps > 0 ? static_cast<size_t>(ps) : 4096u;
}

bool writeArm64CodePatch(void* dst, const void* src, size_t len,
                         bool is_unhook) {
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

using namespace vixl::aarch64;  // NOLINT

void Arm64InlineHook::StartHook() {
  backup_code_ = nullptr;
  trampoline_addr_ = nullptr;
  if (address_ == 0 || replace_ == 0) return;

  MacroAssembler masm;
  masm.Mov(xTarget, GetReplaceAddress<u8>());
  masm.Br(xTarget);
  masm.FinalizeCode();

  const size_t backup_size = masm.GetSizeOfCodeGenerated();
  if (backup_size == 0) return;

  backup_code_ = new BackupCode(GetTarget<u4*>(), backup_size);
  const intptr_t tail = address_ + static_cast<intptr_t>(backup_size);
  const intptr_t trampoline = BuildTrampoline(static_cast<u8>(tail));
  if (trampoline == 0) {
    delete backup_code_;
    backup_code_ = nullptr;
    return;
  }
  if (backup_ != nullptr) {
    __atomic_store_n(backup_, trampoline, __ATOMIC_RELEASE);
  }

  if (!writeArm64CodePatch(GetTarget<void*>(),
                           masm.GetBuffer()->GetStartAddress<const void*>(),
                           backup_size, false)) {
    if (trampoline_addr_ != nullptr) {
      munmap(trampoline_addr_, whaleArm64PageSize());
      trampoline_addr_ = nullptr;
    }
    if (backup_ != nullptr) {
      __atomic_store_n(backup_, 0, __ATOMIC_RELEASE);
    }
    delete backup_code_;
    backup_code_ = nullptr;
  }
}

intptr_t Arm64InlineHook::BuildTrampoline(u8 tail) {
  MacroAssembler masm;
  Arm64InstructionRewriter rewriter(&masm, backup_code_, GetTarget<u8>(), tail);
  rewriter.Rewrite();

  masm.Mov(xTarget, tail);
  masm.Br(xTarget);
  masm.FinalizeCode();

  const size_t size = masm.GetBuffer()->GetSizeInBytes();
  const size_t page_size = whaleArm64PageSize();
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
  return reinterpret_cast<intptr_t>(trampoline_addr_);
}

void Arm64InlineHook::StopHook() {
  if (!backup_code_) return;
  const size_t code_size = backup_code_->GetSizeInBytes();
  void* insns = backup_code_->GetInstructions<void>();
  (void)writeArm64CodePatch(GetTarget<void*>(), insns, code_size, true);
  if (trampoline_addr_ != nullptr) {
    munmap(trampoline_addr_, whaleArm64PageSize());
    trampoline_addr_ = nullptr;
  }
}

}  // namespace arm64
}  // namespace whale
