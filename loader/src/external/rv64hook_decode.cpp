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

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-pragmas"

#include <cstddef>
#include <cstdint>
#include <map>

#include "arch/common/instruction_relocator.h"
#include "arch/riscv64/riscv64_relocator.h"
#include "core/logger.h"
#include "core/memory.h"
#include "hook/prologue_checks.h"
#include "rv64hook_internal.h"

namespace rv64hook {

namespace detail {

bool isSafeRv64Prologue(func_t address, const uint8_t* raw, size_t min_bytes,
                        size_t len) {
  const uintptr_t addr = reinterpret_cast<uintptr_t>(address);
  if ((addr & 1u) != 0) return false;
  return znn::hook::prologue::isSafeRv64PrologueBytes(raw, min_bytes, len);
}

}  // namespace detail

namespace {

class ZnnRv64Relocator {
 public:
  using Decoder = berberis::Decoder<ZnnRv64Relocator>;
  using Register = Assembler::Register;

  static constexpr uint8_t kNone = 0;
  static constexpr uint8_t kSkipped = 1;
  static constexpr uint8_t kRelocated = 2;
  static constexpr uint8_t kError = 3;

  explicit ZnnRv64Relocator(Assembler& assembler) : assembler_(assembler) {}

  void SetPC(uintptr_t pc) { pc_ = pc; }
  uint8_t GetState() {
    const uint8_t s = state_;
    state_ = kNone;
    return s;
  }

  void Align4() {
    if ((assembler_.pc() & 3u) != 0) {
      assembler_.Emit16(0x0001u);  // c.nop
    }
  }

  void JumpAddress(uint64_t address) {
    Align4();
    assembler_.Ld(Assembler::TMP_GENERIC_REGISTER, addresses_[address]);
    assembler_.Jr(Assembler::TMP_GENERIC_REGISTER);
  }

  void EmitAddresses() {
    while ((assembler_.pc() & 7u) != 0) {
      assembler_.Emit16(0x0001u);  // c.nop
    }
    for (auto& p : addresses_) {
      assembler_.Bind(&p.second);
      assembler_.Emit64(p.first);
    }
  }

  void Auipc(const typename Decoder::UpperImmArgs& args) {
    Align4();
    assembler_.Ld(Register{args.dst}, addresses_[pc_ + args.imm]);
    SetNewState(kRelocated);
  }

  void CompareAndBranch(const typename Decoder::BranchArgs& args) {
    Align4();
    const auto address = pc_ + args.offset;
    auto& label = *assembler_.MakeLabel();
    auto& branch_label = *assembler_.MakeLabel();
    switch (args.opcode) {
      case Decoder::BranchOpcode::kBeq:
        if (args.src2 == 0) {
          assembler_.Beqz(Register{args.src1}, branch_label);
        } else {
          assembler_.Beq(Register{args.src1}, Register{args.src2},
                         branch_label);
        }
        break;
      case Decoder::BranchOpcode::kBne:
        if (args.src2 == 0) {
          assembler_.Bnez(Register{args.src1}, branch_label);
        } else {
          assembler_.Bne(Register{args.src1}, Register{args.src2},
                         branch_label);
        }
        break;
      case Decoder::BranchOpcode::kBlt:
        if (args.src2 == 0) {
          assembler_.Bltz(Register{args.src1}, branch_label);
        } else {
          assembler_.Blt(Register{args.src1}, Register{args.src2},
                         branch_label);
        }
        break;
      case Decoder::BranchOpcode::kBge:
        if (args.src2 == 0) {
          assembler_.Bgez(Register{args.src1}, branch_label);
        } else {
          assembler_.Bge(Register{args.src1}, Register{args.src2},
                         branch_label);
        }
        break;
      case Decoder::BranchOpcode::kBltu:
        assembler_.Bltu(Register{args.src1}, Register{args.src2}, branch_label);
        break;
      case Decoder::BranchOpcode::kBgeu:
        assembler_.Bgeu(Register{args.src1}, Register{args.src2}, branch_label);
        break;
      default:
        Undefined();
        return;
    }
    assembler_.Jal(Assembler::zero, label);
    assembler_.Bind(&branch_label);
    JumpAddress(address);
    assembler_.Bind(&label);
    SetNewState(kRelocated);
  }

  void JumpAndLink(const typename Decoder::JumpAndLinkArgs& args) {
    Align4();
    assembler_.Ld(Assembler::TMP_GENERIC_REGISTER,
                  addresses_[pc_ + args.offset]);
    assembler_.Jalr(Register{args.dst}, Assembler::TMP_GENERIC_REGISTER, 0);
    SetNewState(kRelocated);
  }

  void JumpAndLinkRegister(
      const typename Decoder::JumpAndLinkRegisterArgs& args) {
    if (args.dst == 0 && args.base == 1 && args.offset == 0) {
      returned_ = true;
    }
    Skip();
  }

  void Amo(const auto&) { Skip(); }
  void Csr(const auto&) { Skip(); }
  void Fcvt(const auto&) { Skip(); }
  void Fma(const auto&) { Skip(); }
  void Fence(const auto&) { Skip(); }
  void FenceI(const auto&) { Skip(); }
  void Load(const auto&) { Skip(); }
  void Lui(const auto&) { Skip(); }
  void Nop() { Skip(); }
  void Op(auto&&) { Skip(); }
  void OpSingleInput(const auto&) { Skip(); }
  void OpFp(const auto&) { Skip(); }
  void OpFpGpRegisterTargetNoRounding(const auto&) { Skip(); }
  void OpFpGpRegisterTargetSingleInputNoRounding(const auto&) { Skip(); }
  void OpFpNoRounding(const auto&) { Skip(); }
  void FmvFloatToInteger(const auto&) { Skip(); }
  void FmvIntegerToFloat(const auto&) { Skip(); }
  void OpFpSingleInput(const auto&) { Skip(); }
  void OpFpSingleInputNoRounding(const auto&) { Skip(); }
  void OpImm(auto&&) { Skip(); }
  void OpVector(const auto&) { Skip(); }
  void Vsetivli(const auto&) { Skip(); }
  void Vsetvl(const auto&) { Skip(); }
  void Vsetvli(const auto&) { Skip(); }
  void Store(const auto&) { Skip(); }
  void System(const auto&) { Skip(); }

  void Undefined() {
    if (returned_) {
      Skip();
    } else {
      SET_ERROR("Unknown instruction at %#llx",
                static_cast<unsigned long long>(pc_));
      SetNewState(kError);
    }
  }

 private:
  void Skip() { SetNewState(kSkipped); }
  void SetNewState(uint8_t state) {
    state_ = (state_ == kNone) ? state : kError;
  }

  Assembler& assembler_;
  std::map<uint64_t, Assembler::Label> addresses_{};
  uintptr_t pc_ = 0;
  uint8_t state_ = kNone;
  bool returned_ = false;
};

}  // namespace

size_t InstructionRelocator::Relocate(const void* address, int size,
                                      void** relocated) {
  if (!address || !relocated || size <= 0) return 0;
  *relocated = nullptr;

  const auto* cur = static_cast<const uint16_t*>(address);
  berberis::MachineCode code;
  Assembler assembler(&code);
  ZnnRv64Relocator relocator(assembler);
  ZnnRv64Relocator::Decoder decoder(&relocator);

  size_t overwrite_size = 0;
  int remaining = size;
  while (remaining > 0) {
    if (cur[0] == 0x0001u) {
      assembler.TwoByte(cur[0]);
      remaining -= 2;
      cur += 1;
      overwrite_size += 2;
      continue;
    }
    relocator.SetPC(reinterpret_cast<uintptr_t>(cur));
    const auto count = decoder.Decode(cur);
    if (const auto state = relocator.GetState();
        state == ZnnRv64Relocator::kSkipped) {
      if (count == 4) {
        assembler.TwoByte(cur[0], cur[1]);
      } else {
        assembler.TwoByte(cur[0]);
      }
    } else if (state != ZnnRv64Relocator::kRelocated) {
      return 0;
    }
    remaining -= static_cast<int>(count);
    cur += count / sizeof(uint16_t);
    overwrite_size += count;
  }

  relocator.JumpAddress(reinterpret_cast<uint64_t>(cur));
  relocator.EmitAddresses();
  assembler.Finalize();

  const size_t install_size = code.install_size();
  if (install_size == 0) return 0;
  void* backup = Memory::Alloc(install_size);
  if (!backup) return 0;

  bool write_ok = false;
  {
    detail::t_memory_protect_failed = false;
    ScopedWritableAllocatedMemory writable_guard(backup);
    if (!detail::t_memory_protect_failed) {
      berberis::RecoveryMap recovery_map;
      code.InstallUnsafe(static_cast<uint8_t*>(backup), &recovery_map);
      __builtin___clear_cache(static_cast<char*>(backup),
                              static_cast<char*>(backup) + install_size);
      write_ok = true;
    }
  }
  if (!write_ok || detail::t_memory_protect_failed) {
    Memory::Free(backup);
    return 0;
  }

  *relocated = backup;
  return overwrite_size;
}

}  // namespace rv64hook

#pragma clang diagnostic pop
