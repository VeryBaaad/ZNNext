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

#include <sys/mman.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <tuple>

#include "arch/common/asm.h"
#include "arch/common/trampoline.h"
#include "arch/riscv64/riscv64_relocator.h"
#include "core/memory.h"
#include "core/rv64hook_internal.h"
#include "process/self.h"
#include "rv64hook_internal.h"

namespace rv64hook {

namespace detail {

bool writeTargetCode(func_t address, const void* src, size_t size,
                     bool is_unhook) {
  if (!address || !src || size == 0) return false;
  const uintptr_t code_addr = reinterpret_cast<uintptr_t>(address);
  int orig_prot = PROT_READ | PROT_EXEC;
  const auto it = g_hook_orig_prot.find(address);
  if (it != g_hook_orig_prot.end()) {
    orig_prot = it->second;
  } else {
    bool exec = false;
    if (!znn::process::findMemoryProtection(code_addr, size, &orig_prot,
                                            &exec) ||
        !exec) {
      return false;
    }
  }
  return znn::process::writeCodeBytes(code_addr, src, size, orig_prot,
                                      is_unhook);
}

size_t actualFirstTrampolineSize(func_t address, TrampolineType type) {
  switch (type) {
    case TrampolineType::kPC20:
      return 4;
    case TrampolineType::kPC32:
    case TrampolineType::kVA32:
      return 8;
    default: {
      const uintptr_t addr_val = reinterpret_cast<uintptr_t>(address);
      const size_t lit_off = 10u + ((8u - ((addr_val + 10u) & 7u)) & 7u);
      return lit_off + sizeof(void*);
    }
  }
}

}  // namespace detail

bool Trampoline::IsValid(TrampolineType type) {
  switch (type) {
    case TrampolineType::kWide:
    case TrampolineType::kPC20:
    case TrampolineType::kPC32:
    case TrampolineType::kVA32:
      return true;
    default:
      return false;
  }
}

bool Trampoline::Write32BitJumpInstruction(uint32_t op, func_t address,
                                           uint32_t v) {
  auto base = v >> 12;
  auto add = static_cast<int32_t>(v & ~0xFFFFF000);
  if (add >= 0x800) {
    ++base;
    add = -(0x1000 - add);
  }

  uint32_t code[2];
  {
    Assembler::RegisterOperand<Assembler::RdMarker, Assembler::Register> rd(
        Assembler::TMP_GENERIC_REGISTER);
    Assembler::UImmediate imm(base << 12);
    code[0] = op | rd.EncodeImmediate() | imm.EncodedValue();
  }
  {
    Assembler::RegisterOperand<Assembler::RdMarker, Assembler::Register> rd(
        Assembler::zero);
    Assembler::RegisterOperand<Assembler::Rs1Marker, Assembler::Register> rs1(
        Assembler::TMP_GENERIC_REGISTER);
    Assembler::IImmediate imm(add);
    code[1] = 0x67 | rd.EncodeImmediate() | rs1.EncodeImmediate() |
              imm.EncodedValue();
  }
  return detail::writeTargetCode(address, code, sizeof(code), false);
}

TrampolineType Trampoline::GetSuggestedTrampolineType(func_t address,
                                                      void* target) {
  auto a = reinterpret_cast<uintptr_t>(address);
  auto b = reinterpret_cast<uintptr_t>(target);
  auto off = static_cast<intptr_t>(b - a);

  if (off >= -0xFFFFE && off <= 0xFFFFE) {
    return TrampolineType::kPC20;
  } else if (b < 0x7FFFF800) {
    return TrampolineType::kVA32;
  } else if (off > 0 && off < 0x7FFFF800) {
    return TrampolineType::kPC32;
  } else {
    return TrampolineType::kWide;
  }
}

int Trampoline::GetFirstTrampolineSize(TrampolineType type) {
  switch (type) {
    case TrampolineType::kPC20:
      return 4;
    case TrampolineType::kPC32:
    case TrampolineType::kVA32:
      return 8;
    default:
      return 24;
  }
}

bool Trampoline::WriteFirstTrampoline(func_t address, void* target,
                                      TrampolineType type) {
  size_t size = 0;
  bool copied = false;

  switch (type) {
    case TrampolineType::kPC20: {
      size = 4;
      auto off = reinterpret_cast<intptr_t>(target) -
                 reinterpret_cast<intptr_t>(address);
      if (off >= -0xFFFFE && off <= 0xFFFFE) {
        Assembler::RegisterOperand<Assembler::RdMarker, Assembler::Register> rd(
            Assembler::zero);
        Assembler::JImmediate imm(off);
        uint32_t code = 0x6f | rd.EncodeImmediate() | imm.EncodedValue();
        copied = detail::writeTargetCode(address, &code, sizeof(code), false);
      } else {
        return false;
      }
    } break;

    case TrampolineType::kPC32: {
      size = 8;
      auto off = reinterpret_cast<intptr_t>(target) -
                 reinterpret_cast<intptr_t>(address);
      if (off > 0 && off < 0x7FFFF800) {
        copied = Write32BitJumpInstruction(0x17, address,
                                           static_cast<uint32_t>(off));
      } else {
        return false;
      }
    } break;

    case TrampolineType::kVA32: {
      size = 8;
      auto addr = reinterpret_cast<uintptr_t>(target);
      if (addr < 0x7FFFF800) {
        copied = Write32BitJumpInstruction(0x37, address,
                                           static_cast<uint32_t>(addr));
      } else {
        return false;
      }
    } break;

    default: {
      const uintptr_t addr_val = reinterpret_cast<uintptr_t>(address);
      const size_t lit_off = 10u + ((8u - ((addr_val + 10u) & 7u)) & 7u);
      uint8_t buf[24] = {};
      const uint32_t auipc = 0x00000e17u;
      const uint32_t ld_insn =
          0x000e3e03u | (static_cast<uint32_t>(lit_off) << 20);
      const uint16_t jr_t3 = 0x8e02u;
      const uint16_t c_nop = 0x0001u;
      memcpy(buf + 0, &auipc, sizeof(auipc));
      memcpy(buf + 4, &ld_insn, sizeof(ld_insn));
      memcpy(buf + 8, &jr_t3, sizeof(jr_t3));
      for (size_t pad = 10; pad + 2 <= lit_off; pad += 2) {
        memcpy(buf + pad, &c_nop, sizeof(c_nop));
      }
      memcpy(buf + lit_off, &target, sizeof(target));
      size = lit_off + sizeof(target);
      copied = detail::writeTargetCode(address, buf, size, false);
    } break;
  }

  return copied;
}

std::tuple<void*, bool> Trampoline::AllocSecondTrampoline(func_t address) {
  auto [code, code_size] = GetSecondTrampoline();
  auto size = code_size + sizeof(TrampolineData);
  uintptr_t start = 0, end = 0;

  bool is_user_alloc = false;
  void* trampoline = nullptr;
  auto* ta = GetTrampolineAllocator();

  const uintptr_t addr_val = reinterpret_cast<uintptr_t>(address);
  switch (ta->type) {
    case TrampolineType::kPC20:
      start = addr_val > 0xFFFFEu ? (addr_val - 0xFFFFEu) : 0;
      end = (addr_val <= UINTPTR_MAX - 0xFFFFEu) ? (addr_val + 0xFFFFEu)
                                                 : UINTPTR_MAX;
      break;
    case TrampolineType::kPC32:
      start = addr_val;
      end = (addr_val <= UINTPTR_MAX - 0x7FFFF800u) ? (addr_val + 0x7FFFF800u)
                                                    : UINTPTR_MAX;
      break;
    case TrampolineType::kVA32:
      end = 0x7FFFF800u;
      break;
    case TrampolineType::kCustom:
      trampoline = ta->custom_alloc(address, size, ta->data);
      is_user_alloc = trampoline != nullptr;
      break;
    default:
      break;
  }

  if (!trampoline) {
    if (start || end) {
      trampoline = Memory::Alloc(size, start, end);
      if (!trampoline) [[unlikely]] {
        trampoline = Memory::Alloc(size);
      }
    } else {
      trampoline = Memory::Alloc(size);
    }
    if (!trampoline) [[unlikely]] {
      return {};
    }
  }

  bool init_ok = false;
  {
    detail::t_memory_protect_failed = false;
    ScopedWritableAllocatedMemory unused(is_user_alloc ? nullptr : trampoline);
    if (!detail::t_memory_protect_failed) {
      memcpy(trampoline, code, code_size);
      memset(static_cast<uint8_t*>(trampoline) + code_size, 0,
             sizeof(TrampolineData));
      __builtin___clear_cache(static_cast<char*>(trampoline),
                              static_cast<char*>(trampoline) + code_size);
      init_ok = true;
    }
  }
  if (!init_ok || detail::t_memory_protect_failed) {
    if (is_user_alloc && ta->custom_free) {
      ta->custom_free(trampoline, ta->data);
    } else if (!is_user_alloc) {
      Memory::Free(trampoline);
    }
    return {};
  }

  return {trampoline, is_user_alloc};
}

TrampolineData* Trampoline::GetTrampolineData(void* trampoline) {
  return reinterpret_cast<TrampolineData*>(static_cast<uint8_t*>(trampoline) +
                                           std::get<1>(GetSecondTrampoline()));
}

extern "C" void ASM_LABEL(trampoline)();
extern "C" void ASM_LABEL(trampoline_end)();

std::tuple<const void*, size_t> Trampoline::GetSecondTrampoline() {
  return {reinterpret_cast<const void*>(ASM_LABEL(trampoline)),
          reinterpret_cast<size_t>(ASM_LABEL(trampoline_end)) -
              reinterpret_cast<size_t>(ASM_LABEL(trampoline))};
}

}  // namespace rv64hook

#pragma clang diagnostic pop
