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

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace znn {
namespace hook {
namespace prologue {

inline bool isArm64Trap(uint32_t w) {
  if ((w & 0xFFFF0000u) == 0x00000000u) return true;  // UDF
  if ((w & 0xFFE0001Fu) == 0xD4200000u) return true;  // BRK
  if ((w & 0xFFE0001Fu) == 0xD4400000u) return true;  // HLT
  return false;
}

inline bool isArm64EarlyTerminatorOrTrap(uint32_t w) {
  if ((w & 0xFFFFFC1Fu) == 0xD65F0000u) return true;      // RET
  if (w == 0xD65F0BFFu || w == 0xD65F0FFFu) return true;  // RETAA / RETAB
  if ((w & 0xFC000000u) == 0x14000000u) return true;      // B
  if ((w & 0xFFFFFC1Fu) == 0xD61F0000u) return true;      // BR Xn
  if ((w & 0xFFFFF81Fu) == 0xD61F081Fu) return true;      // BRAAZ / BRABZ
  if ((w & 0xFFFFF800u) == 0xD71F0800u) return true;      // BRAA / BRAB
  return isArm64Trap(w);
}

inline bool isArm64BcCond(uint32_t w) {
  return (w & 0xFF000010u) == 0x54000010u;
}

inline bool isArm64BtiCallLandingPad(uint32_t w) {
  return w == 0xD503245Fu || w == 0xD50324DFu || w == 0xD503233Fu ||
         w == 0xD503237Fu;
}

inline bool decodeArm64PcBranchTarget(uintptr_t insn_pc, uint32_t w,
                                      uintptr_t* out_target) {
  int64_t off = 0;
  if ((w & 0x7C000000u) == 0x14000000u) {
    int32_t imm26 = static_cast<int32_t>(w & 0x03FFFFFFu);
    imm26 = (imm26 << 6) >> 6;
    off = static_cast<int64_t>(imm26) * 4;
  } else if ((w & 0xFF000000u) == 0x54000000u ||
             (w & 0x7E000000u) == 0x34000000u) {
    int32_t imm19 = static_cast<int32_t>((w >> 5) & 0x7FFFFu);
    imm19 = (imm19 << 13) >> 13;
    off = static_cast<int64_t>(imm19) * 4;
  } else if ((w & 0x7E000000u) == 0x36000000u) {
    int32_t imm14 = static_cast<int32_t>((w >> 5) & 0x3FFFu);
    imm14 = (imm14 << 18) >> 18;
    off = static_cast<int64_t>(imm14) * 4;
  } else {
    return false;
  }
  if (out_target) {
    *out_target = static_cast<uintptr_t>(static_cast<int64_t>(insn_pc) + off);
  }
  return true;
}

inline bool isArm64InsnTouchingGpr(uint32_t w, uint32_t reg) {
  // System hints (0xD503201F .. 0xD5032FFF): distinguish PAC/AUT hints touching
  // X16/X17 or X30 from pure hints (NOP, YIELD, WFE, WFI, SEV, BTI, etc.).
  if ((w & 0xFFFFF01Fu) == 0xD503201Fu) {
    const uint32_t crm_op2 = (w >> 5) & 0x7Fu;
    if (crm_op2 == 8u || crm_op2 == 10u || crm_op2 == 12u || crm_op2 == 14u) {
      return reg == 16u ||
             reg == 17u;  // PACIA1716/PACIB1716/AUTIA1716/AUTIB1716
    }
    if (crm_op2 == 7u || (crm_op2 >= 24u && crm_op2 <= 31u)) {
      return reg == 30u;  // XPACLRI / PACIAZ..AUTIBSP
    }
    return false;
  }
  if ((w & 0xFFFFF000u) == 0xD5033000u) return false;  // DSB/DMB/ISB/CLREX
  if ((w & 0xFC000000u) == 0x14000000u) return false;  // B imm26
  if ((w & 0xFC000000u) == 0x94000000u)
    return reg == 30u;                                 // BL imm26 writes X30
  if ((w & 0xFF000000u) == 0x54000000u) return false;  // B.cond / BC.cond
  const uint32_t op0 = (w >> 25) & 0xFu;
  const uint32_t rt = w & 0x1Fu;
  const uint32_t rn = (w >> 5) & 0x1Fu;
  const uint32_t rt2 = (w >> 10) & 0x1Fu;
  const uint32_t rm = (w >> 16) & 0x1Fu;
  // SVE (0010): conservatively treat Rd/Rn/Rm fields as GPR candidates
  if (op0 == 0x2u) {
    return rt == reg || rn == reg || rm == reg;
  }
  // Data Processing - Immediate (100x): Rd=[4:0], Rn=[9:5], plus Rm=[20:16] on
  // EXTR
  if ((op0 & 0xEu) == 0x8u) {
    if (rt == reg) return true;
    if ((w & 0x1F000000u) == 0x10000000u) return false;  // ADR/ADRP
    if ((w & 0x1F800000u) == 0x12800000u) return false;  // MOVN/MOVZ/MOVK
    if ((w & 0x7F800000u) == 0x13800000u && rm == reg) return true;  // EXTR
    return rn == reg;
  }
  // Branches / System / Exception (101x)
  if ((op0 & 0xEu) == 0xAu) {
    if ((w & 0x7E000000u) == 0x34000000u || (w & 0x7E000000u) == 0x36000000u) {
      return rt == reg;  // CBZ/CBNZ/TBZ/TBNZ
    }
    if ((w & 0xFE000000u) == 0xD6000000u) {
      if (((w & 0xFFFFFC1Fu) == 0xD63F0000u ||
           (w & 0xFFFFF800u) == 0xD73F0800u ||
           (w & 0xFFFFF81Fu) == 0xD63F081Fu) &&
          reg == 30u) {
        return true;  // BLR / BLRAA* / BLRAB* write X30
      }
      return rn == reg || rt == reg;  // BR/BLR/RET/PAC-branch
    }
    if ((w & 0xFFC00000u) == 0xD5000000u) {
      return rt == reg;  // MRS/MSR/SYS
    }
    return false;
  }
  // Loads and Stores (x1x0)
  if ((op0 & 0x5u) == 0x4u) {
    // Load literal has no Rn field; bits [23:5] are imm19.
    if ((w & 0x3B000000u) == 0x18000000u) {
      if ((w & 0x04000000u) != 0u) return false;
      if ((w & 0xFF000000u) == 0xD8000000u) return false;
      return rt == reg;
    }
    if (rn == reg) return true;
    // SIMD&FP Loads and Stores (V=1, bit 26 == 1): Rt/Rt2 are vector regs; only
    // Rn (checked above) and Rm on register-offset / AdvSIMD post-index are
    // GPRs.
    if ((w & 0x04000000u) != 0u) {
      if ((w & 0x3B200C00u) == 0x38200800u && rm == reg) return true;
      if (((w & 0xBF800000u) == 0x0C800000u ||
           (w & 0xBF800000u) == 0x0D800000u) &&
          rm != 31u && rm == reg) {
        return true;
      }
      return false;
    }
    // CASP/CASPA/CASPL/CASPAL Xt, Xt+1, Xs, Xs+1, [Xn]
    if ((w & 0xBFA00000u) == 0x08200000u) {
      return (rt | 1u) == (reg | 1u) || (rm | 1u) == (reg | 1u);
    }
    // Load/Store pair (GPR: V=0)
    if ((w & 0x3B000000u) == 0x28000000u) {
      return rt == reg || rt2 == reg;
    }
    // Load/Store register (unsigned imm / unscaled / pre / post / reg offset /
    // LSE atomics / PAC load)
    if ((w & 0x3B000000u) == 0x38000000u || (w & 0x3B000000u) == 0x39000000u) {
      if (rt == reg) return true;
      if ((w & 0x3B200000u) == 0x38200000u && rm == reg) return true;
      return false;
    }
    // Conservative check for exclusives / LDAPR / memory copy-set
    return rt == reg || rm == reg || rt2 == reg;
  }
  // Data Processing - Register (x101)
  if ((op0 & 0x7u) == 0x5u) {
    return rt == reg || rn == reg || rm == reg || rt2 == reg;
  }
  // SIMD / FP (x111): scalar FP<->GPR / fixed-point (0x1E000000) and AdvSIMD
  // GPR copy DUP/INS/SMOV/UMOV (0x0E000400)
  if ((op0 & 0x7u) == 0x7u) {
    if ((w & 0x5F000000u) == 0x1E000000u) {
      return rt == reg || rn == reg;
    }
    if ((w & 0x9FE00400u) == 0x0E000400u) {
      return rt == reg || rn == reg;
    }
  }
  return false;
}

inline bool isSafeArm32A32Insn(uint32_t w) {
  if ((w >> 28) == 0xFu) {
    if ((w & 0xFE000000u) == 0xFA000000u) return false;  // BLX imm
    if ((w & 0xFE000000u) == 0xF8000000u) return false;  // RFE / SRS
    if ((w & 0xFFF10020u) == 0xF1000000u) return false;  // CPS
    if ((w & 0xFFF000F0u) == 0xF7F000F0u)
      return false;  // Permanently UNDEFINED
    if ((w & 0xF8000000u) == 0xF0000000u && ((w >> 16) & 0xFu) == 15u) {
      return false;  // PLD / PLDW / PLI [PC, ...]
    }
    if (((w >> 25) & 0x7u) == 6u && ((w >> 16) & 0xFu) == 15u) {
      return false;  // LDC2 / STC2 literal [PC, ...]
    }
    return true;
  }
  if ((w & 0x0E000000u) == 0x0A000000u) return false;  // B / BL
  if ((w & 0x0F000000u) == 0x0F000000u) return false;  // SVC
  if ((w & 0xFFF000F0u) == 0xE1000070u) return false;  // HLT
  if ((w & 0x0FFFFFF0u) == 0x012FFF10u || (w & 0x0FFFFFF0u) == 0x012FFF20u ||
      (w & 0x0FFFFFF0u) == 0x012FFF30u) {
    return false;  // BX / BXJ / BLX reg
  }
  if ((w & 0x0FF000F0u) == 0x07F000F0u || (w & 0x0FF000F0u) == 0x01200070u) {
    return false;  // UDF / BKPT
  }
  const uint32_t op_class = (w >> 25) & 0x7u;
  if (op_class == 6u) {
    // LDC / STC / VLDR / VSTR literal [PC, #imm]
    if (((w >> 16) & 0xFu) == 15u) return false;
    return true;
  }
  if (op_class == 7u) {
    // Coprocessor / VFP data processing & register transfers
    if ((w & 0x00000010u) != 0u && ((w >> 12) & 0xFu) == 15u &&
        ((w >> 8) & 0xEu) != 0xAu) {
      return false;
    }
    return true;
  }
  if (op_class == 4u) {
    // LDM / STM / PUSH / POP
    if (((w >> 16) & 0xFu) == 15u || (w & 0x8000u) != 0u) return false;
    return true;
  }
  if (op_class == 2u || op_class == 3u) {
    if (op_class == 3u && (w & 0x10u) != 0u) {
      // Media instructions:
      // - Word multiply / SDIV / UDIV / USAD8 (0x07000010..0x077FFF10 and
      //   0x07800010): Rd is [19:16], Ra is [15:12] (0xF = no accumulate),
      //   Rm is [11:8], Rn is [3:0].
      if ((w & 0x0F800010u) == 0x07000010u ||
          (w & 0x0FF000F0u) == 0x07800010u) {
        if (((w >> 16) & 0xFu) == 15u || ((w >> 8) & 0xFu) == 15u ||
            (w & 0xFu) == 15u) {
          return false;
        }
        return true;
      }
      // - BFI / BFC (0x07C00010): Rd=[15:12], Rn=[3:0] (15 encodes BFC).
      if ((w & 0x0FE00070u) == 0x07C00010u) {
        return ((w >> 12) & 0xFu) != 15u;
      }
      // - SBFX / UBFX / PKH / SXTB / UXTB / REV / RBIT / SSAT / USAT / SEL:
      //   Rd=[15:12], source Rm/Rn=[3:0] ([19:16] may be widthm1/sat_imm/0xF).
      return ((w >> 12) & 0xFu) != 15u && (w & 0xFu) != 15u;
    }
    if (((w >> 16) & 0xFu) == 15u || ((w >> 12) & 0xFu) == 15u) return false;
    if (op_class == 3u && (w & 0xFu) == 15u) return false;
    return true;
  }
  // op_class == 0 or 1: Hints, MOVW/MOVT, CLZ, MRS/MSR, DP, Multiply, Extra L/S
  if ((w & 0x0FFFFFF0u) == 0x0320F000u) {
    return true;  // NOP / YIELD / WFE / WFI / SEV
  }
  if ((w & 0x0FB00000u) == 0x03000000u) {
    // MOVW / MOVT: [19:16] and [11:0] are imm16, only [15:12] is Rd.
    return ((w >> 12) & 0xFu) != 15u;
  }
  if ((w & 0x0FFF0FF0u) == 0x016F0F10u) {
    // CLZ: [19:16] and [11:8] are fixed 0xF; Rd=[15:12], Rm=[3:0].
    return ((w >> 12) & 0xFu) != 15u && (w & 0xFu) != 15u;
  }
  if ((w & 0x0FBF0FFFu) == 0x010F0000u) {
    // MRS Rd, CPSR/SPSR: [19:16] is fixed 0xF.
    return ((w >> 12) & 0xFu) != 15u;
  }
  if (((w >> 16) & 0xFu) == 15u || ((w >> 12) & 0xFu) == 15u) return false;
  if (op_class == 0u) {
    if ((w & 0x0E1000D0u) == 0x000000D0u) {
      // LDRD / STRD: Rt must be even and != 14 (since Rt2 = Rt + 1 == PC)
      const uint32_t rt = (w >> 12) & 0xFu;
      if ((rt & 1u) != 0u || rt == 14u) return false;
      if ((w & 0x00400000u) == 0u && (w & 0xFu) == 15u) return false;
      return true;
    }
    if ((w & 0xFu) == 15u) return false;
    if ((w & 0x90u) == 0x10u && ((w >> 8) & 0xFu) == 15u) return false;
  }
  return true;
}

inline bool isSafeThumbPrologueHalfwords(const uint16_t* hw, size_t min_hw,
                                         size_t buf_hw) {
  if (buf_hw < min_hw) return false;
  size_t off = 0;
  while (off < min_hw) {
    if (off >= buf_hw) return false;
    const uint16_t h0 = hw[off];
    const bool is_32bit = (h0 & 0xF800u) == 0xE800u ||
                          (h0 & 0xF800u) == 0xF000u ||
                          (h0 & 0xF800u) == 0xF800u;
    if (!is_32bit) {
      if ((h0 & 0xF000u) == 0xD000u) return false;  // B<cond> / UDF / SVC
      if ((h0 & 0xF800u) == 0xE000u) return false;  // B imm11
      if ((h0 & 0xF500u) == 0xB100u) return false;  // CBZ / CBNZ
      if ((h0 & 0xFF00u) == 0xBD00u) return false;  // POP {..., pc}
      if ((h0 & 0xFF00u) == 0xBF00u && (h0 & 0xFu) != 0u) {
        return false;  // IT block
      }
      if ((h0 & 0xFF00u) == 0xDE00u || (h0 & 0xFF00u) == 0xBE00u) {
        return false;  // UDF / BKPT
      }
      if ((h0 & 0xF800u) == 0x4800u) return false;  // T16 LDR literal
      if ((h0 & 0xF800u) == 0xA000u) return false;  // T16 ADR
      if ((h0 & 0xFC00u) == 0x4400u &&
          (((h0 >> 3) & 0xFu) == 15u ||
           (((h0 & 0x80u) >> 4) | (h0 & 7u)) == 15u)) {
        return false;
      }
      if ((h0 & 0xFF00u) == 0x4700u) return false;  // BX / BLX
      off += 1;
    } else {
      if (off + 1u >= buf_hw) return false;
      const uint16_t h1 = hw[off + 1];
      if ((h0 & 0xF800u) == 0xF000u && (h1 & 0x8000u) != 0u) {
        return false;  // B.W / B<cond>.W / BL / BLX / UDF.W
      }
      if ((h0 & 0xFF7Fu) == 0xF85Fu) return false;  // LDR.W literal
      if ((h0 & 0xFE7Fu) == 0xF81Fu) return false;  // LDRB.W / LDRSB.W literal
      if ((h0 & 0xFE7Fu) == 0xF83Fu) return false;  // LDRH.W / LDRSH.W literal
      if (((h0 & 0xFBFFu) == 0xF20Fu || (h0 & 0xFBFFu) == 0xF2AFu) &&
          (h1 & 0x8000u) == 0x0000u) {
        return false;  // ADR.W
      }
      if ((h0 & 0xFF7Fu) == 0xE95Fu) return false;  // LDRD literal
      if ((h0 & 0xEF3Fu) == 0xED1Fu) {
        return false;  // VLDR.16/32/64 & LDC/LDC2 literal
      }
      if ((h0 & 0xFFF0u) == 0xE8D0u && (h1 & 0xFFE0u) == 0xF000u) {
        return false;  // TBB / TBH [Rn, Rm] for all Rn
      }
      if (((h0 & 0xFFF0u) == 0xF8D0u || (h0 & 0xFFF0u) == 0xF850u) &&
          ((h1 >> 12) & 0xFu) == 15u) {
        return false;  // LDR.W pc, [Rn, ...]
      }
      if (h0 == 0xF3DEu && (h1 & 0xFF00u) == 0x8F00u) {
        return false;  // SUBS pc, lr, #imm8
      }
      if ((h0 & 0xFE40u) == 0xE800u && (h1 & 0x8000u) != 0u) {
        return false;  // LDM.W / STM.W / POP.W / PUSH.W {..., pc}
      }
      if ((h0 & 0xFFF0u) == 0xF7F0u && (h1 & 0xF000u) == 0xA000u) {
        return false;  // UDF.W
      }
      off += 2;
    }
  }
  return true;
}

inline bool isThumbPrologueTouchingGpr(const uint16_t* hw, size_t min_hw,
                                       size_t buf_hw, uint32_t reg) {
  if (buf_hw < min_hw) return true;
  size_t off = 0;
  while (off < min_hw) {
    if (off >= buf_hw) return true;
    const uint16_t h0 = hw[off];
    const bool is_32bit = (h0 & 0xF800u) == 0xE800u ||
                          (h0 & 0xF800u) == 0xF000u ||
                          (h0 & 0xF800u) == 0xF800u;
    if (!is_32bit) {
      if ((h0 & 0xFC00u) == 0x4400u) {
        const uint32_t rm = (h0 >> 3) & 0xFu;
        const uint32_t rdn = (((h0 & 0x80u) >> 4) | (h0 & 7u));
        if (rm == reg || rdn == reg) return true;
      } else if ((h0 & 0xFF00u) == 0x4700u) {
        if (((h0 >> 3) & 0xFu) == reg) return true;
      } else if (reg < 8u) {
        return true;
      }
      off += 1;
    } else {
      if (off + 1u >= buf_hw) return true;
      const uint16_t h1 = hw[off + 1];
      if ((h0 & 0xFFF0u) == 0xF3B0u && (h1 & 0xD000u) == 0x8000u) {
        off += 2;  // NOP.W / DMB / DSB / ISB
        continue;
      }
      if ((h0 & 0xEF00u) == 0xEF00u) {
        off += 2;  // Pure AdvSIMD vector data processing
        continue;
      }
      if ((h0 & 0xFE40u) == 0xE800u) {
        if ((h0 & 0xFu) == reg || (h1 & (1u << reg)) != 0u) return true;
        off += 2;
        continue;
      }
      if ((h0 & 0xFB70u) == 0xF240u && (h1 & 0x8000u) == 0u) {
        // MOVW / MOVT: h0[3:0] is imm4, only Rd=h1[11:8] is GPR
        if (((h1 >> 8) & 0xFu) == reg) return true;
        off += 2;
        continue;
      }
      if ((h0 & 0xFB00u) == 0xF000u && (h1 & 0x8000u) == 0u) {
        // Modified-immediate DP: Rn=h0[3:0] (15 = none), Rd=h1[11:8]
        const uint32_t rn = h0 & 0xFu;
        const uint32_t rd = (h1 >> 8) & 0xFu;
        if ((rn != 15u && rn == reg) || (rd != 15u && rd == reg)) return true;
        off += 2;
        continue;
      }
      if ((h0 & 0xEE00u) == 0xEC00u) {
        if ((h0 & 0xFu) == reg || ((h1 >> 12) & 0xFu) == reg) return true;
        off += 2;
        continue;
      }
      if ((h0 & 0xFu) == reg || ((h1 >> 12) & 0xFu) == reg ||
          ((h1 >> 8) & 0xFu) == reg || (h1 & 0xFu) == reg) {
        return true;
      }
      off += 2;
    }
  }
  return false;
}

inline bool isSafeRv64PrologueBytes(const uint8_t* raw, size_t max_bytes = 24u,
                                    size_t buf_bytes = 32u) {
  constexpr uint32_t kScratchT3 = 28u;
  size_t off = 0;
  while (off < max_bytes) {
    if (off + 2u > buf_bytes) return false;
    uint16_t hw = 0;
    std::memcpy(&hw, raw + off, sizeof(hw));
    if (hw == 0u) return false;
    const uint16_t quad = hw & 0x3u;
    if (quad != 0x3u) {
      if (hw != 0x0001u &&
          ((hw & 0xEF83u) == 0x0001u || (hw & 0xF07Fu) == 0x0001u)) {
        return false;  // Non-standard c.nop / c.addi rd, 0 HINT
      }
      if (hw == 0x9002u) return false;  // c.ebreak
      const uint16_t funct3 = static_cast<uint16_t>((hw >> 13) & 0x7u);
      const uint32_t rd_rs1 = static_cast<uint32_t>((hw >> 7) & 0x1Fu);
      const uint32_t rs2 = static_cast<uint32_t>((hw >> 2) & 0x1Fu);
      if (quad == 1u && (funct3 == 5u || funct3 == 6u || funct3 == 7u)) {
        return false;  // c.j / c.beqz / c.bnez
      }
      if (quad == 2u && funct3 == 4u) {
        const bool bit12 = ((hw >> 12) & 1u) != 0u;
        if (rs2 == 0u) {
          if (!bit12) return false;                // c.jr rs1
          if (rd_rs1 == kScratchT3) return false;  // c.jalr t3
        } else {
          if (rs2 == kScratchT3 || rd_rs1 == kScratchT3) return false;
        }
      } else if (quad == 2u && (funct3 == 6u || funct3 == 7u)) {
        if (rs2 == kScratchT3) return false;  // c.swsp / c.sdsp
      } else if (quad == 2u && (funct3 == 0u || funct3 == 2u || funct3 == 3u)) {
        if (rd_rs1 == kScratchT3) return false;  // c.slli / c.lwsp / c.ldsp
      } else if (quad == 1u && funct3 <= 3u) {
        if (rd_rs1 == kScratchT3) return false;  // c.addi/addiw/li/lui
      }
      off += 2u;
      continue;
    }

    if (off + 4u > buf_bytes) return false;
    uint32_t insn = 0;
    std::memcpy(&insn, raw + off, sizeof(insn));
    const uint32_t opcode = insn & 0x7Fu;
    const uint32_t rd = (insn >> 7) & 0x1Fu;
    const uint32_t funct3 = (insn >> 12) & 0x7u;
    const uint32_t rs1 = (insn >> 15) & 0x1Fu;
    const uint32_t rs2 = (insn >> 20) & 0x1Fu;
    const uint32_t funct7 = (insn >> 25) & 0x7Fu;

    if (opcode == 0x63u) return false;                  // B*
    if (opcode == 0x6Fu && rd == 0u) return false;      // JAL x0
    if (opcode == 0x67u && rd == 0u) return false;      // JALR x0
    if (opcode == 0x17u && rd == 0u) return false;      // AUIPC x0
    if (opcode == 0x73u && funct3 == 0u) return false;  // ECALL / EBREAK / priv
    if (opcode == 0x6Fu) {
      int32_t imm = static_cast<int32_t>(
          (((insn >> 31) & 1u) << 20) | (((insn >> 12) & 0xFFu) << 12) |
          (((insn >> 20) & 1u) << 11) | (((insn >> 21) & 0x3FFu) << 1));
      imm = (imm << 11) >> 11;
      const int64_t dst_off = static_cast<int64_t>(off) + imm;
      // Relocator can overrun max_bytes by up to 2 bytes if a 4-byte
      // instruction starts at offset max_bytes - 2.
      if (dst_off >= 0 && dst_off < static_cast<int64_t>(max_bytes + 2u)) {
        return false;
      }
    }

    const uint32_t fp_op = funct7 >> 2;
    const bool opfp_reads_gpr =
        (opcode == 0x53u && (fp_op == 0x1Au || fp_op == 0x1Eu));
    const bool opfp_writes_gpr =
        (opcode == 0x53u &&
         (fp_op == 0x18u || fp_op == 0x1Cu || fp_op == 0x14u));
    const bool opv_reads_rs1 =
        (opcode == 0x57u && (funct3 == 4u || funct3 == 6u || funct3 == 7u));
    const bool opv_reads_rs2 =
        (opcode == 0x57u && funct3 == 7u && ((insn >> 30) & 0x3u) == 2u);
    const bool rvv_strided_uses_rs2 =
        ((opcode == 0x07u || opcode == 0x27u) && ((insn >> 26) & 0x3u) == 2u);
    const bool opv_writes_gpr =
        (opcode == 0x57u &&
         (funct3 == 7u || (funct3 == 2u && ((insn >> 26) & 0x3Fu) == 0x10u &&
                           (rs1 == 0u || rs1 == 16u || rs1 == 17u))));

    const bool uses_rs1 =
        (opcode == 0x03u || opcode == 0x07u || opcode == 0x13u ||
         opcode == 0x1Bu || opcode == 0x23u || opcode == 0x27u ||
         opcode == 0x2Fu || opcode == 0x33u || opcode == 0x3Bu ||
         opcode == 0x67u || opfp_reads_gpr || opv_reads_rs1 ||
         (opcode == 0x73u && (funct3 & 0x4u) == 0u));
    const bool uses_rs2 =
        (opcode == 0x23u || opcode == 0x2Fu || opcode == 0x33u ||
         opcode == 0x3Bu || opv_reads_rs2 || rvv_strided_uses_rs2);
    const bool writes_gpr_rd =
        (opcode == 0x03u || opcode == 0x13u || opcode == 0x17u ||
         opcode == 0x1Bu || opcode == 0x2Fu || opcode == 0x33u ||
         opcode == 0x37u || opcode == 0x3Bu || opcode == 0x67u ||
         opcode == 0x6Fu || opfp_writes_gpr || opv_writes_gpr ||
         (opcode == 0x73u && funct3 != 0u));

    if ((uses_rs1 && rs1 == kScratchT3) || (uses_rs2 && rs2 == kScratchT3) ||
        (writes_gpr_rd && rd == kScratchT3)) {
      return false;
    }
    off += 4u;
  }
  return true;
}

inline bool decodeSafeX8664Insn(const uint8_t* code, size_t max_len,
                                size_t* out_len) {
  if (max_len > 15u) max_len = 15u;
  size_t pos = 0;
  bool operand_16 = false;
  bool has_rex_w = false;
  bool has_lock = false;
  bool has_f2 = false;
  bool has_f3 = false;
  bool has_other_prefix = false;
  while (pos < max_len) {
    const uint8_t b = code[pos];
    if (b == 0x66u) {
      operand_16 = true;
      ++pos;
      continue;
    }
    if (b == 0xF0u) {
      has_lock = true;
      ++pos;
      continue;
    }
    if (b == 0xF2u) {
      has_f2 = true;
      ++pos;
      continue;
    }
    if (b == 0xF3u) {
      has_f3 = true;
      ++pos;
      continue;
    }
    if (b == 0x2Eu || b == 0x3Eu || b == 0x26u || b == 0x36u || b == 0x64u ||
        b == 0x65u) {
      has_other_prefix = true;
      ++pos;
      continue;
    }
    break;
  }
  bool has_rex = false;
  if (pos < max_len && code[pos] >= 0x40u && code[pos] <= 0x4Fu) {
    has_rex = true;
    has_rex_w = (code[pos] & 0x08u) != 0u;
    ++pos;
  }
  if (pos >= max_len) return false;
  const uint8_t op = code[pos++];

  if (op == 0x0Fu) {
    // Exact 4-byte ENDBR64 (F3 0F 1E FA) / ENDBR32 (F3 0F 1E FB) only
    if (pos == 2u && code[0] == 0xF3u && !has_lock && !has_f2 && !operand_16 &&
        !has_other_prefix && !has_rex && pos + 2u <= max_len &&
        code[pos] == 0x1Eu &&
        (code[pos + 1u] == 0xFAu || code[pos + 1u] == 0xFBu)) {
      *out_len = pos + 2u;
      return true;
    }
    return false;
  }
  if (has_f2 || (has_f3 && op != 0x90u)) {
    return false;
  }
  if (op == 0xC2u || op == 0xC3u || op == 0xCAu || op == 0xCBu || op == 0xCCu ||
      op == 0xCDu || op == 0xCEu || op == 0xCFu || op == 0xE8u || op == 0xE9u ||
      op == 0xEBu) {
    return false;
  }
  if (op == 0x90u || (op >= 0x50u && op <= 0x5Fu)) {
    if (has_lock) return false;
    *out_len = pos;
    return true;
  }
  if (op == 0xB8u || op == 0xB9u || op == 0xBAu || op == 0xBBu || op == 0xBCu ||
      op == 0xBDu || op == 0xBEu || op == 0xBFu) {
    if (has_lock) return false;
    const size_t imm_size = has_rex_w ? 8u : (operand_16 ? 2u : 4u);
    if (pos + imm_size > max_len) return false;
    *out_len = pos + imm_size;
    return true;
  }

  auto decodeModRm = [&](size_t imm_size, bool lock_allowed) -> bool {
    if (pos >= max_len) return false;
    const uint8_t modrm = code[pos++];
    const uint8_t mod = static_cast<uint8_t>((modrm >> 6) & 3u);
    const uint8_t reg_op = static_cast<uint8_t>((modrm >> 3) & 7u);
    const uint8_t rm = static_cast<uint8_t>(modrm & 7u);
    if (op == 0x8Du && mod == 3u) return false;  // LEA reg, reg is #UD
    if (has_lock) {
      if (!lock_allowed || mod == 3u) return false;
      if ((op == 0x81u || op == 0x83u) && reg_op == 7u) return false;  // CMP
    }
    if (mod == 0u && rm == 5u) return false;  // RIP-relative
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

  if (op == 0x01u || op == 0x29u || op == 0x31u) {
    return decodeModRm(0u, true);
  }
  if (op == 0x89u || op == 0x8Bu || op == 0x8Du || op == 0x33u || op == 0x2Bu ||
      op == 0x03u || op == 0x85u || op == 0x39u || op == 0x3Bu) {
    return decodeModRm(0u, false);
  }
  if (op == 0x83u) {
    return decodeModRm(1u, true);
  }
  if (op == 0xC1u) {
    return decodeModRm(1u, false);
  }
  if (op == 0x81u) {
    const size_t imm_size = (operand_16 && !has_rex_w) ? 2u : 4u;
    return decodeModRm(imm_size, true);
  }
  if (op == 0xC7u) {
    if (pos >= max_len || ((code[pos] >> 3) & 7u) != 0u) {
      return false;  // Reject XBEGIN rel32 (C7 F8) and non-MOV /0 encodings
    }
    const size_t imm_size = (operand_16 && !has_rex_w) ? 2u : 4u;
    return decodeModRm(imm_size, false);
  }
  return false;
}

}  // namespace prologue
}  // namespace hook
}  // namespace znn
