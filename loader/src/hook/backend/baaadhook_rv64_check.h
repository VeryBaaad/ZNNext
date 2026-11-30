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

#if defined(__riscv) && (__riscv_xlen == 64)

#include <cstddef>
#include <cstdint>

namespace znn::hook::backend::baaad_rv64 {

inline bool isSafePrologue(uintptr_t code_addr, size_t readable_bytes,
                           size_t* out_patch_bytes) {
  if ((code_addr & 1u) != 0) return false;
  const size_t min_bytes = (code_addr & 3u) == 0 ? 4u : 6u;
  if (readable_bytes < min_bytes) return false;
  const auto* bytes = reinterpret_cast<const uint8_t*>(code_addr);
  size_t off = 0;
  bool t0_written = false;
  while (off < min_bytes) {
    if (off + 2u > readable_bytes) return false;
    uint16_t hw = 0;
    __builtin_memcpy(&hw, bytes + off, sizeof(hw));
    if (hw == 0u || hw == 0x9002u) return false;
    const size_t sz = ((hw & 3u) == 3u) ? 4u : 2u;
    if (off + sz > readable_bytes) return false;
    const uintptr_t pc = code_addr + off;
    if (sz == 2u) {
      const uint16_t quad = hw & 3u;
      const uint16_t c_funct3 = static_cast<uint16_t>((hw >> 13) & 7u);
      const uint16_t c_rd = static_cast<uint16_t>((hw >> 7) & 0x1Fu);
      const uint16_t c_rs2 = static_cast<uint16_t>((hw >> 2) & 0x1Fu);
      if ((hw & 0xE07Fu) == 0x8002u && c_rd != 0) {
        if (off + 2u < min_bytes) return false;
        if (c_rd == 5u && !t0_written) return false;
      }
      if ((hw & 0xE003u) == 0x8002u && c_rs2 != 0) {
        const bool is_add = (hw & 0x1000u) != 0;
        if (!t0_written && (c_rs2 == 5u || (is_add && c_rd == 5u)))
          return false;
        if (c_rd == 5u) t0_written = true;
      }
      if (((hw & 0xE003u) == 0x0001u || (hw & 0xE003u) == 0x2001u ||
           (hw & 0xE003u) == 0x0002u) &&
          c_rd == 5u && !t0_written) {
        return false;
      }
      if (((hw & 0xE003u) == 0xC002u || (hw & 0xE003u) == 0xE002u) &&
          c_rs2 == 5u && !t0_written) {
        return false;
      }
      if ((quad == 1u && (c_funct3 == 2u || c_funct3 == 3u) && c_rd == 5u) ||
          (quad == 2u && (c_funct3 == 2u || c_funct3 == 3u) && c_rd == 5u)) {
        t0_written = true;
      }
      if ((hw & 0xE003u) == 0xA001u) {
        if (off + 2u < min_bytes) return false;
        uint32_t imm = 0;
        imm |= ((hw >> 12) & 1u) << 11;
        imm |= ((hw >> 11) & 1u) << 4;
        imm |= ((hw >> 9) & 3u) << 8;
        imm |= ((hw >> 8) & 1u) << 10;
        imm |= ((hw >> 7) & 1u) << 6;
        imm |= ((hw >> 6) & 1u) << 7;
        imm |= ((hw >> 3) & 7u) << 1;
        imm |= ((hw >> 2) & 1u) << 5;
        const int64_t disp = (static_cast<int64_t>(imm) << 52) >> 52;
        const uintptr_t dst =
            static_cast<uintptr_t>(static_cast<intptr_t>(pc) + disp);
        if (dst >= code_addr && dst < code_addr + 8u) return false;
      } else if ((hw & 0xE003u) == 0xC001u || (hw & 0xE003u) == 0xE001u) {
        uint32_t imm = 0;
        imm |= ((hw >> 12) & 1u) << 8;
        imm |= ((hw >> 10) & 3u) << 3;
        imm |= ((hw >> 5) & 3u) << 6;
        imm |= ((hw >> 3) & 3u) << 1;
        imm |= ((hw >> 2) & 1u) << 5;
        const int64_t disp = (static_cast<int64_t>(imm) << 55) >> 55;
        const uintptr_t dst =
            static_cast<uintptr_t>(static_cast<intptr_t>(pc) + disp);
        if (dst >= code_addr && dst < code_addr + 8u) return false;
      }
    } else {
      uint32_t w = 0;
      __builtin_memcpy(&w, bytes + off, sizeof(w));
      const uint32_t op = w & 0x7Fu;
      const uint32_t rd = (w >> 7) & 0x1Fu;
      const uint32_t funct3 = (w >> 12) & 0x7u;
      const uint32_t rs1 = (w >> 15) & 0x1Fu;
      const uint32_t rs2 = (w >> 20) & 0x1Fu;
      const uint32_t funct7 = (w >> 25) & 0x7Fu;
      if (op == 0x73u && funct3 == 0u) return false;
      if ((op == 0x67u || (op == 0x6Fu && rd == 0u)) && off + 4u < min_bytes) {
        return false;
      }
      const uint32_t fp_op = funct7 >> 2;
      const bool opfp_reads_gpr =
          (op == 0x53u && (fp_op == 0x1Au || fp_op == 0x1Eu));
      const bool opfp_writes_gpr =
          (op == 0x53u && (fp_op == 0x18u || fp_op == 0x1Cu || fp_op == 0x14u));
      const bool opv_reads_rs1 =
          (op == 0x57u && (funct3 == 4u || funct3 == 6u || funct3 == 7u));
      const bool opv_reads_rs2 =
          (op == 0x57u && funct3 == 7u && ((w >> 30) & 3u) == 2u);
      const bool rvv_strided_uses_rs2 =
          ((op == 0x07u || op == 0x27u) && ((w >> 26) & 3u) == 2u);
      const bool opv_writes_gpr =
          (op == 0x57u &&
           (funct3 == 7u || (funct3 == 2u && ((w >> 26) & 0x3Fu) == 0x10u &&
                             (rs1 == 0u || rs1 == 16u || rs1 == 17u))));
      if (!t0_written) {
        const bool uses_rs1 =
            (op == 0x67u || op == 0x03u || op == 0x07u || op == 0x13u ||
             op == 0x1Bu || op == 0x23u || op == 0x27u || op == 0x2Fu ||
             op == 0x33u || op == 0x3Bu || op == 0x63u || opfp_reads_gpr ||
             opv_reads_rs1 || (op == 0x73u && (funct3 & 4u) == 0u));
        const bool uses_rs2 =
            (op == 0x23u || op == 0x2Fu || op == 0x33u || op == 0x3Bu ||
             op == 0x63u || opv_reads_rs2 || rvv_strided_uses_rs2);
        if ((uses_rs1 && rs1 == 5u) || (uses_rs2 && rs2 == 5u)) {
          return false;
        }
      }
      if (op == 0x6Fu) {
        uint32_t raw = 0;
        raw |= ((w >> 31) & 1u) << 20;
        raw |= ((w >> 12) & 0xFFu) << 12;
        raw |= ((w >> 20) & 1u) << 11;
        raw |= ((w >> 21) & 0x3FFu) << 1;
        const int64_t disp = (static_cast<int64_t>(raw) << 43) >> 43;
        const uintptr_t dst =
            static_cast<uintptr_t>(static_cast<intptr_t>(pc) + disp);
        if (dst >= code_addr && dst < code_addr + 8u) return false;
      } else if (op == 0x63u) {
        uint32_t raw = 0;
        raw |= ((w >> 31) & 1u) << 12;
        raw |= ((w >> 7) & 1u) << 11;
        raw |= ((w >> 25) & 0x3Fu) << 5;
        raw |= ((w >> 8) & 0xFu) << 1;
        const int64_t disp = (static_cast<int64_t>(raw) << 51) >> 51;
        const uintptr_t dst =
            static_cast<uintptr_t>(static_cast<intptr_t>(pc) + disp);
        if (dst >= code_addr && dst < code_addr + 8u) return false;
      }
      const bool writes_gpr_rd =
          (op == 0x03u || op == 0x13u || op == 0x17u || op == 0x1Bu ||
           op == 0x2Fu || op == 0x33u || op == 0x37u || op == 0x3Bu ||
           op == 0x67u || op == 0x6Fu || opfp_writes_gpr || opv_writes_gpr ||
           (op == 0x73u && funct3 != 0u));
      if (writes_gpr_rd && rd == 5u) {
        t0_written = true;
      }
    }
    off += sz;
  }
  if (out_patch_bytes) *out_patch_bytes = min_bytes;
  return true;
}

}  // namespace znn::hook::backend::baaad_rv64

#endif  // defined(__riscv) && (__riscv_xlen == 64)
