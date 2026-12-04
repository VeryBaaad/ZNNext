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

#if defined(__i386__) || defined(__x86_64__)

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "process/self.h"

namespace znn::hook::backend::baaad_x86 {

enum class BranchKind { kNone, kJmpOrJcc, kCall };

inline bool decodeInsn(const uint8_t* code, size_t max_len, bool is64,
                       size_t* out_len, BranchKind* out_branch,
                       int64_t* out_rel) {
  if (max_len > 15u) max_len = 15u;
  size_t pos = 0;
  bool operand16 = false;
  bool address16 = false;
  bool rex_w = false;
  while (pos < max_len) {
    const uint8_t b = code[pos];
    if (b == 0x66u) {
      operand16 = true;
      ++pos;
      continue;
    }
    if (b == 0x67u) {
      address16 = true;
      ++pos;
      continue;
    }
    if (b == 0xF0u || b == 0xF2u || b == 0xF3u || b == 0x2Eu || b == 0x3Eu ||
        b == 0x26u || b == 0x36u || b == 0x64u || b == 0x65u) {
      ++pos;
      continue;
    }
    if (is64 && (b & 0xF0u) == 0x40u) {
      rex_w = (b & 0x08u) != 0;
      ++pos;
      continue;
    }
    break;
  }
  if (pos >= max_len || address16) return false;
  if (rex_w) operand16 = false;
  *out_branch = BranchKind::kNone;
  *out_rel = 0;

  const uint8_t op = code[pos++];
  if (is64 && (op == 0x62u || op == 0xD5u)) return false;

  bool has_modrm = false;
  size_t imm_size = 0;

  if (op == 0x0Fu) {
    if (pos >= max_len) return false;
    const uint8_t op2 = code[pos++];
    // Reject SYSCALL/UD2/SYSENTER, PUSH/POP FS/GS, and BSWAP (upstream
    // bh_arch_x86.c misclassifies 0F A0/A1/A8/A9 and 0F C8..CF as has_modrm=1).
    if (op2 == 0x05u || op2 == 0x0Bu || op2 == 0x34u || op2 == 0xA0u ||
        op2 == 0xA1u || op2 == 0xA8u || op2 == 0xA9u ||
        (op2 >= 0xC8u && op2 <= 0xCFu)) {
      return false;
    }
    if (op2 == 0x38u) {
      if (pos >= max_len) return false;
      ++pos;
      has_modrm = true;
    } else if (op2 == 0x3Au) {
      if (pos >= max_len) return false;
      ++pos;
      has_modrm = true;
      imm_size = 1u;
    } else if ((op2 & 0xF0u) == 0x80u) {
      if (operand16) return false;
      imm_size = 4u;
      *out_branch = BranchKind::kJmpOrJcc;
    } else if (op2 == 0x77u || op2 == 0xA2u || op2 == 0x31u) {
      has_modrm = false;
    } else {
      has_modrm = true;
      if (op2 == 0x70u || op2 == 0x71u || op2 == 0x72u || op2 == 0x73u ||
          op2 == 0xA4u || op2 == 0xACu || op2 == 0xBAu || op2 == 0xC2u ||
          op2 == 0xC4u || op2 == 0xC5u || op2 == 0xC6u) {
        imm_size = 1u;
      }
    }
  } else if (op == 0xC5u || op == 0xC4u || op == 0x62u) {
    const bool is_vex =
        (op == 0xC5u &&
         (is64 || (pos < max_len && (code[pos] & 0xC0u) == 0xC0u))) ||
        (op == 0xC4u &&
         (is64 || (pos < max_len && (code[pos] & 0xC0u) == 0xC0u))) ||
        (op == 0x62u && (is64 || (pos < max_len && (code[pos] & 0x0Cu) == 0u)));
    if (is_vex) {
      const size_t pfx = (op == 0xC5u) ? 1u : (op == 0xC4u ? 2u : 3u);
      const uint8_t vex_map =
          (op == 0xC5u)
              ? 1u
              : (pos < max_len ? (code[pos] & (op == 0xC4u ? 0x1Fu : 0x03u))
                               : 0u);
      if (vex_map == 0u || vex_map > 3u || pos + pfx >= max_len) return false;
      pos += pfx;
      const uint8_t op2 = code[pos++];
      if (!(vex_map == 1u && op2 == 0x77u)) {
        has_modrm = true;
        if (vex_map == 3u ||
            (vex_map == 1u &&
             (op2 == 0x70u || op2 == 0x71u || op2 == 0x72u || op2 == 0x73u ||
              op2 == 0xC2u || op2 == 0xC4u || op2 == 0xC5u || op2 == 0xC6u))) {
          imm_size = 1u;
        }
      }
    } else {
      has_modrm = true;
    }
  } else {
    if (op == 0xCCu || op == 0xCDu || op == 0xCEu || op == 0xCFu ||
        op == 0xF1u || op == 0xF4u || op == 0xFAu || op == 0xFBu ||
        (op >= 0xE0u && op <= 0xE3u)) {
      return false;
    }
    if (op >= 0x70u && op <= 0x7Fu) {
      imm_size = 1u;
      *out_branch = BranchKind::kJmpOrJcc;
    } else if (op == 0xEBu) {
      imm_size = 1u;
      *out_branch = BranchKind::kJmpOrJcc;
    } else if (op == 0xE8u || op == 0xE9u) {
      if (operand16) return false;
      imm_size = 4u;
      *out_branch = (op == 0xE8u) ? BranchKind::kCall : BranchKind::kJmpOrJcc;
    } else if ((op & 0xFCu) == 0x80u) {
      has_modrm = true;
      imm_size = (op == 0x81u) ? (operand16 ? 2u : 4u) : 1u;
    } else if ((op & 0xFEu) == 0xC6u) {
      has_modrm = true;
      imm_size = (op == 0xC7u) ? (operand16 ? 2u : 4u) : 1u;
    } else if (op == 0x69u || op == 0x6Bu) {
      has_modrm = true;
      imm_size = (op == 0x69u) ? (operand16 ? 2u : 4u) : 1u;
    } else if (op == 0xC0u || op == 0xC1u) {
      has_modrm = true;
      imm_size = 1u;
    } else if ((op & 0xC4u) == 0x00u || op == 0x63u ||
               (op >= 0x84u && op <= 0x8Fu) || (op >= 0xD0u && op <= 0xDFu) ||
               op == 0xF6u || op == 0xF7u || op == 0xFEu || op == 0xFFu) {
      has_modrm = true;
    } else if ((op & 0xC7u) == 0x04u || op == 0x6Au || op == 0xA8u ||
               (op >= 0xB0u && op <= 0xB7u) || op == 0xD4u || op == 0xD5u ||
               (op >= 0xE4u && op <= 0xE7u)) {
      imm_size = 1u;
    } else if ((op & 0xC7u) == 0x05u || op == 0x68u || op == 0xA9u) {
      imm_size = operand16 ? 2u : 4u;
    } else if (op >= 0xB8u && op <= 0xBFu) {
      imm_size = operand16 ? 2u : (rex_w ? 8u : 4u);
    } else if (op >= 0xA0u && op <= 0xA3u) {
      imm_size = is64 ? 8u : 4u;
    } else if (op == 0xC2u || op == 0xCAu) {
      imm_size = 2u;
    } else if (op == 0xC8u) {
      imm_size = 3u;
    } else if (op == 0x9Au || op == 0xEAu) {
      return false;
    }
  }

  if (has_modrm) {
    if (pos >= max_len) return false;
    const uint8_t modrm = code[pos++];
    const uint8_t mod = modrm >> 6;
    const uint8_t rm = modrm & 7u;
    size_t disp_size = 0;
    if (mod != 3u && rm == 4u) {
      if (pos >= max_len) return false;
      const uint8_t sib = code[pos++];
      if (mod == 0u && (sib & 7u) == 5u) disp_size = 4u;
    }
    if (mod == 0u && rm == 5u) {
      disp_size = 4u;
    } else if (mod == 1u) {
      disp_size = 1u;
    } else if (mod == 2u) {
      disp_size = 4u;
    }
    if (pos + disp_size > max_len) return false;
    pos += disp_size;
    if ((op == 0xF6u || op == 0xF7u) && ((modrm >> 3) & 7u) <= 1u) {
      // Upstream bh_arch_x86.c checks (modrm >> 3) <= 1 without masking & 7,
      // dropping the immediate whenever mod != 0.
      if (mod != 0u) return false;
      imm_size = (op == 0xF6u) ? 1u : (operand16 ? 2u : 4u);
    } else if (op == 0xC7u && modrm == 0xF8u) {
      imm_size = 4u;
      *out_branch = BranchKind::kJmpOrJcc;
    }
  }

  if (pos + imm_size > max_len) return false;
  if (*out_branch != BranchKind::kNone) {
    if (imm_size == 1u) {
      *out_rel = static_cast<int8_t>(code[pos]);
    } else if (imm_size == 4u) {
      int32_t rel32 = 0;
      std::memcpy(&rel32, code + pos, sizeof(rel32));
      *out_rel = rel32;
    }
  }
  pos += imm_size;
  *out_len = pos;
  return true;
}

#if defined(__i386__)
inline bool isUnhandledX8632PicThunk(uintptr_t call_target) {
  int prot = 0;
  const size_t span = process::queryExecutableSpan(call_target, 8u, &prot);
  if (span < 3u) return false;
  uint8_t t[8]{};
  std::memcpy(t, reinterpret_cast<const void*>(call_target), span);
  if ((t[0] & 0xF8u) == 0x58u && t[1] == static_cast<uint8_t>(t[0] - 8u) &&
      t[2] == 0xC3u) {
    return true;
  }
  if (span < 4u) return false;
  auto isMovEspModRm = [](uint8_t modrm) {
    return modrm == 0x04u || modrm == 0x0Cu || modrm == 0x14u ||
           modrm == 0x1Cu || modrm == 0x2Cu || modrm == 0x34u || modrm == 0x3Cu;
  };
  if (t[0] == 0x8Bu && isMovEspModRm(t[1]) && t[2] == 0x24u && t[3] == 0xC3u) {
    return t[1] == 0x2Cu || span < 8u;
  }
  if (span >= 8u && t[0] == 0xF3u && t[1] == 0x0Fu && t[2] == 0x1Eu) {
    if (t[3] == 0xFBu && t[4] == 0x8Bu && isMovEspModRm(t[5]) &&
        t[6] == 0x24u && t[7] == 0xC3u) {
      return true;
    }
    if (t[3] == 0xFAu && t[4] == 0x8Bu && t[5] == 0x2Cu && t[6] == 0x24u &&
        t[7] == 0xC3u) {
      return true;
    }
  }
  return false;
}
#endif

inline bool isSafePrologue(uintptr_t code_addr, size_t readable_bytes,
                           size_t* out_patch_bytes) {
  if (readable_bytes < 5u) return false;
  const auto* bytes = reinterpret_cast<const uint8_t*>(code_addr);
  constexpr bool kIs64 = (sizeof(void*) == 8);
  struct BranchCheck {
    uintptr_t insn_pc;
    uintptr_t next_ip;
    BranchKind kind;
    int64_t rel;
  };
  BranchCheck branches[5]{};
  size_t num_branches = 0;
  size_t off = 0;
  while (off < 5u) {
    size_t len = 0;
    BranchKind br_kind = BranchKind::kNone;
    int64_t br_rel = 0;
    if (!decodeInsn(bytes + off, readable_bytes - off, kIs64, &len, &br_kind,
                    &br_rel) ||
        len == 0 || off + len > readable_bytes) {
      return false;
    }
    if (br_kind != BranchKind::kNone && num_branches < 5u) {
      branches[num_branches++] =
          BranchCheck{code_addr + off, code_addr + off + len, br_kind, br_rel};
    }
    off += len;
  }
  for (size_t i = 0; i < num_branches; ++i) {
    const uintptr_t dst = static_cast<uintptr_t>(
        static_cast<int64_t>(branches[i].next_ip) + branches[i].rel);
    if (dst >= code_addr && dst < code_addr + off) {
      return false;
    }
#if defined(__i386__)
    if (branches[i].kind == BranchKind::kCall &&
        (branches[i].rel == 0 || dst == branches[i].insn_pc + 5u ||
         dst == branches[i].next_ip || isUnhandledX8632PicThunk(dst))) {
      return false;
    }
#endif
  }
  if (out_patch_bytes) *out_patch_bytes = 5u;
  return true;
}

}  // namespace znn::hook::backend::baaad_x86

#endif  // defined(__i386__) || defined(__x86_64__)
