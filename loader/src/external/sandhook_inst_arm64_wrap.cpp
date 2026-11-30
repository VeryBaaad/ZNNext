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

// clang-format off
#include "inst_arm64.h"

namespace {
struct ZnnNoCondition {};
constexpr ZnnNoCondition condition{};

inline void znnInitBCondIfNeeded(SandHook::AsmA64::A64_B_COND* self,
                                 ::Condition cond) {
  self->condition = cond;
  self->offset = 0;
}

template <typename Self, typename Cond>
inline void znnInitBCondIfNeeded(Self*, const Cond&) {}
}  // namespace

#define AlignDown(pc_expr, page_sz) \
  (IsADRP() ? ::AlignDown((pc_expr), static_cast<Addr>(4096)) : (pc_expr))
#define BindLabel(lbl)                                                  \
  do {                                                                  \
    znnInitBCondIfNeeded(this, condition);                              \
    this->BindLabel(lbl);                                               \
  } while (0)
#undef BITS
#define BITS(obj, st, fn) ((obj) & 0x1Fu)
#include "sandhook/nativehook/src/main/cpp/archs/arm/arm64/inst/inst_arm64.cpp"
#undef BITS
#undef BindLabel
#undef AlignDown
// clang-format on
