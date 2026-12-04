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

#if (defined(USE_VECTOR_EXTENSION) && !USE_VECTOR_EXTENSION) || \
    defined(ZNN_RV64_NO_VECTOR_TRAMPOLINE)
#define ZNN_RV64_DISABLE_VECTOR 1
#undef USE_VECTOR_EXTENSION
#endif

#include "arch/common/asm.h"

#ifdef ZNN_RV64_DISABLE_VECTOR
#undef USE_VECTOR_EXTENSION
#define USE_VECTOR_EXTENSION 0
#endif

#undef ASM_FUNCTION_HIDDEN
#define ASM_FUNCTION_HIDDEN(name) \
  .balign 8;                      \
  .hidden ASM_LABEL(name);        \
  ASM_FUNCTION(name)

#include "arch/riscv64/trampoline_riscv64.S"
