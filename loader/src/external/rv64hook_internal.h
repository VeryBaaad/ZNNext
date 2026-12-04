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
#include <map>

#include "rv64hook.h"

namespace rv64hook {

inline constexpr const char* kTag = "Hook";

namespace detail {

extern thread_local bool t_memory_protect_failed;
extern std::map<func_t, int> g_hook_orig_prot;

bool writeTargetCode(func_t address, const void* src, size_t size,
                     bool is_unhook);

bool isSafeRv64Prologue(func_t address, const uint8_t* raw, size_t min_bytes,
                        size_t len);

size_t actualFirstTrampolineSize(func_t address, TrampolineType type);

}  // namespace detail
}  // namespace rv64hook
