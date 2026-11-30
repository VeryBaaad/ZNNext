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

#ifdef __cplusplus
extern "C" {
#endif

typedef struct znn_whale_hook znn_whale_hook_t;

znn_whale_hook_t* znn_whale_hook_create(void* target, void* replacement,
                                        int orig_prot, void** trampoline);
int znn_whale_hook_unhook(znn_whale_hook_t* hook);
void znn_whale_hook_retire_unloaded(znn_whale_hook_t* hook);

#ifdef __cplusplus
}
#endif
