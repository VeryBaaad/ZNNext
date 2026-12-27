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

namespace znn::atfork {

// Registers handlers under an owned cookie so they can be removed before the
// calling image is unloaded. Returns false when the platform cannot provide
// owned handlers, in which case the caller must not unload while forks remain
// possible.
bool registerHandlers(void (*prepare)(void), void (*parent)(void),
                      void (*child)(void), void* cookie);

void unregisterHandlers(void* cookie);

}  // namespace znn::atfork
