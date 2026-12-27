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

#include "utils/atfork_handlers.h"

#include <dlfcn.h>
#include <pthread.h>

extern "C" void __cxa_finalize(void* dso);

namespace znn::atfork {
namespace {

using RegisterAtforkFn = int (*)(void (*)(void), void (*)(void), void (*)(void),
                                 void*);

RegisterAtforkFn registerAtfork() {
  static const RegisterAtforkFn function = reinterpret_cast<RegisterAtforkFn>(
      dlsym(RTLD_DEFAULT, "__register_atfork"));
  return function;
}

}  // namespace

bool registerHandlers(void (*prepare)(void), void (*parent)(void),
                      void (*child)(void), void* cookie) {
  const RegisterAtforkFn function = registerAtfork();
  if (function && function(prepare, parent, child, cookie) == 0) return true;
  (void)pthread_atfork(prepare, parent, child);
  return false;
}

void unregisterHandlers(void* cookie) { __cxa_finalize(cookie); }

}  // namespace znn::atfork
