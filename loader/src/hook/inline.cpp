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
 * Copyright (C) 2026 Rouyashiki Developers
 */

#include "hook/inline.h"

#include "hook/backend.h"
#include "hook/engine.h"
#include "log.h"
#include "process/self.h"

namespace znn::hook {
namespace {

uintptr_t canonicalCodeAddr(void* addr) {
  uintptr_t value = reinterpret_cast<uintptr_t>(addr);
#if defined(__arm__)
  value &= ~static_cast<uintptr_t>(1);
#endif
  return value;
}

}  // namespace

bool inlineHook(void* target, void* replacement, void** original) {
  if (!target || !replacement ||
      canonicalCodeAddr(target) == canonicalCodeAddr(replacement)) {
    return false;
  }
  if (original && reinterpret_cast<uintptr_t>(original) % alignof(void*) != 0) {
    LOGE("inlineHook: rejected misaligned original output pointer %p",
         reinterpret_cast<void*>(original));
    return false;
  }

  const backend::InlineBackendVtable* vtable = acquireInlineBackend();
  if (!vtable) return false;

  if ((vtable->caps & backend::kCapRequiresSingleThread) != 0 &&
      !process::isSingleThreadedSelf()) {
    LOGE("%s: inlineHook requires a single-threaded process", vtable->name);
    return false;
  }

  return vtable->hook(target, replacement, original);
}

bool inlineUnhook(void* target, bool target_unloaded) {
  if (!target) return false;

  const backend::InlineBackendVtable* vtable = activeInlineBackend();
  if (!vtable) return false;

  if ((vtable->caps & backend::kCapSupportsUnhook) == 0 || !vtable->unhook) {
    LOGW("%s: inlineUnhook is not supported by this engine", vtable->name);
    return false;
  }

  constexpr uint32_t kUnhookSingleThreadCaps =
      backend::kCapRequiresSingleThread |
      backend::kCapUnhookRequiresSingleThread;
  if (!target_unloaded && (vtable->caps & kUnhookSingleThreadCaps) != 0 &&
      !process::isSingleThreadedSelf()) {
    LOGE("%s: inlineUnhook requires a single-threaded process", vtable->name);
    return false;
  }

  return vtable->unhook(target);
}

bool inlineBackendSupportsChaining() {
  const backend::InlineBackendVtable* vtable = acquireInlineBackend();
  return vtable && (vtable->caps & backend::kCapSupportsChaining) != 0;
}

bool inlineBackendSupportsUnhook(bool target_unloaded) {
  const backend::InlineBackendVtable* vtable = activeInlineBackend();
  if (!vtable || (vtable->caps & backend::kCapSupportsUnhook) == 0 ||
      !vtable->unhook) {
    return false;
  }
  if (target_unloaded) {
    return true;
  }
  constexpr uint32_t kUnhookSingleThreadCaps =
      backend::kCapRequiresSingleThread |
      backend::kCapUnhookRequiresSingleThread;
  if ((vtable->caps & kUnhookSingleThreadCaps) != 0 &&
      !process::isSingleThreadedSelf()) {
    return false;
  }
  return true;
}

}  // namespace znn::hook
