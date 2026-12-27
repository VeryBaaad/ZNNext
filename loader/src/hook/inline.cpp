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

#include <sys/mman.h>

#include <algorithm>
#include <mutex>
#include <utility>
#include <vector>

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

struct ExecRange {
  uintptr_t start = 0;
  uintptr_t end = 0;
};

std::mutex& trackingMutex() {
  static auto* mutex = new std::mutex();
  return *mutex;
}

std::vector<ExecRange>& recordedAllocations() {
  static auto* ranges = new std::vector<ExecRange>();
  return *ranges;
}

std::vector<uintptr_t>& activeTargets() {
  static auto* targets = new std::vector<uintptr_t>();
  return *targets;
}

std::vector<ExecRange> anonymousExecutable() {
  std::vector<ExecRange> ranges;
  for (const auto& map : process::parseMaps("self")) {
    if ((map.perms & PROT_EXEC) == 0) continue;
    if (!map.path.empty() && map.path.rfind("[anon:", 0) != 0) continue;
    ranges.push_back({map.start, map.end});
  }
  std::sort(
      ranges.begin(), ranges.end(),
      [](const ExecRange& a, const ExecRange& b) { return a.start < b.start; });
  return ranges;
}

void rememberNewExecutableRanges(const std::vector<ExecRange>& before,
                                 const std::vector<ExecRange>& after) {
  std::lock_guard<std::mutex> lock(trackingMutex());
  auto& recorded = recordedAllocations();
  for (const auto& range : after) {
    bool existed = false;
    for (const auto& old : before) {
      if (old.start == range.start && old.end == range.end) {
        existed = true;
        break;
      }
    }
    if (existed) continue;
    bool already_recorded = false;
    for (const auto& old : recorded) {
      if (old.start == range.start && old.end == range.end) {
        already_recorded = true;
        break;
      }
    }
    if (!already_recorded) recorded.push_back(range);
  }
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

  const auto before = anonymousExecutable();
  const bool hooked = vtable->hook(target, replacement, original);
  if (hooked) {
    const auto after = anonymousExecutable();
    rememberNewExecutableRanges(before, after);
    std::lock_guard<std::mutex> lock(trackingMutex());
    activeTargets().push_back(canonicalCodeAddr(target));
  }
  return hooked;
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

  const bool unhooked = vtable->unhook(target);
  if (unhooked) {
    const uintptr_t key = canonicalCodeAddr(target);
    std::lock_guard<std::mutex> lock(trackingMutex());
    auto& targets = activeTargets();
    targets.erase(std::remove(targets.begin(), targets.end(), key),
                  targets.end());
  }
  return unhooked;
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

bool inlineHooksActive() {
  std::lock_guard<std::mutex> lock(trackingMutex());
  return !activeTargets().empty();
}

void releaseInlineAllocations() {
  std::vector<ExecRange> ranges;
  {
    std::lock_guard<std::mutex> lock(trackingMutex());
    if (!activeTargets().empty()) return;
    ranges.swap(recordedAllocations());
  }
  for (const auto& range : ranges) {
    (void)munmap(reinterpret_cast<void*>(range.start), range.end - range.start);
  }
}

}  // namespace znn::hook
