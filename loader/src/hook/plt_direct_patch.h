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

#pragma once

#include <cstdint>
#include <vector>

#include "hook/plt_elf_scan.h"
#include "process/self.h"

namespace znn::hook::plt_direct {

inline bool allSlotsEqual(const std::vector<uintptr_t>& slots, void* expected) {
  if (slots.empty()) return false;
  const auto maps = process::parseMaps("self");
  for (uintptr_t addr : slots) {
    if (!elfscan::isReadableDataSlotInMaps(maps, addr, nullptr, true)) {
      return false;
    }
    if (__atomic_load_n(reinterpret_cast<void**>(addr), __ATOMIC_ACQUIRE) !=
        expected) {
      return false;
    }
  }
  return true;
}

inline bool anySlotEquals(const std::vector<uintptr_t>& slots, void* expected) {
  const auto maps = process::parseMaps("self");
  for (uintptr_t addr : slots) {
    if (!elfscan::isReadableDataSlotInMaps(maps, addr, nullptr, true)) {
      continue;
    }
    if (__atomic_load_n(reinterpret_cast<void**>(addr), __ATOMIC_ACQUIRE) ==
        expected) {
      return true;
    }
  }
  return false;
}

inline std::vector<uintptr_t> filterSlotsEqual(
    const std::vector<uintptr_t>& slots, void* expected) {
  std::vector<uintptr_t> matched;
  if (slots.empty()) return matched;
  const auto maps = process::parseMaps("self");
  matched.reserve(slots.size());
  for (uintptr_t addr : slots) {
    if (!elfscan::isReadableDataSlotInMaps(maps, addr, nullptr, true)) {
      continue;
    }
    if (__atomic_load_n(reinterpret_cast<void**>(addr), __ATOMIC_ACQUIRE) ==
        expected) {
      matched.push_back(addr);
    }
  }
  return matched;
}

inline bool patchSlots(const std::vector<uintptr_t>& slots, void* replacement,
                       bool allow_compat_exec = true,
                       void** out_first_old = nullptr,
                       bool require_expected = false,
                       void* expected_value = nullptr) {
  if (slots.empty()) return false;
  return process::patchGotSlots(slots.data(), slots.size(), replacement,
                                require_expected, expected_value,
                                allow_compat_exec, out_first_old);
}

inline bool patchScannedSlots(const elfscan::ImageScanResult& scan,
                              void* replacement, bool allow_compat_exec = true,
                              void** out_first_old = nullptr) {
  if (scan.slots.empty() || scan.has_unresolved_plt_slots) return false;
  bool uniform_expected =
      !scan.values.empty() && scan.values.size() == scan.slots.size();
  void* expected = uniform_expected ? scan.values.front() : nullptr;
  if (uniform_expected) {
    for (void* v : scan.values) {
      if (v != expected) {
        uniform_expected = false;
        expected = nullptr;
        break;
      }
    }
  }
  return patchSlots(scan.slots, replacement, allow_compat_exec, out_first_old,
                    uniform_expected, expected);
}

inline bool restoreSlots(const std::vector<uintptr_t>& slots, void* original,
                         void* expected_replacement,
                         bool allow_compat_exec = true) {
  if (slots.empty()) return false;
  return process::patchGotSlots(slots.data(), slots.size(), original, true,
                                expected_replacement, allow_compat_exec,
                                nullptr);
}

}  // namespace znn::hook::plt_direct
