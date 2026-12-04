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

#include <vector>

#include "elf_util.hpp"
#include "hook/plt_elf_scan.h"

namespace znn::hook::backend {
namespace {
thread_local uintptr_t t_lsplt_target_base = 0;
thread_local uintptr_t t_lsplt_target_bias = 0;
thread_local uintptr_t t_lsplt_target_vma_start = 0;
thread_local uintptr_t t_lsplt_target_vma_end = 0;
thread_local const std::vector<uintptr_t>* t_lsplt_allowed_slots = nullptr;
thread_local const char* t_lsplt_expected_symbol = nullptr;
thread_local bool t_lsplt_drain_only = false;

bool matchesActiveTarget(uintptr_t vma_start) {
  if (t_lsplt_target_base == 0) return false;
  if (vma_start == t_lsplt_target_base) return true;
  if (t_lsplt_target_vma_end > t_lsplt_target_vma_start) {
    return vma_start == t_lsplt_target_vma_start &&
           t_lsplt_target_base >= t_lsplt_target_vma_start &&
           t_lsplt_target_base < t_lsplt_target_vma_end;
  }
  const auto maps = znn::process::parseMaps("self");
  for (const auto& m : maps) {
    if (m.start != vma_start) continue;
    return t_lsplt_target_base >= m.start && t_lsplt_target_base < m.end;
  }
  return false;
}
}  // namespace

void setLspltActiveTarget(uintptr_t base, uintptr_t load_bias,
                          uintptr_t header_vma_start, uintptr_t header_vma_end,
                          const std::vector<uintptr_t>* allowed_slots,
                          const char* expected_symbol, bool drain_only) {
  t_lsplt_target_base = base;
  t_lsplt_target_bias = load_bias;
  t_lsplt_target_vma_start = header_vma_start;
  t_lsplt_target_vma_end = header_vma_end;
  t_lsplt_allowed_slots = allowed_slots;
  t_lsplt_expected_symbol = expected_symbol;
  t_lsplt_drain_only = drain_only;
}
}  // namespace znn::hook::backend

Elf::Elf(uintptr_t base_addr) : base_addr_(base_addr) {
  if (znn::hook::backend::t_lsplt_drain_only) {
    valid_ = false;
    return;
  }
  const bool active_match = znn::hook::backend::matchesActiveTarget(base_addr_);
  const uintptr_t query_base =
      active_match ? znn::hook::backend::t_lsplt_target_base : base_addr_;
  const uintptr_t query_bias =
      active_match ? znn::hook::backend::t_lsplt_target_bias : 0;
  const auto probe =
      znn::hook::elfscan::inspectSymbolSlotsLen(query_base, query_bias, "", 0);
  valid_ = probe.valid_elf;
}

std::vector<uintptr_t> Elf::FindPltAddr(std::string_view name) const {
  if (znn::hook::backend::t_lsplt_drain_only || !valid_ || name.empty()) {
    return {};
  }
  if (znn::hook::backend::t_lsplt_expected_symbol != nullptr &&
      name != znn::hook::backend::t_lsplt_expected_symbol) {
    return {};
  }
  if (znn::hook::backend::t_lsplt_target_base != 0) {
    if (!znn::hook::backend::matchesActiveTarget(base_addr_)) {
      return {};
    }
    const auto scan = znn::hook::elfscan::inspectSymbolSlotsLen(
        znn::hook::backend::t_lsplt_target_base,
        znn::hook::backend::t_lsplt_target_bias, name.data(), name.size());
    if (scan.has_invalid_relent || scan.android_packed_error ||
        scan.has_unresolved_plt_slots || !scan.nonzero_addend_slots.empty()) {
      return {};
    }
    if (const auto* allowed = znn::hook::backend::t_lsplt_allowed_slots) {
      std::vector<uintptr_t> filtered;
      filtered.reserve(allowed->size());
      for (uintptr_t slot : scan.slots) {
        for (uintptr_t want : *allowed) {
          if (slot == want) {
            filtered.push_back(slot);
            break;
          }
        }
      }
      return filtered;
    }
    return scan.slots;
  }
  const auto scan = znn::hook::elfscan::inspectSymbolSlotsLen(
      base_addr_, 0, name.data(), name.size());
  if (scan.has_invalid_relent || scan.android_packed_error ||
      scan.has_unresolved_plt_slots || !scan.nonzero_addend_slots.empty()) {
    return {};
  }
  return scan.slots;
}
