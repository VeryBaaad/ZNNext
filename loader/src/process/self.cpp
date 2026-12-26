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

#include "process/self.h"

#include <atomic>

#include "process/internal.h"

namespace znn::process {
namespace {

thread_local const void* t_hook_caller_owner = nullptr;
std::atomic<const hook::backend::HostServices*> g_bound_host{nullptr};

bool isValidHostServices(const hook::backend::HostServices* host) {
  return host && host->abi_version == hook::backend::kBackendAbiVersion &&
         host->make_code_pages_writable && host->apply_code_page_protection &&
         host->find_memory_protection && host->query_executable_span &&
         host->current_caller_owner && host->record_code_entry_bti &&
         host->patch_got_slots && host->write_code_bytes &&
         host->check_arm64_relocated_bti_safety;
}

}  // namespace

namespace detail {

const hook::backend::HostServices* activeHostServices() {
  const auto* host = g_bound_host.load(std::memory_order_acquire);
  return isValidHostServices(host) ? host : nullptr;
}

const void* localHookCallerOwner() { return t_hook_caller_owner; }

}  // namespace detail

void setCurrentHookCallerOwner(const void* owner) {
  t_hook_caller_owner = owner;
}

const void* currentHookCallerOwner() {
  if (const auto* host = detail::activeHostServices()) {
    return host->current_caller_owner();
  }
  return t_hook_caller_owner;
}

void bindHostServices(const hook::backend::HostServices* host) {
  if (host == hostServices() ||
      (host && host->patch_got_slots == &patchGotSlots)) {
    return;
  }
  if (host && !isValidHostServices(host)) {
    return;
  }
  g_bound_host.store(host, std::memory_order_release);
}

const hook::backend::HostServices* hostServices() {
  static const hook::backend::HostServices kServices = {
      hook::backend::kBackendAbiVersion,
      makeCodePagesWritable,
      applyCodePageProtection,
      findMemoryProtection,
      queryExecutableSpan,
      currentHookCallerOwner,
      recordCodeEntryBti,
      patchGotSlots,
      writeCodeBytes,
      checkArm64RelocatedBtiSafety,
  };
  return &kServices;
}

}  // namespace znn::process
