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

#include "hook/backend.h"
#include "process/self.h"

extern "C" __attribute__((visibility("default"))) void znn_backend_bind_host(
    const znn::hook::backend::HostServices* host) {
  if (!host || host->abi_version != znn::hook::backend::kBackendAbiVersion ||
      !host->make_code_pages_writable || !host->apply_code_page_protection ||
      !host->find_memory_protection || !host->query_executable_span ||
      !host->current_caller_owner || !host->record_code_entry_bti ||
      !host->patch_got_slots || !host->write_code_bytes ||
      !host->check_arm64_relocated_bti_safety) {
    return;
  }
  znn::process::bindHostServices(host);
}
