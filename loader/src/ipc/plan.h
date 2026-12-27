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

#include <stddef.h>
#include <stdint.h>

namespace znn::ipc {

constexpr uint32_t kPlanMagic = 0x5A4E4E31;  //"ZNN1"
constexpr uint32_t kPlanVersion = 8;
constexpr uint32_t kPlanAllowInlineChain = 1u << 0;
constexpr uint32_t kPlanBuiltinZygisk = 1u << 1;
constexpr uint32_t kPlanAnonymousMemory = 1u << 2;

constexpr uint32_t kPlanModuleCompanion = 1u << 0;
constexpr uint32_t kPlanModuleZygisk = 1u << 1;

constexpr size_t kPlanMaxModules = 64;
constexpr size_t kPlanMaxBytes = 32 * 1024;

constexpr size_t kChannelNameMax = 96;
constexpr size_t kCompanionTokenBytes = 16;

struct PlanString {
  uint32_t offset;
  uint32_t length;
};

struct PlanModule {
  int32_t fd;
  uint32_t flags;
  uint32_t index;
  PlanString path;
};

struct Plan {
  uint32_t magic;
  uint32_t version;
  uint32_t size;
  uint32_t module_count;
  uint32_t nonce;
  uint8_t token[kCompanionTokenBytes];
  int32_t loader_fd;
  int32_t zygisk_fd;
  int32_t inline_fd;
  int32_t inline_fallback_fd;
  int32_t plt_fd;
  int32_t plt_fallback_fd;
  PlanString inline_engine;
  PlanString inline_fallback_engine;
  PlanString plt_engine;
  PlanString plt_fallback_engine;
  PlanString debugdata;
  PlanString linker;
  uint32_t options;
};

constexpr size_t kPlanHeaderSize = sizeof(Plan);
constexpr size_t kPlanModuleSize = sizeof(PlanModule);

static_assert(kPlanHeaderSize == 112,
              "the boot plan header must stay 112 bytes");
static_assert(kPlanModuleSize == 20, "a boot plan module must stay 20 bytes");

size_t channelName(uint32_t nonce, uint32_t index, char* out);
size_t directChannelName(uint32_t nonce, uint32_t index, char* out);
size_t directoryChannelName(uint32_t nonce, char* out);

}  // namespace znn::ipc
