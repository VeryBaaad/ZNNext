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

#include <pthread.h>
#include <sys/types.h>

#include <atomic>
#include <cstdint>

#include "zygisk_next_api.h"

namespace znn::hyos {

constexpr int kMaxModules = 4;

constexpr int kNameEmpty = 0;
constexpr int kNameWriting = 1;
constexpr int kNameReady = 2;

using ForkFn = pid_t (*)();
using SetcontextFn = int (*)(uid_t uid, bool is_system_server,
                             const char* se_info, const char* pkg_name);
using SetnameFn = int (*)(pthread_t thread, const char* name);

struct SpawnerImage {
  dev_t dev = 0;
  uint64_t inode = 0;
  uintptr_t base = 0;
};

// forked children inherit
struct State {
  std::atomic<bool> active{false};
  std::atomic<bool> is_spawner{true};
  ZygiskNextHyosModule modules[kMaxModules] = {};
  std::atomic<int> module_count{0};
  std::atomic<bool> in_child{false};
  std::atomic<pid_t> spawner_pid{0};
  std::atomic<pid_t> child_pid{0};
  std::atomic<bool> fired{false};  // delivered already, once
  std::atomic<bool> warned{false};
  std::atomic<bool> plt_fork_tried{false};
  std::atomic<bool> plt_ctx_tried{false};
  std::atomic<bool> inline_ctx_active{false};
  std::atomic<bool> inline_setname_active{false};
  void* orig_fork = nullptr;
  void* orig_setcontext = nullptr;
  void* orig_setname = nullptr;
  std::atomic<ForkFn> fallback_fork{nullptr};
  std::atomic<SetcontextFn> fallback_setcontext{nullptr};
  SpawnerImage spawner{};
  char captured_name[256] = {};
  std::atomic<int> name_state{kNameEmpty};
};

State& state();

}  // namespace znn::hyos
