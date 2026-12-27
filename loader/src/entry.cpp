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

#include <unistd.h>

#include "config/debugdata.h"
#include "config/hooks.h"
#include "hook/engine.h"
#include "hyos/runtime.h"
#include "log.h"
#include "module/linker.h"
#include "module/loader.h"
#include "module/plan.h"
#include "process/deny.h"
#include "process/self.h"
#include "zygisk/bridge.h"

extern "C" __attribute__((visibility("default"))) void znn_loader_init(
    const void* raw_plan, void* loader_handle) {
#if defined(__cpp_exceptions)
  try {
#endif
    znn::module::Plan plan;
    if (!znn::module::parsePlan(raw_plan, plan)) {
      LOGE("loader: no valid boot plan, doing nothing in this process");
      return;
    }

    LOGI("loader initialized in pid %d (%s)", getpid(),
         znn::process::exePath().c_str());

    znn::module::ensureCoreAtforkRegistered();
    if (plan.zygisk_fd >= 0) {
      znn::process::configureDenyState(plan.nonce, plan.token);
    }
    znn::hook::setInlineHookChainingEnabled(plan.allow_inline_chain);
    znn::config::resolveHookEngines(plan);
    znn::config::resolveDebugDataBackend(plan.debugdata);

    if (!plan.modules.empty() || plan.zygisk_fd >= 0) {
      (void)znn::hook::acquirePltBackend();
      (void)znn::hook::acquireInlineBackend();
    }

    const bool has_work = !plan.modules.empty() || plan.zygisk_fd >= 0;
    znn::zygisk::startup(plan, loader_handle);

    znn::module::linker::setAnonymousMemory(plan.anonymous_memory);

    const std::string exe_name = znn::process::exeName();
    if (exe_name == "hyos_spawner") znn::hyos::setActive(true);
    if (!has_work) {
      znn::hook::releaseUnusedStagedFds();
    }

    znn::module::loadAll(plan);
#if defined(__cpp_exceptions)
  } catch (...) {
    znn::hook::releaseUnusedStagedFds();
    LOGE("loader: initialization failed with an exception");
  }
#endif
}
