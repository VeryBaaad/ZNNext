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

#include "config/hooks.h"

#include <unistd.h>

#include <string>

#include "hook/engine.h"
#include "log.h"
#include "module/plan.h"

namespace znn::config {
namespace {

void closeFd(int& fd) {
  if (fd >= 0) close(fd);
  fd = -1;
}

void resolveSlot(std::string& engine, int& fd, std::string& fallback,
                 int& fallback_fd, const char* kind) {
  if (!hook::validEngineName(fallback) || fallback == "disable" ||
      fallback == engine || fallback_fd < 0) {
    fallback = "disable";
    closeFd(fallback_fd);
  }
  if (engine == "disable") {
    closeFd(fd);
    closeFd(fallback_fd);
    fallback = "disable";
  } else if (!hook::validEngineName(engine) || fd < 0) {
    LOGW("%s engine %s is unavailable in pid %d", kind, engine.c_str(),
         getpid());
    closeFd(fd);
    engine = fallback;
    fd = fallback_fd;
    fallback_fd = -1;
    fallback = "disable";
  }
}

}  // namespace

void resolveHookEngines(module::Plan& plan) {
  resolveSlot(plan.inline_engine, plan.inline_fd, plan.inline_fallback_engine,
              plan.inline_fallback_fd, "inline");
  resolveSlot(plan.plt_engine, plan.plt_fd, plan.plt_fallback_engine,
              plan.plt_fallback_fd, "plt");
  hook::configureHookEngines(
      plan.inline_engine, plan.inline_fd, plan.inline_fallback_engine,
      plan.inline_fallback_fd, plan.plt_engine, plan.plt_fd,
      plan.plt_fallback_engine, plan.plt_fallback_fd);
  plan.inline_fd = -1;
  plan.inline_fallback_fd = -1;
  plan.plt_fd = -1;
  plan.plt_fallback_fd = -1;
  LOGI("hook engines: selected %s inline=%s plt=%s", ZNN_ANDROID_ABI,
       plan.inline_engine.c_str(), plan.plt_engine.c_str());
}

}  // namespace znn::config
