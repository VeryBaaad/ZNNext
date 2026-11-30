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

#include "config/hooks.h"

#include <unistd.h>

#include "hook/engine.h"
#include "log.h"

namespace znn::config {
namespace {

void closeFd(int& fd) {
  if (fd >= 0) {
    close(fd);
    fd = -1;
  }
}

}  // namespace

void resolveHookEngines(module::Plan& plan) {
  int inline_fd = plan.inline_fd;
  int inline_fb_fd = plan.inline_fallback_fd;
  int plt_fd = plan.plt_fd;
  int plt_fb_fd = plan.plt_fallback_fd;
  plan.inline_fd = -1;
  plan.inline_fallback_fd = -1;
  plan.plt_fd = -1;
  plan.plt_fallback_fd = -1;

  hook::InlineEngine inline_engine = hook::InlineEngine::kDisable;
  hook::InlineEngine inline_fallback = hook::InlineEngine::kDisable;
  hook::InlineEngine parsed_inline_fb;
  if (hook::parseInlineEngine(plan.inline_fallback_engine.c_str(),
                              &parsed_inline_fb) &&
      parsed_inline_fb != hook::InlineEngine::kDisable && inline_fb_fd >= 0) {
    inline_fallback = parsed_inline_fb;
  } else {
    closeFd(inline_fb_fd);
  }

  hook::InlineEngine parsed_inline;
  if (hook::parseInlineEngine(plan.inline_engine.c_str(), &parsed_inline)) {
    inline_engine = parsed_inline;
    if (inline_engine == hook::InlineEngine::kDisable) {
      closeFd(inline_fd);
      closeFd(inline_fb_fd);
      inline_fallback = hook::InlineEngine::kDisable;
    } else if (inline_fallback == inline_engine) {
      closeFd(inline_fb_fd);
      inline_fallback = hook::InlineEngine::kDisable;
    }
  } else {
    closeFd(inline_fd);
    if (inline_fallback != hook::InlineEngine::kDisable && inline_fb_fd >= 0) {
      inline_engine = inline_fallback;
      inline_fd = inline_fb_fd;
      inline_fb_fd = -1;
      inline_fallback = hook::InlineEngine::kDisable;
    }
    if (!plan.inline_engine.empty()) {
      LOGW("inline engine %s is unavailable in this ABI for pid %d, using %s",
           plan.inline_engine.c_str(), getpid(),
           hook::inlineEngineName(inline_engine));
    }
  }

  hook::PltEngine plt_engine = hook::PltEngine::kDisable;
  hook::PltEngine plt_fallback = hook::PltEngine::kDisable;
  hook::PltEngine parsed_plt_fb;
  if (hook::parsePltEngine(plan.plt_fallback_engine.c_str(), &parsed_plt_fb) &&
      parsed_plt_fb != hook::PltEngine::kDisable && plt_fb_fd >= 0) {
    plt_fallback = parsed_plt_fb;
  } else {
    closeFd(plt_fb_fd);
  }

  hook::PltEngine parsed_plt;
  if (hook::parsePltEngine(plan.plt_engine.c_str(), &parsed_plt)) {
    plt_engine = parsed_plt;
    if (plt_engine == hook::PltEngine::kDisable) {
      closeFd(plt_fd);
      closeFd(plt_fb_fd);
      plt_fallback = hook::PltEngine::kDisable;
    } else if (plt_fallback == plt_engine) {
      closeFd(plt_fb_fd);
      plt_fallback = hook::PltEngine::kDisable;
    }
  } else {
    closeFd(plt_fd);
    if (plt_fallback != hook::PltEngine::kDisable && plt_fb_fd >= 0) {
      plt_engine = plt_fallback;
      plt_fd = plt_fb_fd;
      plt_fb_fd = -1;
      plt_fallback = hook::PltEngine::kDisable;
    }
    if (!plan.plt_engine.empty()) {
      LOGW("plt engine %s is unavailable in this ABI for pid %d, using %s",
           plan.plt_engine.c_str(), getpid(), hook::pltEngineName(plt_engine));
    }
  }

  hook::configureHookEngines(inline_engine, inline_fd, inline_fallback,
                             inline_fb_fd, plt_engine, plt_fd, plt_fallback,
                             plt_fb_fd);
  LOGI("hook engines: selected %s inline=%s plt=%s", ZNN_ANDROID_ABI,
       hook::inlineEngineName(inline_engine), hook::pltEngineName(plt_engine));
}

}  // namespace znn::config
