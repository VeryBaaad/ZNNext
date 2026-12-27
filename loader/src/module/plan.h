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

#include <stdint.h>
#include <unistd.h>

#include <string>
#include <vector>

namespace znn::module {

struct PlanModule {
  int fd = -1;
  bool companion = false;
  bool zygisk = false;
  uint32_t index = 0;
  std::string path;
};

struct Plan {
  Plan() = default;
  Plan(const Plan&) = delete;
  Plan& operator=(const Plan&) = delete;
  Plan(Plan&& other) noexcept
      : modules(std::move(other.modules)),
        zygisk_fd(other.zygisk_fd),
        inline_engine(std::move(other.inline_engine)),
        inline_fallback_engine(std::move(other.inline_fallback_engine)),
        inline_fd(other.inline_fd),
        inline_fallback_fd(other.inline_fallback_fd),
        plt_engine(std::move(other.plt_engine)),
        plt_fallback_engine(std::move(other.plt_fallback_engine)),
        plt_fd(other.plt_fd),
        plt_fallback_fd(other.plt_fallback_fd),
        debugdata(std::move(other.debugdata)),
        linker(std::move(other.linker)),
        nonce(other.nonce),
        allow_inline_chain(other.allow_inline_chain),
        anonymous_memory(other.anonymous_memory) {
    for (size_t i = 0; i < sizeof(token); ++i) token[i] = other.token[i];
    other.inline_fd = -1;
    other.zygisk_fd = -1;
    other.inline_fallback_fd = -1;
    other.plt_fd = -1;
    other.plt_fallback_fd = -1;
    other.modules.clear();
  }
  Plan& operator=(Plan&& other) noexcept {
    if (this != &other) {
      closeOwnedFds();
      modules = std::move(other.modules);
      zygisk_fd = other.zygisk_fd;
      inline_engine = std::move(other.inline_engine);
      inline_fallback_engine = std::move(other.inline_fallback_engine);
      inline_fd = other.inline_fd;
      inline_fallback_fd = other.inline_fallback_fd;
      plt_engine = std::move(other.plt_engine);
      plt_fallback_engine = std::move(other.plt_fallback_engine);
      plt_fd = other.plt_fd;
      plt_fallback_fd = other.plt_fallback_fd;
      debugdata = std::move(other.debugdata);
      linker = std::move(other.linker);
      nonce = other.nonce;
      allow_inline_chain = other.allow_inline_chain;
      anonymous_memory = other.anonymous_memory;
      for (size_t i = 0; i < sizeof(token); ++i) token[i] = other.token[i];
      other.inline_fd = -1;
      other.zygisk_fd = -1;
      other.inline_fallback_fd = -1;
      other.plt_fd = -1;
      other.plt_fallback_fd = -1;
      other.modules.clear();
    }
    return *this;
  }
  ~Plan() { closeOwnedFds(); }

  void closeOwnedFds() {
    auto closeOne = [](int& fd) {
      if (fd >= 0) {
        close(fd);
        fd = -1;
      }
    };
    closeOne(inline_fd);
    closeOne(zygisk_fd);
    closeOne(inline_fallback_fd);
    closeOne(plt_fd);
    closeOne(plt_fallback_fd);
    for (auto& m : modules) {
      closeOne(m.fd);
    }
  }

  std::vector<PlanModule> modules;
  int zygisk_fd = -1;
  std::string inline_engine;
  std::string inline_fallback_engine;
  int inline_fd = -1;
  int inline_fallback_fd = -1;
  std::string plt_engine;
  std::string plt_fallback_engine;
  int plt_fd = -1;
  int plt_fallback_fd = -1;
  std::string debugdata;
  std::string linker = "dynamic";
  uint32_t nonce = 0;
  uint8_t token[16] = {};
  bool allow_inline_chain = false;
  bool anonymous_memory = false;
};

bool parsePlan(const void* raw, Plan& out);

}  // namespace znn::module
