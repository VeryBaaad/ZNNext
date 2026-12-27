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

#pragma once

#include <string>

namespace znn::module::linker {

enum class Backend {
  Dynamic,
  CSOLoader,
  YukiLinker,
};

Backend parseBackend(const std::string& name);

class Library {
 public:
  Library() = default;
  Library(const Library&) = delete;
  Library& operator=(const Library&) = delete;
  Library(Library&& other) noexcept;
  Library& operator=(Library&& other) noexcept;
  ~Library();

  bool load(int fd, const char* path, Backend backend);
  void* symbol(const char* name) const;
  void close();

 private:
  Backend backend_ = Backend::Dynamic;
  void* state_ = nullptr;
};

void setAnonymousMemory(bool enabled);

void prepareFork();
void parentFork();
void childFork();

bool hasRetainedYukiStates();
bool shutdownYukiBackend();

}  // namespace znn::module::linker
