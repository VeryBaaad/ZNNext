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

#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>

#include <condition_variable>
#include <mutex>
#include <string>

#include "module/linker.h"
#include "zygisk_next_api.h"

namespace znn {

struct TrackedFd {
  static constexpr int kMinRelocatedFd = 512;

  int fd = -1;
  uint64_t dev = 0;
  uint64_t ino = 0;
  bool has_id = false;

  bool valid() const { return fd >= 0; }

  bool matches() const {
    if (fd < 0 || !has_id) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0) return false;
    return static_cast<uint64_t>(st.st_dev) == dev &&
           static_cast<uint64_t>(st.st_ino) == ino;
  }

  void adopt(int raw_fd) {
    closeIfOwned();
    if (raw_fd < 0) return;
    struct stat st{};
    if (fstat(raw_fd, &st) != 0) {
      close(raw_fd);
      return;
    }
    dev = static_cast<uint64_t>(st.st_dev);
    ino = static_cast<uint64_t>(st.st_ino);
    has_id = true;
    const int moved = fcntl(raw_fd, F_DUPFD_CLOEXEC, kMinRelocatedFd);
    if (moved >= 0) {
      close(raw_fd);
      fd = moved;
    } else {
      const int flags = fcntl(raw_fd, F_GETFD);
      if (flags >= 0 && (flags & FD_CLOEXEC) == 0) {
        (void)fcntl(raw_fd, F_SETFD, flags | FD_CLOEXEC);
      }
      fd = raw_fd;
    }
  }

  TrackedFd release() {
    TrackedFd out = *this;
    *this = TrackedFd{};
    return out;
  }

  void closeIfOwned() {
    if (fd >= 0 && matches()) {
      close(fd);
    }
    *this = TrackedFd{};
  }
};

struct ModuleHandle {
  ModuleHandle() = default;
  ModuleHandle(const ModuleHandle&) = delete;
  ModuleHandle& operator=(const ModuleHandle&) = delete;
  ~ModuleHandle() {
    companion_listen_fd.closeIfOwned();
    companion_in_flight_listen_fd.closeIfOwned();
    companion_channel.closeIfOwned();
  }

  std::string lib_path;
  module::linker::Library module_library;
  bool has_companion = false;
  uint32_t companion_nonce = 0;
  uint32_t companion_index = 0;
  uint8_t companion_token[16] = {};
  std::mutex companion_mutex;
  std::condition_variable companion_cv;
  bool companion_accepting = false;
  pid_t listener_owner_pid = -1;
  void (*module_callback)(void*, const ZygiskNextAPI*) = nullptr;
  const ZygiskNextAPI* module_api = nullptr;
  TrackedFd companion_listen_fd;
  TrackedFd companion_in_flight_listen_fd;
  TrackedFd companion_channel;
};

}  // namespace znn
