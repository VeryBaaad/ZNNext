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

#include <fcntl.h>
#include <unistd.h>

#include <mutex>

#include "api/api.h"
#include "ipc/channel.h"
#include "log.h"
#include "module/handle.h"

namespace znn::api {
namespace {

int connectDirect(ModuleHandle* h) {
  const int fd = ipc::connectCompanionChannel(
      h->companion_nonce, h->companion_index, h->companion_token);
  if (fd >= 0) LOGI("companion: connected directly to the helper");
  return fd;
}

void dropChannel(ModuleHandle* h) { h->companion_channel.closeIfOwned(); }

}  // namespace

int connectCompanion(void* handle) {
  auto* h = static_cast<ModuleHandle*>(handle);
  if (!h || !h->has_companion) return -1;
#if defined(__cpp_exceptions)
  try {
#endif
    int listen_fd_raw = -1;
    bool listen_matches = false;
    uint32_t nonce = 0;
    pid_t owner_pid = -1;
    bool claimed_accept = false;
    {
      std::unique_lock<std::mutex> lk(h->companion_mutex);
      const pid_t self_pid = getpid();
      h->companion_cv.wait(lk, [&] {
        return !h->companion_accepting || h->listener_owner_pid != self_pid;
      });
      if (h->listener_owner_pid != self_pid) {
        h->companion_accepting = false;
        h->companion_in_flight_listen_fd.closeIfOwned();
      }

      if (h->companion_channel.valid() &&
          (h->listener_owner_pid != self_pid ||
           !h->companion_channel.matches() ||
           !ipc::channelUsable(h->companion_channel.fd))) {
        LOGW("companion: the inherited channel is gone, reconnecting");
        dropChannel(h);
      }

      if (h->companion_listen_fd.valid() &&
          (h->listener_owner_pid != self_pid ||
           !h->companion_listen_fd.matches() ||
           !ipc::listenerUsable(h->companion_listen_fd.fd))) {
        h->companion_listen_fd.closeIfOwned();
      }

      if (!h->companion_channel.valid() && h->companion_listen_fd.valid()) {
        h->companion_in_flight_listen_fd = h->companion_listen_fd.release();
        listen_fd_raw = h->companion_in_flight_listen_fd.fd;
        listen_matches = h->companion_in_flight_listen_fd.matches();
        nonce = h->companion_nonce;
        owner_pid = h->listener_owner_pid;
        h->companion_accepting = true;
        claimed_accept = true;
      }
    }

    if (claimed_accept) {
      struct AcceptGuard {
        ModuleHandle* handle;
        bool active = true;
        ~AcceptGuard() {
          if (active) {
            std::lock_guard<std::mutex> lk(handle->companion_mutex);
            handle->companion_in_flight_listen_fd.closeIfOwned();
            handle->companion_accepting = false;
            handle->companion_cv.notify_all();
          }
        }
      } accept_guard{h};

      const int timeout_ms =
          (owner_pid == getpid()) ? ipc::kChannelAcceptTimeoutMs : 0;
      const int accepted =
          (listen_fd_raw >= 0 && listen_matches)
              ? ipc::acceptChannel(listen_fd_raw, nonce, timeout_ms)
              : -1;
      std::lock_guard<std::mutex> lk(h->companion_mutex);
      h->companion_in_flight_listen_fd.closeIfOwned();
      if (accepted >= 0) {
        if (!h->companion_channel.valid()) {
          h->companion_channel.adopt(accepted);
        } else {
          close(accepted);
        }
      }
      h->companion_accepting = false;
      accept_guard.active = false;
      h->companion_cv.notify_all();
    }

    int channel_dup = -1;
    int channel_orig = -1;
    {
      std::lock_guard<std::mutex> lk(h->companion_mutex);
      if (h->companion_channel.valid() && h->companion_channel.matches()) {
        channel_orig = h->companion_channel.fd;
        channel_dup = fcntl(channel_orig, F_DUPFD_CLOEXEC, 0);
      } else if (h->companion_channel.valid()) {
        dropChannel(h);
      }
    }
    if (channel_dup >= 0) {
      int module_fd = -1;
      int helper_fd = -1;
      if (!ipc::makePeerPair(&module_fd, &helper_fd)) {
        close(channel_dup);
        if (module_fd >= 0) close(module_fd);
        if (helper_fd >= 0) close(helper_fd);
        LOGW("companion: failed to create socket pair for companion request");
        return -1;
      }
      const bool sent =
          ipc::sendFrame(channel_dup, ipc::kChannelConnect, helper_fd);
      close(channel_dup);
      if (sent) {
        close(helper_fd);
        return module_fd;
      }
      if (module_fd >= 0) close(module_fd);
      if (helper_fd >= 0) close(helper_fd);
      LOGW("companion: the inherited channel is dead, reconnecting");
      std::lock_guard<std::mutex> lk(h->companion_mutex);
      if (h->companion_channel.fd == channel_orig) {
        dropChannel(h);
      }
    }

    return connectDirect(h);
#if defined(__cpp_exceptions)
  } catch (...) {
    LOGE("connectCompanion failed with an exception");
    return -1;
  }
#endif
}

int connectCompanionUnavailable(void*) {
  LOGE("Companion API requires module API version >= 3 (connectCompanion)");
  return -1;
}

}  // namespace znn::api
