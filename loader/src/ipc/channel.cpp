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

#include "ipc/channel.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "ipc/plan.h"
#include "log.h"

#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0x40000000
#endif

namespace znn::ipc {
namespace {

constexpr int kNonceBytes = 4;

void closeFd(int fd) {
  if (fd >= 0) close(fd);
}

bool isRootPeer(int fd) {
  struct ucred peer{};
  socklen_t size = sizeof(peer);
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0) return false;
  if (peer.uid != 0) {
    LOGW("companion channel: rejected peer uid %u",
         static_cast<unsigned>(peer.uid));
    return false;
  }
  return true;
}

int64_t monotonicNowMs() {
  struct timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000 +
         static_cast<int64_t>(ts.tv_nsec) / 1000000;
}

bool waitReadable(int fd, int timeout_ms) {
  const int64_t deadline = timeout_ms > 0 ? (monotonicNowMs() + timeout_ms) : 0;
  for (;;) {
    int wait_ms = timeout_ms;
    if (timeout_ms > 0) {
      const int64_t rem = deadline - monotonicNowMs();
      if (rem <= 0) return false;
      wait_ms = static_cast<int>(rem);
    }
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    const int rc = poll(&pfd, 1, wait_ms);
    if (rc > 0) {
      if ((pfd.revents & POLLNVAL) != 0) return false;
      return (pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0;
    }
    if (rc < 0 && errno == EINTR) continue;
    return false;
  }
}

bool waitWritable(int fd, int timeout_ms) {
  const int64_t deadline = timeout_ms > 0 ? (monotonicNowMs() + timeout_ms) : 0;
  for (;;) {
    int wait_ms = timeout_ms;
    if (timeout_ms > 0) {
      const int64_t rem = deadline - monotonicNowMs();
      if (rem <= 0) return false;
      wait_ms = static_cast<int>(rem);
    }
    struct pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    const int rc = poll(&pfd, 1, wait_ms);
    if (rc > 0) {
      if ((pfd.revents & POLLNVAL) != 0) return false;
      return (pfd.revents & (POLLOUT | POLLERR | POLLHUP)) != 0;
    }
    if (rc < 0 && errno == EINTR) continue;
    return false;
  }
}

void applySendTimeout(int fd, int timeout_ms) {
  struct timeval snd_timeout{};
  if (timeout_ms > 0) {
    snd_timeout.tv_sec = timeout_ms / 1000;
    snd_timeout.tv_usec = (timeout_ms % 1000) * 1000;
  }
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd_timeout,
                   sizeof(snd_timeout));
}

bool connectWithDeadline(int fd, const struct sockaddr* addr,
                         socklen_t addr_len, int timeout_ms, int* out_err) {
  const int flags = fcntl(fd, F_GETFL, 0);
  if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);

  int rc = connect(fd, addr, addr_len);
  int err = (rc == 0) ? 0 : errno;
  if (rc != 0 && (err == EINPROGRESS || err == EINTR)) {
    if (waitWritable(fd, timeout_ms)) {
      int so_err = 0;
      socklen_t len = sizeof(so_err);
      if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0) {
        rc = (so_err == 0) ? 0 : -1;
        err = so_err;
      } else {
        err = errno;
      }
    } else {
      err = ETIMEDOUT;
    }
  }

  if (flags >= 0) (void)fcntl(fd, F_SETFL, flags);
  if (out_err) *out_err = err;
  return rc == 0;
}

}  // namespace

size_t channelName(uint32_t nonce, uint32_t index, char* out) {
  out[0] = '\0';
  const int written =
      snprintf(out + 1, kChannelNameMax - 1, "znn.%08x.%u", nonce, index);
  if (written <= 0) return 1;
  return static_cast<size_t>(written) + 1;
}

size_t directChannelName(uint32_t nonce, uint32_t index, char* out) {
  out[0] = '\0';
  const int written =
      snprintf(out + 1, kChannelNameMax - 1, "znn.c.%08x.%u", nonce, index);
  if (written <= 0) return 1;
  return static_cast<size_t>(written) + 1;
}

size_t directoryChannelName(uint32_t nonce, char* out) {
  out[0] = '\0';
  const int written =
      snprintf(out + 1, kChannelNameMax - 1, "znn.d.%08x", nonce);
  if (written <= 0) return 1;
  return static_cast<size_t>(written) + 1;
}

bool channelUsable(int fd) {
  if (fd < 0) return false;
  if (fcntl(fd, F_GETFD) < 0) return false;
  int type = 0;
  socklen_t length = sizeof(type);
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) != 0) return false;
  if (type != SOCK_STREAM) return false;
  int accepting = 0;
  length = sizeof(accepting);
  if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &length) != 0)
    return false;
  if (accepting != 0) return false;
  struct ucred peer{};
  length = sizeof(peer);
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &length) != 0)
    return false;
  return peer.uid == 0;
}

bool listenerUsable(int fd) {
  if (fd < 0) return false;
  if (fcntl(fd, F_GETFD) < 0) return false;
  int type = 0;
  socklen_t length = sizeof(type);
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) != 0) return false;
  if (type != SOCK_STREAM) return false;
  int accepting = 0;
  length = sizeof(accepting);
  if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &length) != 0)
    return false;
  return accepting != 0;
}

int connectCompanionChannel(uint32_t nonce, uint32_t index,
                            const uint8_t* token) {
  struct sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  const size_t name_len = directChannelName(nonce, index, addr.sun_path);
  const socklen_t addr_len =
      static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + name_len);

  constexpr int kDirectConnectRetryBudgetMs = 1500;
  const int64_t retry_deadline = monotonicNowMs() + kDirectConnectRetryBudgetMs;
  int fd = -1;
  int last_err = 0;

  for (;;) {
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
      LOGW("companion: direct socket failed: %s", strerror(errno));
      return -1;
    }
    const int64_t rem = retry_deadline - monotonicNowMs();
    if (rem <= 0) {
      close(fd);
      LOGW("companion: timed out reaching the direct channel");
      return -1;
    }
    const int attempt_timeout = static_cast<int>(
        rem < kChannelSendTimeoutMs ? rem : kChannelSendTimeoutMs);
    if (connectWithDeadline(fd, reinterpret_cast<const struct sockaddr*>(&addr),
                            addr_len, attempt_timeout, &last_err)) {
      break;
    }
    close(fd);
    fd = -1;
    if ((last_err == ECONNREFUSED || last_err == ENOENT ||
         last_err == EAGAIN) &&
        monotonicNowMs() < retry_deadline) {
      struct timespec req{0, 10 * 1000 * 1000};
      nanosleep(&req, nullptr);
      continue;
    }
    LOGW("companion: cannot reach the direct channel: %s", strerror(last_err));
    return -1;
  }

  applySendTimeout(fd, kChannelSendTimeoutMs);
  if (!isRootPeer(fd)) {
    close(fd);
    return -1;
  }

  if (token) {
    size_t off = 0;
    while (off < kCompanionTokenBytes) {
      const ssize_t n =
          send(fd, token + off, kCompanionTokenBytes - off, MSG_NOSIGNAL);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) {
        LOGW("companion: cannot prove the direct channel: %s", strerror(errno));
        close(fd);
        return -1;
      }
      off += static_cast<size_t>(n);
    }
  }

  applySendTimeout(fd, 0);
  return fd;
}

int connectModuleDirChannel(uint32_t nonce, uint32_t index,
                            const uint8_t* token) {
  if (!token) return -1;
  struct sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  const size_t name_len = directoryChannelName(nonce, addr.sun_path);
  const socklen_t addr_len =
      static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + name_len);

  constexpr int kRetryBudgetMs = 1500;
  const int64_t retry_deadline = monotonicNowMs() + kRetryBudgetMs;
  int fd = -1;
  int last_err = 0;
  for (;;) {
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    const int64_t rem = retry_deadline - monotonicNowMs();
    if (rem <= 0) {
      close(fd);
      return -1;
    }
    const int attempt_timeout = static_cast<int>(
        rem < kChannelSendTimeoutMs ? rem : kChannelSendTimeoutMs);
    if (connectWithDeadline(fd, reinterpret_cast<const sockaddr*>(&addr),
                            addr_len, attempt_timeout, &last_err)) {
      break;
    }
    close(fd);
    fd = -1;
    if ((last_err == ECONNREFUSED || last_err == ENOENT ||
         last_err == EAGAIN) &&
        monotonicNowMs() < retry_deadline) {
      struct timespec req{0, 10 * 1000 * 1000};
      nanosleep(&req, nullptr);
      continue;
    }
    return -1;
  }
  if (!isRootPeer(fd)) {
    close(fd);
    return -1;
  }
  applySendTimeout(fd, kChannelSendTimeoutMs);
  size_t offset = 0;
  while (offset < kCompanionTokenBytes) {
    const ssize_t n =
        send(fd, token + offset, kCompanionTokenBytes - offset, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      close(fd);
      return -1;
    }
    offset += static_cast<size_t>(n);
  }
  const uint32_t module_index = index;
  offset = 0;
  const auto* bytes = reinterpret_cast<const uint8_t*>(&module_index);
  while (offset < sizeof(module_index)) {
    const ssize_t n =
        send(fd, bytes + offset, sizeof(module_index) - offset, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      close(fd);
      return -1;
    }
    offset += static_cast<size_t>(n);
  }
  if (!waitReadable(fd, kChannelAcceptTimeoutMs)) {
    close(fd);
    return -1;
  }
  uint8_t command = 0;
  int directory_fd = -1;
  if (!recvFrame(fd, &command, &directory_fd)) {
    close(fd);
    if (directory_fd >= 0) close(directory_fd);
    return -1;
  }
  close(fd);
  return directory_fd;
}

int bindChannel(uint32_t nonce, uint32_t index) {
  const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0) {
    LOGE("companion channel %u: socket failed: %s", index, strerror(errno));
    return -1;
  }

  struct sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  const size_t name_len = channelName(nonce, index, addr.sun_path);
  const socklen_t addr_len =
      static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + name_len);
  if (bind(fd, reinterpret_cast<struct sockaddr*>(&addr), addr_len) != 0) {
    LOGE("companion channel %u: bind failed: %s", index, strerror(errno));
    close(fd);
    return -1;
  }
  if (listen(fd, kChannelBacklog) != 0) {
    LOGE("companion channel %u: listen failed: %s", index, strerror(errno));
    close(fd);
    return -1;
  }
  return fd;
}

int acceptChannel(int listen_fd, uint32_t nonce, int timeout_ms) {
  if (listen_fd < 0) return -1;

  const int effective_timeout_ms =
      timeout_ms >= 0 ? timeout_ms : kChannelAcceptTimeoutMs;
  const int64_t deadline = monotonicNowMs() + effective_timeout_ms;
  bool first_attempt = true;

  for (;;) {
    int accept_wait = 0;
    if (effective_timeout_ms > 0) {
      const int64_t rem = deadline - monotonicNowMs();
      if (rem <= 0 && !first_attempt) {
        LOGW("companion channel: no helper connected within %d ms",
             effective_timeout_ms);
        return -1;
      }
      accept_wait = rem > 0 ? static_cast<int>(rem) : 0;
    } else if (!first_attempt) {
      return -1;
    }
    first_attempt = false;

    if (!waitReadable(listen_fd, accept_wait)) {
      if (effective_timeout_ms > 0) {
        LOGW("companion channel: no helper connected within %d ms",
             effective_timeout_ms);
      }
      return -1;
    }

    const int fd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
    if (fd < 0) {
      if (errno == EINTR || errno == EAGAIN) continue;
      LOGW("companion channel: accept failed: %s", strerror(errno));
      return -1;
    }
    if (!isRootPeer(fd)) {
      close(fd);
      if (effective_timeout_ms == 0) return -1;
      continue;
    }

    uint8_t proof[kNonceBytes] = {};
    size_t off = 0;
    bool proof_ok = true;
    constexpr int kNonceProofMinTimeoutMs = 250;
    const int64_t proof_deadline =
        (effective_timeout_ms > 0)
            ? deadline
            : (monotonicNowMs() + kNonceProofMinTimeoutMs);
    while (off < sizeof(proof)) {
      const int64_t rem = proof_deadline - monotonicNowMs();
      if (rem <= 0 || !waitReadable(fd, static_cast<int>(rem))) {
        LOGW("companion channel: helper did not send its nonce");
        proof_ok = false;
        break;
      }
      const ssize_t n =
          recv(fd, proof + off, sizeof(proof) - off, MSG_DONTWAIT);
      if (n < 0 &&
          (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
        continue;
      }
      if (n == 0) {
        LOGW(
            "companion channel: helper closed connection before sending nonce");
        proof_ok = false;
        break;
      }
      if (n < 0) {
        LOGW("companion channel: cannot read the nonce: %s", strerror(errno));
        proof_ok = false;
        break;
      }
      off += static_cast<size_t>(n);
    }
    if (!proof_ok) {
      close(fd);
      if (effective_timeout_ms == 0) return -1;
      continue;
    }
    if (memcmp(proof, &nonce, sizeof(proof)) != 0) {
      LOGW("companion channel: nonce mismatch, dropping the connection");
      close(fd);
      if (effective_timeout_ms == 0) return -1;
      continue;
    }
    applySendTimeout(fd, kChannelSendTimeoutMs);
    return fd;
  }
}

bool makePeerPair(int* out_module_fd, int* out_helper_fd) {
  int sv[2] = {-1, -1};
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
    LOGW("companion: socketpair failed: %s", strerror(errno));
    return false;
  }
  *out_module_fd = sv[0];
  *out_helper_fd = sv[1];
  return true;
}

bool sendFrame(int fd, uint8_t command, int payload_fd) {
  struct iovec iov{};
  iov.iov_base = &command;
  iov.iov_len = sizeof(command);

  alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(int))] = {};
  struct msghdr msg{};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  if (payload_fd >= 0) {
    msg.msg_control = cmsg_buf;
    msg.msg_controllen = sizeof(cmsg_buf);
    struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &payload_fd, sizeof(int));
  }

  for (;;) {
    const ssize_t n = sendmsg(fd, &msg, MSG_NOSIGNAL);
    if (n < 0 && errno == EINTR) continue;
    return n > 0;
  }
}

bool recvFrame(int fd, uint8_t* command, int* out_fd) {
  if (!command) return false;
  alignas(struct cmsghdr) char cmsg_buf[CMSG_SPACE(sizeof(int))] = {};
  struct iovec iov{};
  iov.iov_base = command;
  iov.iov_len = sizeof(*command);
  struct msghdr msg{};
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg_buf;
  msg.msg_controllen = sizeof(cmsg_buf);

  ssize_t n;
  for (;;) {
    msg.msg_control = cmsg_buf;
    msg.msg_controllen = sizeof(cmsg_buf);
    msg.msg_flags = 0;
    n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    if (n < 0 && errno == EINTR) continue;
    break;
  }
  if (n <= 0) {
    if (n == 0) {
      for (struct cmsghdr* c = CMSG_FIRSTHDR(&msg); c;
           c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
        if (c->cmsg_len < CMSG_LEN(sizeof(int))) continue;
        const size_t payload_bytes = c->cmsg_len - CMSG_LEN(0);
        const size_t fd_count = payload_bytes / sizeof(int);
        const auto* raw_fds =
            reinterpret_cast<const unsigned char*>(CMSG_DATA(c));
        for (size_t i = 0; i < fd_count; ++i) {
          int incoming = -1;
          memcpy(&incoming, raw_fds + i * sizeof(int), sizeof(int));
          if (incoming >= 0) close(incoming);
        }
      }
    }
    return false;
  }

  int received = -1;
  for (struct cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
    if (c->cmsg_len < CMSG_LEN(sizeof(int))) continue;
    const size_t payload_bytes = c->cmsg_len - CMSG_LEN(0);
    const size_t fd_count = payload_bytes / sizeof(int);
    const auto* raw_fds = reinterpret_cast<const unsigned char*>(CMSG_DATA(c));
    for (size_t i = 0; i < fd_count; ++i) {
      int incoming = -1;
      memcpy(&incoming, raw_fds + i * sizeof(int), sizeof(int));
      if (incoming < 0) continue;
      if (received < 0) {
        const int fd_flags = fcntl(incoming, F_GETFD);
        if (fd_flags >= 0 && (fd_flags & FD_CLOEXEC) == 0) {
          (void)fcntl(incoming, F_SETFD, fd_flags | FD_CLOEXEC);
        }
        received = incoming;
      } else {
        closeFd(incoming);
      }
    }
  }
  if ((msg.msg_flags & MSG_CTRUNC) != 0) {
    closeFd(received);
    return false;
  }
  if (out_fd)
    *out_fd = received;
  else
    closeFd(received);
  return true;
}

}  // namespace znn::ipc
