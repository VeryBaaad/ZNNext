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

#include <android/log.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <vector>

#include "host_internal.h"

#ifdef __ANDROID__
extern "C" uint64_t android_fdsan_get_owner_tag(int) __attribute__((weak));
#endif

namespace znn::zygisk {
namespace {

struct ModuleFd {
  int fd;
  uint32_t module_index;
  uint64_t device;
  uint64_t inode;
  int directory_ref;
};

std::vector<ModuleFd> module_fds;

bool same_directory_handle(int fd, int reference) {
#ifdef F_DUPFD_QUERY
  const int result = TEMP_FAILURE_RETRY(fcntl(reference, F_DUPFD_QUERY, fd));
  if (result >= 0) return result == 1;
  if (errno != EINVAL) return false;
#endif
  // Older kernels lack F_DUPFD_QUERY. Independent opens of the same directory
  // share an inode, but only duplicates share changes to file status flags.
  const int flags = TEMP_FAILURE_RETRY(fcntl(reference, F_GETFL));
  if (flags < 0 || TEMP_FAILURE_RETRY(fcntl(fd, F_GETFL)) != flags)
    return false;
  const int toggled = flags ^ O_NONBLOCK;
  if (TEMP_FAILURE_RETRY(fcntl(reference, F_SETFL, toggled)) != 0) return false;
  const bool matches = TEMP_FAILURE_RETRY(fcntl(fd, F_GETFL)) == toggled;
  return TEMP_FAILURE_RETRY(fcntl(reference, F_SETFL, flags)) == 0 && matches;
}

bool matches_record(int fd, const ModuleFd& record) {
#ifdef __ANDROID__
  if (android_fdsan_get_owner_tag && android_fdsan_get_owner_tag(fd))
    return false;
#endif
  struct stat status{};
  if (TEMP_FAILURE_RETRY(fstat(fd, &status)) != 0 ||
      status.st_dev != record.device || status.st_ino != record.inode)
    return false;
  return record.directory_ref < 0 ? S_ISSOCK(status.st_mode)
                                  : S_ISDIR(status.st_mode);
}

}  // namespace

int track_module_fd(int fd, uint32_t module_index) {
  if (fd < 0) return -1;
  HostState& host = state();
  auto* end = host.exempt_fds + host.exempt_count;
  host.exempt_count = std::remove(host.exempt_fds, end, fd) - host.exempt_fds;

  auto old = std::find_if(module_fds.begin(), module_fds.end(),
                          [fd](const ModuleFd& item) { return item.fd == fd; });
  if (old != module_fds.end()) {
    if (old->directory_ref >= 0 && matches_record(old->directory_ref, *old))
      close(old->directory_ref);
    module_fds.erase(old);
  }

  struct stat status{};
  if (TEMP_FAILURE_RETRY(fstat(fd, &status)) != 0) {
    const int error = errno;
    close(fd);
    errno = error;
    return -1;
  }
  if (!S_ISSOCK(status.st_mode) && !S_ISDIR(status.st_mode)) {
    close(fd);
    errno = EINVAL;
    return -1;
  }
  int reference = -1;
  if (S_ISDIR(status.st_mode)) {
    reference = TEMP_FAILURE_RETRY(fcntl(fd, F_DUPFD_CLOEXEC, 0));
    if (reference < 0) {
      const int error = errno;
      close(fd);
      errno = error;
      return -1;
    }
  }
  module_fds.push_back(
      {fd, module_index, status.st_dev, status.st_ino, reference});
  return fd;
}

void close_leaked_module_fds() {
  const HostState& host = state();
  const auto* end = host.exempt_fds + host.exempt_count;
  for (const ModuleFd& record : module_fds) {
    const bool directory = record.directory_ref >= 0;
    if (directory && !matches_record(record.directory_ref, record)) continue;
    const bool exempt = std::find(host.exempt_fds, end, record.fd) != end;
    if (!exempt && matches_record(record.fd, record) &&
        (!directory ||
         same_directory_handle(record.fd, record.directory_ref))) {
      close(record.fd);
      __android_log_print(
          ANDROID_LOG_WARN, "ZNNextZygisk",
          "module %u left %s fd %d open; closing it", record.module_index,
          directory ? "getModuleDir" : "connectCompanion", record.fd);
    }
    if (directory) close(record.directory_ref);
  }
  std::vector<ModuleFd>().swap(module_fds);
}

}  // namespace znn::zygisk
