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

#include "process/code_cleanup.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "process/self.h"

namespace znn::process {
namespace {

size_t pageSize() {
  const long size = sysconf(_SC_PAGESIZE);
  return size > 0 ? static_cast<size_t>(size) : 4096;
}

}  // namespace

void clearStaleMainExecutablePages() {
  const std::string executable = exePath();
  if (executable.empty()) return;
  const size_t page_size = pageSize();

  for (const auto& map : parseMaps("self")) {
    if (!map.is_private || (map.perms & PROT_EXEC) == 0) continue;
    if (map.path != executable) continue;
    const size_t length = static_cast<size_t>(map.end - map.start);
    if (length == 0) continue;

    std::vector<uint8_t> file(length);
    const int fd = open(executable.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) continue;
    const ssize_t read_size =
        pread(fd, file.data(), file.size(), static_cast<off_t>(map.offset));
    close(fd);
    if (read_size != static_cast<ssize_t>(length)) continue;

    const auto* mapped = reinterpret_cast<const uint8_t*>(map.start);
    for (size_t offset = 0; offset < length; offset += page_size) {
      const size_t page_length = std::min(page_size, length - offset);
      if (memcmp(mapped + offset, file.data() + offset, page_length) != 0) {
        continue;
      }
      (void)madvise(reinterpret_cast<void*>(map.start + offset), page_length,
                    MADV_DONTNEED);
    }
  }
}

}  // namespace znn::process
