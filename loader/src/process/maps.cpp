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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "process/internal.h"
#include "process/self.h"

namespace znn::process {
namespace {

constexpr size_t kMaxProcFileBytes = 64u * 1024u * 1024u;

bool isSpawnerName(const std::string& name) {
  return name == "hyos_spawner" || name == "zygote" || name == "zygote64" ||
         name == "zygote_next" || name == "usap32" || name == "usap64" ||
         name == "webview_zygote" || name == "webview_zygote32" ||
         name == "webview_zygote64";
}

void parseMapLine(const std::string& line, std::vector<MapEntry>* result) {
  uintptr_t start = 0, end = 0;
  uint64_t offset = 0;
  unsigned int devmaj = 0, devmin = 0;
  uint64_t inode = 0;
  char perms[8] = {0};
  int path_pos = 0;
  const int n =
      sscanf(line.c_str(),
             "%" SCNxPTR "-%" SCNxPTR " %7s %" SCNx64 " %x:%x %" SCNu64 "%n",
             &start, &end, perms, &offset, &devmaj, &devmin, &inode, &path_pos);
  if (n < 7) return;

  MapEntry e;
  e.start = start;
  e.end = end;
  e.offset = offset;
  e.dev = static_cast<dev_t>(makedev(devmaj, devmin));
  e.inode = inode;
  e.is_private = (perms[3] == 'p');
  if (perms[0] == 'r') e.perms |= PROT_READ;
  if (perms[1] == 'w') e.perms |= PROT_WRITE;
  if (perms[2] == 'x') e.perms |= PROT_EXEC;
  if (path_pos > 0 && static_cast<size_t>(path_pos) <= line.size()) {
    const char* p = line.c_str() + path_pos;
    while (*p == ' ' || *p == '\t') ++p;
    const size_t len = strcspn(p, "\r\n");
    e.path.assign(p, len);
  }
  result->push_back(std::move(e));
}

}  // namespace

namespace detail {

bool readProcFile(const char* path, std::string* out) {
  if (!path || !out) return false;
  out->clear();
  const int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  char chunk[8192];
  bool ok = true;
  for (;;) {
    const ssize_t n = read(fd, chunk, sizeof(chunk));
    if (n < 0) {
      if (errno == EINTR) continue;
      ok = false;
      break;
    }
    if (n == 0) break;
    if (static_cast<size_t>(n) > kMaxProcFileBytes - out->size()) {
      ok = false;
      break;
    }
    out->append(chunk, static_cast<size_t>(n));
  }
  close(fd);
  if (!ok) out->clear();
  return ok;
}

bool isCompat16kExecMap(const MapEntry& m) {
  if (!m.is_private || m.inode != 0) return false;
  if ((m.perms & PROT_READ) == 0 || (m.perms & PROT_EXEC) == 0) return false;
  return m.path == "[anon:page size compat]" ||
         m.path.rfind("[anon:16k:", 0) == 0;
}

std::string stripDeletedSuffix(const std::string& p) {
  static constexpr char kDeleted[] = " (deleted)";
  constexpr size_t kDeletedLen = sizeof(kDeleted) - 1;
  if (p.size() > kDeletedLen &&
      p.compare(p.size() - kDeletedLen, kDeletedLen, kDeleted) == 0) {
    return p.substr(0, p.size() - kDeletedLen);
  }
  return p;
}

std::string extractCompat16kPath(const std::string& map_path) {
  static constexpr char kPrefix[] = "[anon:16k:";
  constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
  if (map_path.size() <= kPrefixLen + 1 ||
      map_path.compare(0, kPrefixLen, kPrefix) != 0 || map_path.back() != ']') {
    return {};
  }
  std::string inner =
      map_path.substr(kPrefixLen, map_path.size() - kPrefixLen - 1);
  if (inner.empty() || inner[0] != '/') return {};
  return inner;
}

const MapEntry* findMapCovering(const std::vector<MapEntry>& maps,
                                uintptr_t addr, size_t len) {
  if (len == 0 || addr > UINTPTR_MAX - len) return nullptr;
  const uintptr_t end = addr + len;
  for (const auto& m : maps) {
    if (addr >= m.start && end <= m.end) return &m;
  }
  return nullptr;
}

}  // namespace detail

std::string exePath() {
  char buf[PATH_MAX];
  const ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n <= 0) return {};
  return detail::stripDeletedSuffix(std::string(buf, static_cast<size_t>(n)));
}

std::string exeName() {
  const std::string p = exePath();
  const auto pos = p.rfind('/');
  return pos == std::string::npos ? p : p.substr(pos + 1);
}

bool isSpawnerProcess() {
  const std::string exe = exeName();
  if (isSpawnerName(exe)) return true;
  if (exe != "app_process" && exe != "app_process32" &&
      exe != "app_process64") {
    return false;
  }
  const int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  char buf[4096];
  size_t total = 0;
  while (total < sizeof(buf)) {
    const ssize_t n = read(fd, buf + total, sizeof(buf) - total);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    total += static_cast<size_t>(n);
  }
  close(fd);
  size_t pos = 0;
  size_t arg_index = 0;
  while (pos < total) {
    const size_t len = strnlen(buf + pos, total - pos);
    size_t trimmed = len;
    while (trimmed > 0 &&
           (buf[pos + trimmed - 1] == ' ' || buf[pos + trimmed - 1] == '\t')) {
      --trimmed;
    }
    const std::string arg(buf + pos, trimmed);
    if (arg_index == 0) {
      const auto slash = arg.rfind('/');
      const std::string base =
          slash == std::string::npos ? arg : arg.substr(slash + 1);
      if (isSpawnerName(base)) return true;
    } else if (arg == "--zygote") {
      return true;
    }
    pos += len + 1;
    ++arg_index;
  }
  return false;
}

std::vector<MapEntry> parseMaps(const std::string& pid) {
  return parseMapsPath("/proc/" + pid + "/maps");
}

std::vector<MapEntry> parseMapsPath(const std::string& path) {
  std::vector<MapEntry> result;
  const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) return result;

  char chunk[8192];
  std::string carry;
  std::string line_buf;
  size_t total_bytes = 0;
  bool ok = true;

  for (;;) {
    const ssize_t n = read(fd, chunk, sizeof(chunk));
    if (n < 0) {
      if (errno == EINTR) continue;
      ok = false;
      break;
    }
    if (n == 0) {
      if (!carry.empty()) parseMapLine(carry, &result);
      break;
    }
    const size_t count = static_cast<size_t>(n);
    if (count > kMaxProcFileBytes - total_bytes) {
      ok = false;
      break;
    }
    total_bytes += count;
    size_t offset = 0;
    while (offset < count) {
      const void* nl_ptr = memchr(chunk + offset, '\n', count - offset);
      if (!nl_ptr) {
        carry.append(chunk + offset, count - offset);
        break;
      }
      const size_t seg_len =
          static_cast<const char*>(nl_ptr) - (chunk + offset);
      if (carry.empty()) {
        line_buf.assign(chunk + offset, seg_len);
        parseMapLine(line_buf, &result);
      } else {
        carry.append(chunk + offset, seg_len);
        parseMapLine(carry, &result);
        carry.clear();
      }
      offset += seg_len + 1;
    }
  }
  close(fd);
  if (!ok) result.clear();
  return result;
}

bool isSingleThreadedSelf() {
  const int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    std::string content;
    content.reserve(4096);
    char chunk[2048];
    bool eof = false;
    while (content.size() < 65536) {
      const ssize_t n = read(fd, chunk, sizeof(chunk));
      if (n < 0 && errno == EINTR) continue;
      if (n == 0) {
        eof = true;
        break;
      }
      if (n < 0) break;
      content.append(chunk, static_cast<size_t>(n));
    }
    close(fd);
    if (eof && !content.empty()) {
      const char* search = content.c_str();
      while (const char* hit = strstr(search, "\nThreads:")) {
        const char* p = hit + 9;
        while (*p == ' ' || *p == '\t') ++p;
        char* end = nullptr;
        const long count = strtol(p, &end, 10);
        if (end != p && count > 0 && (*end == '\n' || *end == '\r')) {
          const char* next_line = end;
          while (*next_line == '\r' || *next_line == '\n') ++next_line;
          if (strncmp(next_line, "SigQ:", 5) == 0) {
            return count == 1;
          }
        }
        search = hit + 9;
      }
    }
  }

  DIR* dir = opendir("/proc/self/task");
  if (!dir) return false;
  int count = 0;
  while (struct dirent* ent = readdir(dir)) {
    if (ent->d_name[0] == '.') continue;
    ++count;
    if (count > 1) break;
  }
  closedir(dir);
  return count == 1;
}

bool withinSinglePage(uintptr_t addr, size_t len) {
  if (addr == 0 || len == 0) return false;
  const uintptr_t ps = detail::validPageSize();
  if (ps == 0) return false;
  uintptr_t end_addr = 0;
  if (__builtin_add_overflow(addr, len - 1, &end_addr)) return false;
  const uintptr_t mask = ~(ps - 1);
  return (addr & mask) == (end_addr & mask);
}

bool computePageRange(uintptr_t addr, size_t len, uintptr_t* out_begin,
                      size_t* out_len) {
  if (addr == 0 || len == 0) return false;
  const uintptr_t ps = detail::validPageSize();
  if (ps == 0) return false;
  const uintptr_t mask = ps - 1;
  uintptr_t last_byte = 0;
  if (__builtin_add_overflow(addr, len - 1, &last_byte)) return false;
  const uintptr_t begin = addr & ~mask;
  const uintptr_t last_page = last_byte & ~mask;
  uintptr_t span = 0;
  if (__builtin_add_overflow(last_page - begin, ps, &span)) return false;
  if (begin > UINTPTR_MAX - span) return false;
  if (out_begin) *out_begin = begin;
  if (out_len) *out_len = static_cast<size_t>(span);
  return true;
}

}  // namespace znn::process
