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

#include "process/mount_deny.h"

#include <fcntl.h>
#include <sched.h>
#include <sys/mount.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "log.h"

namespace znn::process {
namespace {

struct MountRecord {
  uint64_t id = 0;
  std::string root;
  std::string target;
  std::string source;
  std::string super_options;
};

std::vector<std::string_view> split_fields(std::string_view text) {
  std::vector<std::string_view> fields;
  size_t cursor = 0;
  while (cursor < text.size()) {
    while (cursor < text.size() &&
           std::isspace(static_cast<unsigned char>(text[cursor]))) {
      ++cursor;
    }
    if (cursor == text.size()) break;
    const size_t start = cursor;
    while (cursor < text.size() &&
           !std::isspace(static_cast<unsigned char>(text[cursor]))) {
      ++cursor;
    }
    fields.push_back(text.substr(start, cursor - start));
  }
  return fields;
}

bool parse_u64(std::string_view text, uint64_t* out) {
  if (text.empty()) return false;
  uint64_t value = 0;
  for (char ch : text) {
    if (ch < '0' || ch > '9') return false;
    value = value * 10 + static_cast<uint64_t>(ch - '0');
  }
  *out = value;
  return true;
}

std::string unescape_path(std::string_view text) {
  std::string result;
  result.reserve(text.size());
  for (size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '\\' && i + 3 < text.size() && text[i + 1] >= '0' &&
        text[i + 1] <= '3' && text[i + 2] >= '0' && text[i + 2] <= '7' &&
        text[i + 3] >= '0' && text[i + 3] <= '7') {
      const unsigned value = (static_cast<unsigned>(text[i + 1] - '0') << 6) |
                             (static_cast<unsigned>(text[i + 2] - '0') << 3) |
                             static_cast<unsigned>(text[i + 3] - '0');
      result.push_back(static_cast<char>(value));
      i += 3;
      continue;
    }
    result.push_back(text[i]);
  }
  return result;
}

bool path_is_or_under(const std::string& path, std::string_view base) {
  return path == base ||
         (path.size() > base.size() &&
          path.compare(0, base.size(), base) == 0 && path[base.size()] == '/');
}

bool options_reference_path(const std::string& options, std::string_view path) {
  size_t cursor = 0;
  while (cursor < options.size()) {
    cursor = options.find(path, cursor);
    if (cursor == std::string::npos) return false;
    const bool left_boundary = cursor == 0 || options[cursor - 1] == ',' ||
                               options[cursor - 1] == '=' ||
                               options[cursor - 1] == ':';
    const size_t end = cursor + path.size();
    const bool right_boundary = end == options.size() || options[end] == '/' ||
                                options[end] == ',' || options[end] == ':' ||
                                options[end] == ' ';
    if (left_boundary && right_boundary) return true;
    cursor += path.size();
  }
  return false;
}

bool read_mountinfo(std::string* output) {
  const int fd = open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  char buffer[8192];
  bool ok = true;
  for (;;) {
    const ssize_t count = read(fd, buffer, sizeof(buffer));
    if (count < 0 && errno == EINTR) continue;
    if (count < 0) {
      ok = false;
      break;
    }
    if (count == 0) break;
    if (output->size() + static_cast<size_t>(count) > 2 * 1024 * 1024) {
      ok = false;
      break;
    }
    output->append(buffer, static_cast<size_t>(count));
  }
  close(fd);
  return ok;
}

bool parse_mountinfo(std::string_view contents, std::vector<MountRecord>* out) {
  size_t cursor = 0;
  while (cursor < contents.size()) {
    const size_t newline = contents.find('\n', cursor);
    const size_t end =
        newline == std::string_view::npos ? contents.size() : newline;
    const std::string_view line = contents.substr(cursor, end - cursor);
    cursor = newline == std::string_view::npos ? contents.size() : newline + 1;
    if (line.empty()) continue;

    const size_t separator = line.find(" - ");
    if (separator == std::string_view::npos) continue;
    const auto left = split_fields(line.substr(0, separator));
    const auto right = split_fields(line.substr(separator + 3));
    if (left.size() < 5 || right.size() < 2) continue;

    MountRecord record;
    if (!parse_u64(left[0], &record.id)) continue;
    record.root = unescape_path(left[3]);
    record.target = unescape_path(left[4]);
    record.source = unescape_path(right[1]);
    if (right.size() >= 3) record.super_options = unescape_path(right[2]);
    out->push_back(std::move(record));
  }
  return true;
}

bool is_module_mount(const MountRecord& record,
                     const std::string& loop_source) {
  if (path_is_or_under(record.root, "/data/adb") ||
      path_is_or_under(record.root, "/adb") ||
      path_is_or_under(record.target, "/data/adb") ||
      path_is_or_under(record.target, "/adb") ||
      path_is_or_under(record.source, "/data/adb") ||
      path_is_or_under(record.source, "/adb")) {
    return true;
  }
  if (record.source == "magisk" || record.source == "KSU" ||
      record.source == "APatch" || record.source == "kpatch") {
    return true;
  }
  if (!loop_source.empty() && record.source == loop_source) return true;
  return options_reference_path(record.super_options, "/data/adb") ||
         options_reference_path(record.super_options, "/adb");
}

}  // namespace

bool hideDeniedMounts() {
  std::string contents;
  if (!read_mountinfo(&contents)) return false;
  std::vector<MountRecord> records;
  parse_mountinfo(contents, &records);

  std::string loop_source;
  for (const auto& record : records) {
    if (record.target == "/data/adb/modules" &&
        record.source.rfind("/dev/block/loop", 0) == 0) {
      loop_source = record.source;
      break;
    }
  }

  struct Target {
    uint64_t id;
    std::string path;
  };
  std::vector<Target> targets;
  for (const auto& record : records) {
    if (!is_module_mount(record, loop_source)) continue;
    targets.push_back({record.id, record.target});
  }
  if (targets.empty()) return true;

  std::sort(targets.begin(), targets.end(),
            [](const Target& left, const Target& right) {
              if (left.path.size() != right.path.size()) {
                return left.path.size() > right.path.size();
              }
              return left.id > right.id;
            });

  if (unshare(CLONE_NEWNS) != 0) {
    LOGW("denylist mount cleanup: unshare failed: %s", strerror(errno));
    return false;
  }
  if (mount(nullptr, "/", nullptr, MS_SLAVE | MS_REC, nullptr) != 0) {
    LOGW("denylist mount cleanup: mount propagation failed: %s",
         strerror(errno));
    return false;
  }
  bool ok = true;
  for (const auto& target : targets) {
    if (umount2(target.path.c_str(), MNT_DETACH) != 0) {
      LOGW("denylist mount cleanup: umount %s failed: %s", target.path.c_str(),
           strerror(errno));
      ok = false;
    }
  }
  return ok;
}

}  // namespace znn::process
