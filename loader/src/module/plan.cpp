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

#include "module/plan.h"

#include <string.h>
#include <unistd.h>

#include "ipc/plan.h"
#include "log.h"

namespace znn::module {
namespace {

constexpr size_t kMinPlanBytes = sizeof(ipc::Plan);

bool blobString(const char* blob, size_t blob_size, ipc::PlanString ref,
                std::string& out) {
  if (ref.length == 0) return true;
  const size_t offset = ref.offset;
  const size_t length = ref.length;
  if (offset > blob_size || length > blob_size - offset) return false;
  const size_t end = offset + length;
  if (end >= blob_size) return false;
  if (blob[end] != '\0') return false;
  out.assign(blob + offset, length);
  return true;
}

}  // namespace

bool parsePlan(const void* raw, Plan& out) {
  if (!raw) return false;

  ipc::Plan header{};
  memcpy(&header, raw, sizeof(header));
  if (header.magic != ipc::kPlanMagic) {
    LOGE("boot plan: bad magic %#x", header.magic);
    return false;
  }
  if (header.version != ipc::kPlanVersion) {
    LOGE("boot plan: unsupported version %u", header.version);
    return false;
  }
  if (header.size < kMinPlanBytes || header.size > ipc::kPlanMaxBytes) {
    LOGE("boot plan: implausible size %u", header.size);
    return false;
  }
  if (header.module_count > ipc::kPlanMaxModules) {
    LOGE("boot plan: %u modules is more than we accept", header.module_count);
    return false;
  }

  const size_t records =
      static_cast<size_t>(header.module_count) * ipc::kPlanModuleSize;
  if (kMinPlanBytes + records > header.size) {
    LOGE("boot plan: %u modules do not fit in %u bytes", header.module_count,
         header.size);
    return false;
  }

  const auto* base = static_cast<const char*>(raw);
  const char* blob = base + kMinPlanBytes + records;
  const size_t blob_size = header.size - kMinPlanBytes - records;

  ipc::PlanModule mods[ipc::kPlanMaxModules]{};
  if (records > 0) {
    memcpy(mods, base + kMinPlanBytes, records);
  }

  out = Plan();
  bool committed = false;
  const int header_fds[6] = {header.loader_fd, header.zygisk_fd,
                             header.inline_fd, header.inline_fallback_fd,
                             header.plt_fd,    header.plt_fallback_fd};
  struct RawFdCleanup {
    const int* plugin_entries;
    const ipc::PlanModule* entries;
    uint32_t count;
    Plan* target;
    bool* done;
    ~RawFdCleanup() noexcept {
      if (!*done) {
        target->inline_fd = -1;
        target->zygisk_fd = -1;
        target->inline_fallback_fd = -1;
        target->plt_fd = -1;
        target->plt_fallback_fd = -1;
        for (auto& owned : target->modules) {
          owned.fd = -1;
        }
        target->modules.clear();

        int seen[6 + ipc::kPlanMaxModules]{};
        size_t seen_count = 0;
        auto closeUnique = [&](int fd) {
          if (fd < 0) return;
          for (size_t i = 0; i < seen_count; ++i) {
            if (seen[i] == fd) return;
          }
          seen[seen_count++] = fd;
          close(fd);
        };
        for (size_t i = 0; i < 6; ++i) {
          closeUnique(plugin_entries[i]);
        }
        for (uint32_t i = 0; i < count; ++i) {
          closeUnique(entries[i].fd);
        }
      }
    }
  } fd_guard{header_fds, mods, header.module_count, &out, &committed};

  int unique_fds[6 + ipc::kPlanMaxModules]{};
  size_t unique_count = 0;
  auto trackUniqueFd = [&](int fd) -> bool {
    if (fd < 0) return true;
    for (size_t i = 0; i < unique_count; ++i) {
      if (unique_fds[i] == fd) return false;
    }
    unique_fds[unique_count++] = fd;
    return true;
  };
  for (size_t i = 0; i < 6; ++i) {
    if (!trackUniqueFd(header_fds[i])) {
      LOGE("boot plan: header duplicates descriptor %d", header_fds[i]);
      return false;
    }
  }

  out.nonce = header.nonce;
  if ((header.options & ~(ipc::kPlanAllowInlineChain | ipc::kPlanBuiltinZygisk |
                          ipc::kPlanAnonymousMemory)) != 0) {
    LOGE("boot plan: unsupported options %#x", header.options);
    return false;
  }
  out.allow_inline_chain = (header.options & ipc::kPlanAllowInlineChain) != 0;
  out.anonymous_memory = (header.options & ipc::kPlanAnonymousMemory) != 0;
  out.zygisk_fd = header.zygisk_fd;
  memcpy(out.token, header.token, sizeof(out.token));
  out.inline_fd = header.inline_fd;
  out.inline_fallback_fd = header.inline_fallback_fd;
  out.plt_fd = header.plt_fd;
  out.plt_fallback_fd = header.plt_fallback_fd;
  if (!blobString(blob, blob_size, header.inline_engine, out.inline_engine) ||
      !blobString(blob, blob_size, header.inline_fallback_engine,
                  out.inline_fallback_engine) ||
      !blobString(blob, blob_size, header.plt_engine, out.plt_engine) ||
      !blobString(blob, blob_size, header.plt_fallback_engine,
                  out.plt_fallback_engine) ||
      !blobString(blob, blob_size, header.debugdata, out.debugdata) ||
      !blobString(blob, blob_size, header.linker, out.linker)) {
    LOGE("boot plan: option names are out of bounds");
    return false;
  }

  out.modules.reserve(header.module_count);
  for (uint32_t i = 0; i < header.module_count; ++i) {
    PlanModule m;
    m.fd = mods[i].fd;
    m.companion = (mods[i].flags & ipc::kPlanModuleCompanion) != 0;
    m.zygisk = (mods[i].flags & ipc::kPlanModuleZygisk) != 0;
    m.index = mods[i].index;
    if (m.fd < 0) {
      LOGE("boot plan: module %u has no library descriptor", i);
      return false;
    }
    if (!trackUniqueFd(m.fd)) {
      LOGE("boot plan: module %u duplicates descriptor %d", i, m.fd);
      return false;
    }
    if (m.index >= ipc::kPlanMaxModules) {
      LOGE("boot plan: module %u has an implausible index %u", i, m.index);
      return false;
    }
    if (!blobString(blob, blob_size, mods[i].path, m.path)) {
      LOGE("boot plan: module %u path is out of bounds", i);
      return false;
    }
    out.modules.push_back(std::move(m));
  }
  committed = true;
  if (header.loader_fd >= 0) {
    close(header.loader_fd);
  }
  return true;
}

}  // namespace znn::module
