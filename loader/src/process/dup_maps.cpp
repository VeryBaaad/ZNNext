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

#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include <string>
#include <vector>

#include "process/internal.h"
#include "process/self.h"

namespace znn::process {
namespace {

bool inSelfSpan(const MapEntry& m, uintptr_t self_start, uintptr_t self_end) {
  return self_end > self_start && m.start >= self_start && m.end <= self_end;
}

bool offsetMatchesImageSpan(uint64_t map_offset, size_t map_span,
                            uint64_t expected_offset, size_t file_size) {
  uint64_t map_end = UINT64_MAX;
  if (map_span > 0) {
    if (__builtin_add_overflow(map_offset, static_cast<uint64_t>(map_span),
                               &map_end)) {
      map_end = UINT64_MAX;
    }
  } else {
    map_end = (map_offset == UINT64_MAX) ? UINT64_MAX : (map_offset + 1);
  }
  if (file_size > 0) {
    uint64_t end_offset = UINT64_MAX;
    if (__builtin_add_overflow(expected_offset,
                               static_cast<uint64_t>(file_size), &end_offset)) {
      end_offset = UINT64_MAX;
    }
    return map_end > expected_offset && map_offset < end_offset;
  }
  return expected_offset >= map_offset && expected_offset < map_end;
}

void computePhdrImageBase(const struct dl_phdr_info* info, uintptr_t page_size,
                          uintptr_t* out_raw_base,
                          uintptr_t* out_aligned_base) {
  uintptr_t raw_base = static_cast<uintptr_t>(info->dlpi_addr);
  uintptr_t aligned_base = raw_base;
  if (info->dlpi_phdr && info->dlpi_phnum > 0) {
    uintptr_t min_va = UINTPTR_MAX;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
      if (info->dlpi_phdr[i].p_type == PT_LOAD &&
          info->dlpi_phdr[i].p_vaddr < min_va) {
        min_va = static_cast<uintptr_t>(info->dlpi_phdr[i].p_vaddr);
      }
    }
    if (min_va != UINTPTR_MAX) {
      raw_base = static_cast<uintptr_t>(info->dlpi_addr) + min_va;
      const uintptr_t aligned_va =
          page_size > 0 ? (min_va & ~(page_size - 1)) : min_va;
      aligned_base = static_cast<uintptr_t>(info->dlpi_addr) + aligned_va;
    }
  }
  *out_raw_base = raw_base;
  *out_aligned_base = aligned_base;
}

bool isSameSelfImage(uintptr_t raw_base, uintptr_t aligned_base,
                     uintptr_t expected_base, uintptr_t self_start,
                     uintptr_t self_end) {
  if (raw_base == expected_base || aligned_base == expected_base) return true;
  if (self_end > self_start) {
    if ((raw_base >= self_start && raw_base < self_end) ||
        (aligned_base >= self_start && aligned_base < self_end)) {
      return true;
    }
  }
  return false;
}

bool basenameMatches(const std::string& path, const std::string& base_name) {
  if (path == base_name) return true;
  const size_t base_len = base_name.size();
  return path.size() > base_len && path[path.size() - base_len - 1] == '/' &&
         path.compare(path.size() - base_len, base_len, base_name) == 0;
}

}  // namespace

bool pathHasDuplicateHeaderMapping(const char* path, uintptr_t expected_base,
                                   uint64_t expected_offset,
                                   uintptr_t self_vma_start,
                                   uintptr_t self_vma_end, size_t file_size) {
  if (!path || !path[0] || path[0] == '[') return false;
  const std::string target_path = detail::stripDeletedSuffix(path);
  const auto maps = parseMaps("self");
  for (const auto& m : maps) {
    if ((m.perms & PROT_EXEC) == 0) continue;
    if (m.start == expected_base) continue;
    if (inSelfSpan(m, self_vma_start, self_vma_end)) continue;
    if (detail::isCompat16kExecMap(m)) {
      const std::string compat_path =
          detail::stripDeletedSuffix(detail::extractCompat16kPath(m.path));
      if (!compat_path.empty() && compat_path == target_path) return true;
      continue;
    }
    if (!offsetMatchesImageSpan(m.offset, m.end - m.start, expected_offset,
                                file_size)) {
      continue;
    }
    if (detail::stripDeletedSuffix(m.path) == target_path) return true;
  }

  struct PhdrPathCtx {
    const std::string* target_path;
    uintptr_t page_size;
    uintptr_t expected_base;
    uintptr_t self_start;
    uintptr_t self_end;
    bool duplicate;
  } ctx{&target_path,  detail::validPageSize(),
        expected_base, self_vma_start,
        self_vma_end,  false};
  dl_iterate_phdr(
      [](struct dl_phdr_info* info, size_t, void* data) -> int {
        auto* c = static_cast<PhdrPathCtx*>(data);
        if (!info || !info->dlpi_name || !info->dlpi_name[0]) return 0;
        if (detail::stripDeletedSuffix(info->dlpi_name) != *c->target_path) {
          return 0;
        }
        uintptr_t raw_base = 0;
        uintptr_t aligned_base = 0;
        computePhdrImageBase(info, c->page_size, &raw_base, &aligned_base);
        if (isSameSelfImage(raw_base, aligned_base, c->expected_base,
                            c->self_start, c->self_end)) {
          return 0;
        }
        c->duplicate = true;
        return 1;
      },
      &ctx);
  return ctx.duplicate;
}

bool hasDuplicateBasenameHeaderMapping(
    const char* linker_path, uintptr_t expected_base, uint64_t expected_offset,
    uintptr_t self_vma_start, uintptr_t self_vma_end, size_t file_size) {
  if (!linker_path || !linker_path[0]) return false;
  const std::string cleaned = detail::stripDeletedSuffix(linker_path);
  const auto slash = cleaned.rfind('/');
  const std::string base_name =
      slash == std::string::npos ? cleaned : cleaned.substr(slash + 1);
  if (base_name.empty()) return false;

  const auto maps = parseMaps("self");
  for (const auto& m : maps) {
    if ((m.perms & PROT_EXEC) == 0) continue;
    if (m.start == expected_base) continue;
    if (inSelfSpan(m, self_vma_start, self_vma_end)) continue;
    if (detail::isCompat16kExecMap(m)) {
      const std::string compat_path =
          detail::stripDeletedSuffix(detail::extractCompat16kPath(m.path));
      if (!compat_path.empty() && basenameMatches(compat_path, base_name)) {
        return true;
      }
      continue;
    }
    if (!offsetMatchesImageSpan(m.offset, m.end - m.start, expected_offset,
                                file_size)) {
      continue;
    }
    if (basenameMatches(detail::stripDeletedSuffix(m.path), base_name)) {
      return true;
    }
  }

  struct PhdrDupCtx {
    const std::string* base_name;
    uintptr_t page_size;
    uintptr_t expected_base;
    uintptr_t self_start;
    uintptr_t self_end;
    bool duplicate;
  } ctx{&base_name,    detail::validPageSize(),
        expected_base, self_vma_start,
        self_vma_end,  false};
  dl_iterate_phdr(
      [](struct dl_phdr_info* info, size_t, void* data) -> int {
        auto* c = static_cast<PhdrDupCtx*>(data);
        if (!info || !info->dlpi_name || !info->dlpi_name[0]) return 0;
        const std::string name = detail::stripDeletedSuffix(info->dlpi_name);
        if (!basenameMatches(name, *c->base_name)) return 0;
        uintptr_t raw_base = 0;
        uintptr_t aligned_base = 0;
        computePhdrImageBase(info, c->page_size, &raw_base, &aligned_base);
        if (isSameSelfImage(raw_base, aligned_base, c->expected_base,
                            c->self_start, c->self_end)) {
          return 0;
        }
        c->duplicate = true;
        return 1;
      },
      &ctx);
  return ctx.duplicate;
}

bool hasDuplicateInodeMapping(dev_t dev, uint64_t inode,
                              uintptr_t expected_base, uint64_t expected_offset,
                              uintptr_t self_vma_start, uintptr_t self_vma_end,
                              size_t file_size) {
  if (dev == 0 || inode == 0) return false;
  const auto maps = parseMaps("self");
  for (const auto& m : maps) {
    if ((m.perms & PROT_EXEC) == 0) continue;
    if (m.dev != dev || m.inode != inode) continue;
    if (!offsetMatchesImageSpan(m.offset, m.end - m.start, expected_offset,
                                file_size)) {
      continue;
    }
    if (m.start == expected_base) continue;
    if (inSelfSpan(m, self_vma_start, self_vma_end)) continue;
    return true;
  }

  struct PhdrInodeCtx {
    uintptr_t page_size;
    uintptr_t expected_base;
    uintptr_t self_start;
    uintptr_t self_end;
    std::string self_name;
    std::vector<std::string> other_names;
  } ctx{detail::validPageSize(),
        expected_base,
        self_vma_start,
        self_vma_end,
        {},
        {}};
  dl_iterate_phdr(
      [](struct dl_phdr_info* info, size_t, void* data) -> int {
        auto* c = static_cast<PhdrInodeCtx*>(data);
        if (!info || !info->dlpi_name || !info->dlpi_name[0]) return 0;
        const std::string name = detail::stripDeletedSuffix(info->dlpi_name);
        uintptr_t raw_base = 0;
        uintptr_t aligned_base = 0;
        computePhdrImageBase(info, c->page_size, &raw_base, &aligned_base);
        if (isSameSelfImage(raw_base, aligned_base, c->expected_base,
                            c->self_start, c->self_end)) {
          if (c->self_name.empty()) c->self_name = name;
          return 0;
        }
        c->other_names.push_back(name);
        return 0;
      },
      &ctx);

  auto matchesPathInode = [&](const std::string& p) -> bool {
    if (p.empty()) return false;
    if (p.find("!/") != std::string::npos) {
      return !ctx.self_name.empty() && p == ctx.self_name;
    }
    if (p[0] != '/') return false;
    struct stat st{};
    return stat(p.c_str(), &st) == 0 && st.st_dev == dev &&
           static_cast<uint64_t>(st.st_ino) == inode;
  };

  for (const auto& name : ctx.other_names) {
    if (matchesPathInode(name)) return true;
  }
  for (const auto& m : maps) {
    if (!detail::isCompat16kExecMap(m)) continue;
    if (m.start == expected_base) continue;
    if (inSelfSpan(m, self_vma_start, self_vma_end)) continue;
    const std::string compat_path =
        detail::stripDeletedSuffix(detail::extractCompat16kPath(m.path));
    if (matchesPathInode(compat_path)) return true;
  }
  return false;
}

}  // namespace znn::process
