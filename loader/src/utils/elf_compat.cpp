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

#include <sys/mman.h>

#include "elf_internal.h"

namespace znn {
namespace elf_detail {

std::string extractCompat16kPath(std::string_view map_path) {
  static constexpr char kPrefix[] = "[anon:16k:";
  constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
  if (map_path.size() <= kPrefixLen + 1 ||
      map_path.compare(0, kPrefixLen, kPrefix, kPrefixLen) != 0 ||
      map_path.back() != ']') {
    return {};
  }
  const std::string_view inner =
      map_path.substr(kPrefixLen, map_path.size() - kPrefixLen - 1);
  if (inner.empty() || inner[0] != '/') return {};
  return std::string(inner.data(), inner.size());
}

namespace {

enum class HintMatchKind {
  kNone = 0,
  kHostContainer = 1,
  kExactOrBasename = 2,
};

HintMatchKind matchCompatHintName(std::string_view dlpi_raw,
                                  std::string_view hint_raw) {
  if (dlpi_raw.empty() || hint_raw.empty()) return HintMatchKind::kNone;
  const std::string_view dlpi = stripDeletedSuffix(dlpi_raw);
  const std::string_view hint = stripDeletedSuffix(hint_raw);
  if (dlpi.empty() || hint.empty()) return HintMatchKind::kNone;

  if (hint.find("!/") != std::string_view::npos) {
    return (dlpi == hint) ? HintMatchKind::kExactOrBasename
                          : HintMatchKind::kNone;
  }
  if (hint.find('/') != std::string_view::npos) {
    if (dlpi == hint) return HintMatchKind::kExactOrBasename;
    if (splitContainerHostPath(dlpi) == hint) {
      return HintMatchKind::kHostContainer;
    }
    return HintMatchKind::kNone;
  }
  const size_t slash = dlpi.rfind('/');
  const std::string_view base =
      (slash != std::string_view::npos) ? dlpi.substr(slash + 1) : dlpi;
  return (base == hint) ? HintMatchKind::kExactOrBasename
                        : HintMatchKind::kNone;
}

struct PhdrVmaMatchQuery {
  uintptr_t vma_start = 0;
  uintptr_t vma_end = 0;
  uintptr_t input_base = 0;
  size_t page_size = 0;
  const char* hint_name = nullptr;
  uintptr_t matched_header = 0;
  std::string matched_name;
  HintMatchKind matched_kind = HintMatchKind::kNone;
  bool exact_header_matched = false;
};

int findPhdrInVmaCallback(struct dl_phdr_info* info, size_t, void* data) {
  auto* q = static_cast<PhdrVmaMatchQuery*>(data);
  if (!info->dlpi_phdr) return 0;

  uintptr_t header = 0;
  uintptr_t fallback = 0;
  for (int i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & phdr = info->dlpi_phdr[i];
    if (phdr.p_type != PT_LOAD) continue;
    const uintptr_t addr =
        static_cast<uintptr_t>(info->dlpi_addr) + phdr.p_vaddr;
    if (fallback == 0) fallback = addr;
    if (phdr.p_offset == 0) {
      header = addr;
      break;
    }
  }
  if (header == 0) header = fallback;
  if (header == 0) return 0;

  if (header == q->input_base) {
    q->matched_header = header;
    q->matched_name = info->dlpi_name ? info->dlpi_name : "";
    q->exact_header_matched = true;
    return 1;
  }

  if (q->vma_end > q->vma_start && header >= q->vma_start &&
      header < q->vma_end && q->page_size > 0 && header >= q->input_base &&
      (header - q->input_base) < q->page_size) {
    if (!q->hint_name || !q->hint_name[0] || !info->dlpi_name ||
        !info->dlpi_name[0]) {
      return 0;
    }
    const HintMatchKind kind =
        matchCompatHintName(info->dlpi_name, q->hint_name);
    if (kind == HintMatchKind::kNone) return 0;

    const bool better_kind =
        static_cast<int>(kind) > static_cast<int>(q->matched_kind);
    const bool same_kind_closer =
        (kind == q->matched_kind) &&
        (q->matched_header == 0 || header < q->matched_header);
    if (q->matched_header == 0 || better_kind || same_kind_closer) {
      q->matched_header = header;
      q->matched_name = info->dlpi_name;
      q->matched_kind = kind;
    }
  }
  return 0;
}

}  // namespace

bool resolveSlidingCompatHeader(uintptr_t input_base,
                                const std::string& hint_path,
                                uintptr_t* out_header,
                                std::string* out_dlpi_name) {
  if (input_base == 0) return false;
  PhdrVmaMatchQuery q{};
  q.input_base = input_base;
  q.page_size = runtimePageSize();
  std::string effective_hint = hint_path;

  const auto maps = parseMaps("self");
  for (const auto& m : maps) {
    if (input_base < m.start || input_base >= m.end) continue;
    if ((m.perms & PROT_READ) == 0) break;
    q.vma_start = m.start;
    q.vma_end = m.end;
    const std::string extracted = extractCompat16kPath(m.path);
    if (!extracted.empty()) {
      if (effective_hint.empty()) effective_hint = extracted;
      if (out_dlpi_name && out_dlpi_name->empty()) *out_dlpi_name = extracted;
    }
    break;
  }

  q.hint_name = effective_hint.empty() ? nullptr : effective_hint.c_str();
  dl_iterate_phdr(findPhdrInVmaCallback, &q);
  if (q.matched_header != 0) {
    if (out_header) *out_header = q.matched_header;
    if (out_dlpi_name && !q.matched_name.empty()) {
      *out_dlpi_name = q.matched_name;
    }
    return true;
  }
  return false;
}

}  // namespace elf_detail
}  // namespace znn
