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
#include <unistd.h>

#include <algorithm>

#include "elf_internal.h"

namespace znn {
namespace elf_detail {

size_t runtimePageSize() {
  const long raw_ps = sysconf(_SC_PAGESIZE);
  return (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
             ? static_cast<size_t>(raw_ps)
             : static_cast<size_t>(4096);
}

bool hasDeletedSuffix(std::string_view p) {
  static constexpr char kDeleted[] = " (deleted)";
  constexpr size_t kDeletedLen = sizeof(kDeleted) - 1;
  return p.size() > kDeletedLen &&
         p.compare(p.size() - kDeletedLen, kDeletedLen, kDeleted,
                   kDeletedLen) == 0;
}

std::string_view stripDeletedSuffix(std::string_view p) {
  static constexpr char kDeleted[] = " (deleted)";
  constexpr size_t kDeletedLen = sizeof(kDeleted) - 1;
  if (p.size() > kDeletedLen && p.compare(p.size() - kDeletedLen, kDeletedLen,
                                          kDeleted, kDeletedLen) == 0) {
    return p.substr(0, p.size() - kDeletedLen);
  }
  return p;
}

std::string_view splitContainerHostPath(std::string_view p) {
  const size_t bang = p.find("!/");
  if (bang != std::string_view::npos) {
    return p.substr(0, bang);
  }
  return p;
}

bool mapMatchesName(const MapEntry& m, const char* name) {
  if (!name || !name[0] || m.path.empty() || m.path[0] == '[') return false;
  const std::string_view raw_query = stripDeletedSuffix(name);
  if (raw_query.find("!/") != std::string_view::npos) return false;
  const std::string_view clean_map = stripDeletedSuffix(m.path);
  if (clean_map.empty() || raw_query.empty()) return false;

  if (raw_query.find('/') != std::string_view::npos) {
    return clean_map == raw_query;
  }

  const size_t slash = clean_map.rfind('/');
  const std::string_view base = (slash != std::string_view::npos)
                                    ? clean_map.substr(slash + 1)
                                    : clean_map;
  return base == raw_query;
}

bool isRangeReadableInMaps(const std::vector<MapEntry>& maps, uintptr_t address,
                           size_t len) {
  if (address == 0) return false;
  if (len == 0) return true;
  uintptr_t end = 0;
  if (__builtin_add_overflow(address, len, &end)) return false;
  uintptr_t cursor = address;
  while (cursor < end) {
    uintptr_t next = 0;
    for (const auto& m : maps) {
      if (cursor < m.start || cursor >= m.end) continue;
      if ((m.perms & PROT_READ) == 0) return false;
      next = m.end;
      break;
    }
    if (next <= cursor) return false;
    cursor = next;
  }
  return true;
}

namespace {

struct PhdrNameQuery {
  uintptr_t header = 0;
  std::string dlpi_name;
};

int findPhdrNameByBaseCallback(struct dl_phdr_info* info, size_t, void* data) {
  auto* query = static_cast<PhdrNameQuery*>(data);
  if (!info->dlpi_phdr || !info->dlpi_name || !info->dlpi_name[0]) return 0;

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
  if (header == query->header) {
    query->dlpi_name = info->dlpi_name;
    return 1;
  }
  return 0;
}

struct PhdrBaseQuery {
  const char* name;
  uintptr_t header;
};

int findPhdrBaseCallback(struct dl_phdr_info* info, size_t, void* data) {
  auto* query = static_cast<PhdrBaseQuery*>(data);
  if (!info->dlpi_phdr || !info->dlpi_name || !info->dlpi_name[0]) return 0;

  const std::string_view dlpi = stripDeletedSuffix(info->dlpi_name);
  const std::string_view qname = stripDeletedSuffix(query->name);
  bool matched = false;
  if (qname.find("!/") != std::string_view::npos) {
    matched = (dlpi == qname);
  } else if (qname.find('/') != std::string_view::npos) {
    matched = (dlpi == qname) || (splitContainerHostPath(dlpi) == qname);
  } else {
    const size_t slash = dlpi.rfind('/');
    const std::string_view base =
        (slash != std::string_view::npos) ? dlpi.substr(slash + 1) : dlpi;
    matched = (base == qname);
  }
  if (!matched) return 0;

  uintptr_t fallback = 0;
  for (int i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & phdr = info->dlpi_phdr[i];
    if (phdr.p_type != PT_LOAD) continue;
    const uintptr_t addr =
        static_cast<uintptr_t>(info->dlpi_addr) + phdr.p_vaddr;
    if (fallback == 0) fallback = addr;
    if (phdr.p_offset == 0) {
      query->header = addr;
      return 1;
    }
  }
  if (fallback != 0) {
    query->header = fallback;
    return 1;
  }
  return 0;
}

bool isWholeFileReadOnlyMmap(const MapEntry& m, size_t whole_size,
                             size_t page_size) {
  if (whole_size == 0 || m.offset != 0) return false;
  if ((m.perms & (PROT_EXEC | PROT_WRITE)) != 0) return false;
  const uintptr_t span = m.end - m.start;
  return span >= whole_size && (span - whole_size) < page_size;
}

bool isCompatOrAnonMapping(const MapEntry& m) {
  if (m.inode != 0 || !m.is_private) return false;
  if (m.path.empty()) return true;
  return m.path.compare(0, 6, "[anon:") == 0;
}

bool compatPathMatchesCandidate(const std::string& compat_path,
                                const MapEntry& cand) {
  if (compat_path.empty() || cand.path.empty()) return true;
  std::string_view cand_view = stripDeletedSuffix(cand.path);
  if (cand_view.empty() || cand_view[0] == '[') {
    const std::string cand_compat = extractCompat16kPath(cand.path);
    if (cand_compat.empty()) return true;
    return cand_compat == compat_path;
  }
  const std::string_view compat_clean = stripDeletedSuffix(compat_path);
  return compat_clean == cand_view ||
         splitContainerHostPath(compat_clean) == cand_view;
}

bool execMappingBelongsToCandidate(const MapEntry& cand,
                                   const MapEntry& exec_map,
                                   const ElfW(Phdr) & phdr,
                                   uintptr_t exec_start,
                                   bool first_load_offset_zero) {
  if (cand.inode != 0 && exec_map.inode != 0) {
    if (exec_map.dev != cand.dev || exec_map.inode != cand.inode) {
      return false;
    }
    if (first_load_offset_zero && phdr.p_filesz > 0) {
      const uintptr_t ov_start = std::max(exec_map.start, exec_start);
      const uintptr_t v_delta = ov_start - exec_start;
      if (v_delta < phdr.p_filesz) {
        const uint64_t actual_off =
            exec_map.offset + static_cast<uint64_t>(ov_start - exec_map.start);
        const uint64_t expected_off = cand.offset +
                                      static_cast<uint64_t>(phdr.p_offset) +
                                      static_cast<uint64_t>(v_delta);
        if (actual_off != expected_off) return false;
      }
    }
    return true;
  }

  if (exec_map.inode == 0) {
    if (!isCompatOrAnonMapping(exec_map)) return false;
    const std::string exec_compat = extractCompat16kPath(exec_map.path);
    if (!compatPathMatchesCandidate(exec_compat, cand)) return false;
    if (cand.inode != 0 && (exec_map.perms & PROT_WRITE) != 0 &&
        exec_map.path.compare(0, 6, "[anon:") != 0) {
      return false;
    }
    return true;
  }

  const std::string cand_compat = extractCompat16kPath(cand.path);
  if (!cand_compat.empty() && !exec_map.path.empty() &&
      exec_map.path[0] != '[') {
    const std::string_view exec_clean = stripDeletedSuffix(exec_map.path);
    const std::string_view cand_clean = stripDeletedSuffix(cand_compat);
    return cand_clean == exec_clean ||
           splitContainerHostPath(cand_clean) == exec_clean;
  }
  return false;
}

bool hasSameImageExecMetadata(const std::vector<MapEntry>& maps,
                              const MapEntry& cand) {
  if ((cand.perms & PROT_EXEC) != 0) return true;
  const std::string_view cand_path = stripDeletedSuffix(cand.path);
  for (const auto& m : maps) {
    if ((m.perms & PROT_EXEC) == 0) continue;
    if (cand.inode != 0 && m.inode != 0 && m.dev == cand.dev &&
        m.inode == cand.inode) {
      return true;
    }
    if (!cand_path.empty() && !m.path.empty() && m.path[0] != '[' &&
        stripDeletedSuffix(m.path) == cand_path) {
      return true;
    }
  }
  return false;
}

uintptr_t findLibraryBaseInSelfMaps(const std::vector<MapEntry>& maps,
                                    const char* name, size_t whole_size) {
  const size_t page_size = runtimePageSize();
  size_t matches = 0;
  for (const auto& m : maps) {
    if (m.perms != 0 && mapMatchesName(m, name)) ++matches;
  }

  uintptr_t zero_offset_candidate = 0;
  for (const auto& m : maps) {
    if (m.perms == 0) continue;
    if (!mapMatchesName(m, name)) continue;
    if (m.offset != 0) continue;
    if (matches > 1 && isWholeFileReadOnlyMmap(m, whole_size, page_size)) {
      continue;
    }
    if ((m.perms & PROT_READ) != 0) {
      if ((m.end - m.start) >= sizeof(ElfW(Ehdr)) &&
          isElf(reinterpret_cast<const uint8_t*>(m.start),
                sizeof(ElfW(Ehdr))) &&
          candidateHasMappedExecLoad(maps, m)) {
        return m.start;
      }
      continue;
    }
    if ((m.perms & PROT_EXEC) != 0 && zero_offset_candidate == 0) {
      zero_offset_candidate = m.start;
    }
  }

  for (const auto& m : maps) {
    if (m.perms == 0) continue;
    if (!mapMatchesName(m, name)) continue;
    if (matches > 1 && isWholeFileReadOnlyMmap(m, whole_size, page_size)) {
      continue;
    }
    if ((m.perms & PROT_READ) != 0 && (m.end - m.start) >= sizeof(ElfW(Ehdr)) &&
        isElf(reinterpret_cast<const uint8_t*>(m.start), sizeof(ElfW(Ehdr))) &&
        candidateHasMappedExecLoad(maps, m)) {
      return m.start;
    }
  }
  return zero_offset_candidate;
}

}  // namespace

std::string findDlpiNameByBase(uintptr_t header_base) {
  if (header_base == 0) return {};
  PhdrNameQuery q{header_base, {}};
  dl_iterate_phdr(findPhdrNameByBaseCallback, &q);
  return q.dlpi_name;
}

uintptr_t findBaseByPhdr(const char* name) {
  if (!name || !name[0]) return 0;
  PhdrBaseQuery query{name, 0};
  dl_iterate_phdr(findPhdrBaseCallback, &query);
  return query.header;
}

bool candidateHasMappedExecLoad(const std::vector<MapEntry>& maps,
                                const MapEntry& cand) {
  if ((cand.perms & PROT_READ) == 0 ||
      (cand.end - cand.start) < sizeof(ElfW(Ehdr)) ||
      (cand.start % alignof(ElfW(Ehdr))) != 0) {
    return (cand.perms & PROT_EXEC) != 0;
  }
  const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(cand.start);
  if (!isElf(reinterpret_cast<const uint8_t*>(eh), sizeof(ElfW(Ehdr)))) {
    return false;
  }
  if ((cand.perms & PROT_EXEC) != 0) return true;
  if (eh->e_phnum == 0 || eh->e_phentsize != sizeof(ElfW(Phdr))) return false;

  size_t ph_bytes = 0;
  uintptr_t ph_addr = 0;
  if (__builtin_mul_overflow(static_cast<size_t>(eh->e_phnum),
                             sizeof(ElfW(Phdr)), &ph_bytes) ||
      __builtin_add_overflow(cand.start, static_cast<uintptr_t>(eh->e_phoff),
                             &ph_addr) ||
      (ph_addr % alignof(ElfW(Phdr))) != 0 ||
      !isRangeReadableInMaps(maps, ph_addr, ph_bytes)) {
    return false;
  }

  const auto* phdrs = reinterpret_cast<const ElfW(Phdr)*>(ph_addr);
  const uintptr_t first_vaddr = computeFirstLoadVaddr(eh, phdrs, eh->e_phnum);
  bool first_load_offset_zero = false;
  for (int i = 0; i < eh->e_phnum; ++i) {
    if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_offset == 0) {
      first_load_offset_zero = true;
      break;
    }
  }
  const uintptr_t bias =
      (eh->e_type == ET_DYN) ? (cand.start - first_vaddr) : 0;

  bool has_pf_x = false;
  for (int i = 0; i < eh->e_phnum; ++i) {
    if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0 ||
        (phdrs[i].p_flags & PF_X) == 0) {
      continue;
    }
    has_pf_x = true;
    const uintptr_t exec_start =
        bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
    uintptr_t exec_end = 0;
    if (__builtin_add_overflow(
            exec_start, static_cast<uintptr_t>(phdrs[i].p_memsz), &exec_end)) {
      continue;
    }
    for (const auto& m : maps) {
      if (m.end <= exec_start || m.start >= exec_end) continue;
      if ((m.perms & PROT_EXEC) == 0) continue;
      if (execMappingBelongsToCandidate(cand, m, phdrs[i], exec_start,
                                        first_load_offset_zero)) {
        return true;
      }
    }
  }
  return !has_pf_x;
}

uintptr_t findBaseByInodeAndOffset(uint64_t target_dev, uint64_t target_ino,
                                   uint64_t target_offset,
                                   std::string* out_path) {
  if (target_ino == 0) return 0;
  const auto maps = process::parseMaps("self");
  for (const auto& m : maps) {
    if (static_cast<uint64_t>(m.dev) == target_dev && m.inode == target_ino &&
        m.offset == target_offset && (m.perms & PROT_READ) != 0 &&
        candidateHasMappedExecLoad(maps, m)) {
      if (out_path && !m.path.empty()) *out_path = m.path;
      return m.start;
    }
  }
  return 0;
}

ResolvedMapFile resolveMapFile(const char* name, uintptr_t base) {
  ResolvedMapFile out;
  const auto maps = parseMaps("self");
  if (base != 0) {
    for (const auto& m : maps) {
      if (base < m.start || base >= m.end) continue;
      if (m.path.empty() || m.path[0] == '[') continue;
      out.file_offset = m.offset + static_cast<uint64_t>(base - m.start);
      out.dev = m.dev;
      out.inode = m.inode;
      out.has_identity = (m.inode != 0);
      out.is_deleted = hasDeletedSuffix(m.path);
      if (!out.is_deleted) out.path = m.path;
      return out;
    }
    return out;
  }
  for (const auto& m : maps) {
    if (m.perms == 0) continue;
    if (mapMatchesName(m, name)) {
      out.file_offset = m.offset;
      out.dev = m.dev;
      out.inode = m.inode;
      out.has_identity = (m.inode != 0);
      out.is_deleted = hasDeletedSuffix(m.path);
      if (!out.is_deleted) out.path = m.path;
      return out;
    }
  }
  return out;
}

}  // namespace elf_detail

uintptr_t findLibraryBaseInMaps(const std::vector<MapEntry>& maps,
                                const char* name, size_t whole_size) {
  const size_t page_size = elf_detail::runtimePageSize();
  size_t matches = 0;
  for (const auto& m : maps) {
    if (m.perms != 0 && elf_detail::mapMatchesName(m, name)) ++matches;
  }

  uintptr_t zero_offset_fallback = 0;
  for (const auto& m : maps) {
    if (m.perms == 0 || !elf_detail::mapMatchesName(m, name)) continue;
    if (m.offset != 0) continue;
    if (matches > 1 &&
        elf_detail::isWholeFileReadOnlyMmap(m, whole_size, page_size)) {
      continue;
    }
    if ((m.perms & PROT_EXEC) != 0) return m.start;
    if ((m.perms & PROT_READ) != 0 &&
        elf_detail::hasSameImageExecMetadata(maps, m)) {
      return m.start;
    }
    if (zero_offset_fallback == 0) zero_offset_fallback = m.start;
  }
  if (zero_offset_fallback != 0) return zero_offset_fallback;

  for (const auto& m : maps) {
    if (m.perms == 0 || !elf_detail::mapMatchesName(m, name)) continue;
    if (matches > 1 &&
        elf_detail::isWholeFileReadOnlyMmap(m, whole_size, page_size)) {
      continue;
    }
    if (m.start >= m.offset) return m.start - m.offset;
  }
  return 0;
}

uintptr_t findLibraryBase(const char* name, size_t whole_size) {
  if (uintptr_t phdr_base = elf_detail::findBaseByPhdr(name)) return phdr_base;
  return elf_detail::findLibraryBaseInSelfMaps(parseMaps("self"), name,
                                               whole_size);
}

}  // namespace znn
