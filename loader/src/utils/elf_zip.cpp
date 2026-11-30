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

#include <errno.h>

#include <limits>
#include <vector>

#include "elf_internal.h"

namespace znn {
namespace elf_detail {

namespace {

uint16_t readLe16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t readLe32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readLe64(const uint8_t* p) {
  return static_cast<uint64_t>(readLe32(p)) |
         (static_cast<uint64_t>(readLe32(p + 4)) << 32);
}

}  // namespace

bool preadFull64(int fd, void* buf, size_t len, uint64_t offset) {
  const uint64_t max_off =
      static_cast<uint64_t>(std::numeric_limits<FileOffset64>::max());
  if (offset > max_off || len > max_off - offset) return false;
  auto* dst = static_cast<uint8_t*>(buf);
  size_t done = 0;
  while (done < len) {
    const ssize_t n = preadOnce64(fd, dst + done, len - done,
                                  static_cast<FileOffset64>(offset + done));
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    done += static_cast<size_t>(n);
  }
  return true;
}

bool computeEmbeddedElfSpan(int fd, uint64_t elf_offset, uint64_t avail_bytes,
                            size_t* out_span) {
  if (avail_bytes < sizeof(ElfW(Ehdr))) return false;
  const uint64_t max_off =
      static_cast<uint64_t>(std::numeric_limits<FileOffset64>::max());
  if (elf_offset > max_off - sizeof(ElfW(Ehdr))) return false;

  const size_t avail_size = avail_bytes > static_cast<uint64_t>(SIZE_MAX)
                                ? SIZE_MAX
                                : static_cast<size_t>(avail_bytes);

  ElfW(Ehdr) hdr{};
  if (!preadFull64(fd, &hdr, sizeof(hdr), elf_offset)) {
    return false;
  }
  if (!isElf(reinterpret_cast<const uint8_t*>(&hdr), sizeof(hdr)) ||
      !programTableInFile(&hdr, avail_size) ||
      !sectionTableInFile(&hdr, avail_size)) {
    return false;
  }

  size_t span = sizeof(ElfW(Ehdr));
  auto bump = [&](size_t off, size_t len) {
    if (off <= avail_size && len <= avail_size - off) {
      const size_t end = off + len;
      if (end > span) span = end;
    }
  };

  if (hdr.e_phnum > 0 && hdr.e_phnum <= 4096) {
    const size_t ph_bytes =
        static_cast<size_t>(hdr.e_phnum) * sizeof(ElfW(Phdr));
    bump(static_cast<size_t>(hdr.e_phoff), ph_bytes);
    uint64_t ph_disk_off = 0;
    if (__builtin_add_overflow(elf_offset, static_cast<uint64_t>(hdr.e_phoff),
                               &ph_disk_off) ||
        ph_disk_off > max_off - ph_bytes) {
      return false;
    }
    std::vector<ElfW(Phdr)> phdrs(hdr.e_phnum);
    if (!preadFull64(fd, phdrs.data(), ph_bytes, ph_disk_off)) {
      return false;
    }
    for (const auto& ph : phdrs) {
      if (ph.p_filesz > 0) {
        bump(static_cast<size_t>(ph.p_offset),
             static_cast<size_t>(ph.p_filesz));
      }
    }
  }

  if (hdr.e_shnum > 0 && hdr.e_shoff != 0) {
    const size_t sh_bytes =
        static_cast<size_t>(hdr.e_shnum) * sizeof(ElfW(Shdr));
    bump(static_cast<size_t>(hdr.e_shoff), sh_bytes);
    uint64_t sh_disk_off = 0;
    if (__builtin_add_overflow(elf_offset, static_cast<uint64_t>(hdr.e_shoff),
                               &sh_disk_off) ||
        sh_disk_off > max_off - sh_bytes) {
      return false;
    }
    std::vector<ElfW(Shdr)> shdrs(hdr.e_shnum);
    if (!preadFull64(fd, shdrs.data(), sh_bytes, sh_disk_off)) {
      return false;
    }
    for (const auto& sh : shdrs) {
      if (sh.sh_type != SHT_NOBITS && sh.sh_size > 0) {
        bump(static_cast<size_t>(sh.sh_offset),
             static_cast<size_t>(sh.sh_size));
      }
    }
  }

  *out_span = span;
  return true;
}

bool splitZipContainerSpec(std::string_view spec, std::string* out_host_path,
                           std::string* out_entry_path) {
  const size_t bang = spec.find("!/");
  if (bang == std::string_view::npos) return false;
  const std::string_view host = spec.substr(0, bang);
  std::string_view entry = spec.substr(bang + 2);
  while (!entry.empty() && entry.front() == '/') entry.remove_prefix(1);
  if (host.empty() || host.front() != '/' || hasDeletedSuffix(host) ||
      entry.empty() || hasDeletedSuffix(entry)) {
    return false;
  }
  if (out_host_path) out_host_path->assign(host.data(), host.size());
  if (out_entry_path) out_entry_path->assign(entry.data(), entry.size());
  return true;
}

bool findZipStoredEntryOffset(int fd, uint64_t file_size,
                              std::string_view target_entry,
                              uint64_t* out_offset, uint64_t* out_size) {
  while (!target_entry.empty() && target_entry.front() == '/') {
    target_entry.remove_prefix(1);
  }
  if (target_entry.empty() || file_size < 22u) return false;

  constexpr uint64_t kMaxTailSearch = 65535u + 22u;
  const size_t tail_len = static_cast<size_t>(
      file_size < kMaxTailSearch ? file_size : kMaxTailSearch);
  const uint64_t tail_disk_off = file_size - tail_len;
  std::vector<uint8_t> tail(tail_len);
  if (!preadFull64(fd, tail.data(), tail_len, tail_disk_off)) return false;

  size_t eocd_pos = SIZE_MAX;
  for (size_t pos = tail_len - 22u;; --pos) {
    if (readLe32(tail.data() + pos) == 0x06054b50u) {
      const uint16_t comment_len = readLe16(tail.data() + pos + 20u);
      if (pos + 22u + comment_len == tail_len) {
        eocd_pos = pos;
        break;
      }
    }
    if (pos == 0) break;
  }
  if (eocd_pos == SIZE_MAX) return false;

  uint64_t cd_size = readLe32(tail.data() + eocd_pos + 12u);
  uint64_t cd_offset = readLe32(tail.data() + eocd_pos + 16u);
  const uint64_t eocd_disk_off = tail_disk_off + eocd_pos;
  if (cd_size == 0xFFFFFFFFu || cd_offset == 0xFFFFFFFFu) {
    if (eocd_disk_off < 20u) return false;
    uint8_t loc[20];
    if (!preadFull64(fd, loc, sizeof(loc), eocd_disk_off - 20u) ||
        readLe32(loc) != 0x07064b50u) {
      return false;
    }
    const uint64_t zip64_eocd_off = readLe64(loc + 8u);
    uint8_t eocd64[56];
    if (file_size < sizeof(eocd64) ||
        zip64_eocd_off > file_size - sizeof(eocd64) ||
        !preadFull64(fd, eocd64, sizeof(eocd64), zip64_eocd_off) ||
        readLe32(eocd64) != 0x06064b50u) {
      return false;
    }
    cd_size = readLe64(eocd64 + 40u);
    cd_offset = readLe64(eocd64 + 48u);
  }

  constexpr uint64_t kMaxCdBytes = 64u * 1024u * 1024u;
  if (cd_size < 46u || cd_size > kMaxCdBytes || cd_offset > file_size ||
      cd_size > file_size - cd_offset) {
    return false;
  }

  std::vector<uint8_t> cd(static_cast<size_t>(cd_size));
  if (!preadFull64(fd, cd.data(), cd.size(), cd_offset)) return false;

  size_t pos = 0;
  while (pos + 46u <= cd.size()) {
    const uint8_t* p = cd.data() + pos;
    if (readLe32(p) != 0x02014b50u) break;
    const uint16_t method = readLe16(p + 10u);
    uint64_t comp_size = readLe32(p + 20u);
    uint64_t uncomp_size = readLe32(p + 24u);
    const uint16_t name_len = readLe16(p + 28u);
    const uint16_t extra_len = readLe16(p + 30u);
    const uint16_t comment_len = readLe16(p + 32u);
    uint64_t lfh_offset = readLe32(p + 42u);

    const size_t entry_total = 46u + static_cast<size_t>(name_len) +
                               static_cast<size_t>(extra_len) +
                               static_cast<size_t>(comment_len);
    if (entry_total > cd.size() - pos) break;

    std::string_view entry_name(reinterpret_cast<const char*>(p + 46u),
                                name_len);
    while (!entry_name.empty() && entry_name.front() == '/') {
      entry_name.remove_prefix(1);
    }

    if (entry_name == target_entry) {
      if (method != 0u) return false;
      bool need_uncomp64 = (uncomp_size == 0xFFFFFFFFu);
      bool need_comp64 = (comp_size == 0xFFFFFFFFu);
      bool need_lfh64 = (lfh_offset == 0xFFFFFFFFu);
      if (need_uncomp64 || need_comp64 || need_lfh64) {
        const uint8_t* extra = p + 46u + name_len;
        size_t epos = 0;
        while (epos + 4u <= extra_len) {
          const uint16_t hdr_id = readLe16(extra + epos);
          const uint16_t data_sz = readLe16(extra + epos + 2u);
          epos += 4u;
          if (data_sz > extra_len - epos) break;
          if (hdr_id == 0x0001u) {
            size_t zpos = 0;
            if (need_uncomp64) {
              if (zpos + 8u > data_sz) return false;
              uncomp_size = readLe64(extra + epos + zpos);
              zpos += 8u;
              need_uncomp64 = false;
            }
            if (need_comp64) {
              if (zpos + 8u > data_sz) return false;
              comp_size = readLe64(extra + epos + zpos);
              zpos += 8u;
              need_comp64 = false;
            }
            if (need_lfh64) {
              if (zpos + 8u > data_sz) return false;
              lfh_offset = readLe64(extra + epos + zpos);
              need_lfh64 = false;
            }
            break;
          }
          epos += data_sz;
        }
        if (need_uncomp64 || need_comp64 || need_lfh64) return false;
      }
      if (comp_size != uncomp_size || uncomp_size < sizeof(ElfW(Ehdr)) ||
          file_size < 30u || lfh_offset > file_size - 30u) {
        return false;
      }
      uint8_t lfh[30];
      if (!preadFull64(fd, lfh, sizeof(lfh), lfh_offset) ||
          readLe32(lfh) != 0x04034b50u) {
        return false;
      }
      const uint64_t lfh_header_bytes =
          30u + static_cast<uint64_t>(readLe16(lfh + 26u)) +
          static_cast<uint64_t>(readLe16(lfh + 28u));
      if (lfh_header_bytes > file_size - lfh_offset) {
        return false;
      }
      const uint64_t data_off = lfh_offset + lfh_header_bytes;
      if (uncomp_size > file_size - data_off) {
        return false;
      }
      if (out_offset) *out_offset = data_off;
      if (out_size) *out_size = uncomp_size;
      return true;
    }

    pos += entry_total;
  }
  return false;
}

}  // namespace elf_detail

bool elfLoadSegmentsFitPageSize(int fd, size_t page_size, size_t* min_align) {
  ElfW(Ehdr) header{};
  if (!elf_detail::preadFull64(fd, &header, sizeof(header), 0)) return false;
  if (!elf_detail::isElf(reinterpret_cast<const uint8_t*>(&header),
                         sizeof(header))) {
    return false;
  }
  if (header.e_phentsize != sizeof(ElfW(Phdr)) || header.e_phnum == 0 ||
      header.e_phnum > 4096) {
    return false;
  }

  size_t smallest = SIZE_MAX;
  for (ElfW(Half) i = 0; i < header.e_phnum; ++i) {
    ElfW(Phdr) phdr{};
    uint64_t raw_off = 0;
    if (__builtin_add_overflow(static_cast<uint64_t>(header.e_phoff),
                               static_cast<uint64_t>(i) *
                                   static_cast<uint64_t>(sizeof(ElfW(Phdr))),
                               &raw_off)) {
      return false;
    }
    if (!elf_detail::preadFull64(fd, &phdr, sizeof(phdr), raw_off)) {
      return false;
    }
    if (phdr.p_type != PT_LOAD || phdr.p_align <= 1) continue;
    if (static_cast<size_t>(phdr.p_align) < smallest) {
      smallest = static_cast<size_t>(phdr.p_align);
    }
  }
  if (smallest == SIZE_MAX) {
    if (min_align) *min_align = page_size;
    return true;
  }
  if (min_align) *min_align = smallest;
  return smallest >= page_size;
}

}  // namespace znn
