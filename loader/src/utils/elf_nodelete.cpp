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

#include "utils/elf_nodelete.h"

#include <elf.h>
#include <link.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstring>

namespace znn {
namespace {

template <typename T>
bool readAt(int fd, off_t offset, T* out) {
  return pread(fd, out, sizeof(T), offset) == static_cast<ssize_t>(sizeof(T));
}

template <typename T>
bool writeAt(int fd, off_t offset, const T* in) {
  return pwrite(fd, in, sizeof(T), offset) == static_cast<ssize_t>(sizeof(T));
}

}  // namespace

bool clearElfNodeleteFlag(int fd) {
  if (fd < 0) return false;
  struct stat status{};
  if (fstat(fd, &status) != 0 || status.st_size < (off_t)sizeof(ElfW(Ehdr))) {
    return false;
  }

  ElfW(Ehdr) header{};
  if (!readAt(fd, 0, &header)) return false;
  if (memcmp(header.e_ident, ELFMAG, SELFMAG) != 0) return false;
  if (header.e_phentsize != sizeof(ElfW(Phdr)) || header.e_phnum == 0 ||
      header.e_phoff == 0) {
    return false;
  }

  for (size_t i = 0; i < header.e_phnum; ++i) {
    const off_t ph_offset = static_cast<off_t>(
        header.e_phoff + i * static_cast<off_t>(header.e_phentsize));
    ElfW(Phdr) program{};
    if (!readAt(fd, ph_offset, &program)) return false;
    if (program.p_type != PT_DYNAMIC) continue;

    const off_t begin = static_cast<off_t>(program.p_offset);
    const off_t end = begin + static_cast<off_t>(program.p_filesz);
    for (off_t offset = begin; offset + (off_t)sizeof(ElfW(Dyn)) <= end;
         offset += sizeof(ElfW(Dyn))) {
      ElfW(Dyn) dynamic{};
      if (!readAt(fd, offset, &dynamic)) return false;
      if (dynamic.d_tag == DT_NULL) break;
      if (dynamic.d_tag != DT_FLAGS_1) continue;
      if ((dynamic.d_un.d_val & DF_1_NODELETE) == 0) continue;
      dynamic.d_un.d_val &=
          ~static_cast<decltype(dynamic.d_un.d_val)>(DF_1_NODELETE);
      if (!writeAt(fd, offset, &dynamic)) return false;
    }
  }
  return true;
}

}  // namespace znn
