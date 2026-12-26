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

#include "elf_util.h"

#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

#include <limits>
#include <string_view>

#include "elf_internal.h"
#include "process/self.h"

namespace znn {
namespace elf_detail {

bool isElf(const uint8_t* p, size_t size) {
  if (!p || size < sizeof(ElfW(Ehdr))) return false;
  if (p[EI_MAG0] != ELFMAG0 || p[EI_MAG1] != ELFMAG1 || p[EI_MAG2] != ELFMAG2 ||
      p[EI_MAG3] != ELFMAG3) {
    return false;
  }
#if defined(__LP64__)
  if (p[EI_CLASS] != ELFCLASS64) return false;
#else
  if (p[EI_CLASS] != ELFCLASS32) return false;
#endif
  return p[EI_DATA] == ELFDATA2LSB;
}

bool sectionInFile(const ElfW(Shdr) & sh, size_t file_size) {
  return sh.sh_offset <= file_size && sh.sh_size <= file_size - sh.sh_offset;
}

uintptr_t computeFirstLoadVaddr(const ElfW(Ehdr) * ehdr,
                                const ElfW(Phdr) * phdrs, size_t phnum) {
  if (!ehdr || !phdrs) return 0;
  uintptr_t min_vaddr = 0;
  bool have_min = false;
  for (size_t i = 0; i < phnum; ++i) {
    if (phdrs[i].p_type != PT_LOAD) continue;
    if (phdrs[i].p_offset == 0) return phdrs[i].p_vaddr;
    if (!have_min || phdrs[i].p_vaddr < min_vaddr) {
      min_vaddr = phdrs[i].p_vaddr;
      have_min = true;
    }
  }
  return have_min ? min_vaddr : 0;
}

bool programTableInFile(const ElfW(Ehdr) * ehdr, size_t file_size) {
  if (ehdr->e_phnum == 0) return true;
  if (ehdr->e_phentsize != sizeof(ElfW(Phdr))) return false;
  if (static_cast<uint64_t>(ehdr->e_phoff) > static_cast<uint64_t>(file_size)) {
    return false;
  }
  const size_t table_offset = static_cast<size_t>(ehdr->e_phoff);
  if (table_offset % alignof(ElfW(Phdr)) != 0) return false;
  size_t table_size = 0;
  if (__builtin_mul_overflow(static_cast<size_t>(ehdr->e_phnum),
                             sizeof(ElfW(Phdr)), &table_size)) {
    return false;
  }
  return table_size <= file_size - table_offset;
}

bool sectionTableInFile(const ElfW(Ehdr) * ehdr, size_t file_size) {
  if (ehdr->e_shnum == 0) return true;
  if (ehdr->e_shentsize != sizeof(ElfW(Shdr))) return false;
  if (static_cast<uint64_t>(ehdr->e_shoff) > static_cast<uint64_t>(file_size)) {
    return false;
  }
  const size_t table_offset = static_cast<size_t>(ehdr->e_shoff);
  if (table_offset % alignof(ElfW(Shdr)) != 0) return false;
  size_t table_size = 0;
  if (__builtin_mul_overflow(static_cast<size_t>(ehdr->e_shnum),
                             sizeof(ElfW(Shdr)), &table_size)) {
    return false;
  }
  return table_size <= file_size - table_offset;
}

}  // namespace elf_detail

ElfImage::ElfImage(std::string path, uintptr_t base)
    : path_(std::move(path)), base_(base) {
  const uintptr_t initial_base = base;

  auto releaseMapping = [&]() {
    if (map_ptr_) {
      munmap(map_ptr_, map_size_);
      map_ptr_ = nullptr;
      map_size_ = 0;
    }
    file_ = nullptr;
    file_size_ = 0;
    ehdr_ = nullptr;
    section_names_ = nullptr;
  };

  auto captureBaseIdentity = [&]() -> bool {
    const auto maps = parseMaps("self");
    for (const auto& m : maps) {
      if (base_ < m.start || base_ >= m.end) continue;
      if ((m.perms & PROT_READ) == 0) return false;
      dev_ = m.dev;
      inode_ = m.inode;
      base_vma_start_ = m.start;
      base_file_offset_ = m.offset + static_cast<uint64_t>(base_ - m.start);
      has_base_mapping_ = true;
      return true;
    }
    return false;
  };

  auto tryInitRuntimeOnly = [&]() -> bool {
    if (base_ == 0) base_ = findLibraryBase(path_.c_str(), 0);
    if (base_ == 0 || (base_ % alignof(ElfW(Ehdr))) != 0) return false;
    int base_prot = 0;
    bool base_exec = false;
    if (!process::findMemoryProtection(base_, sizeof(ElfW(Ehdr)), &base_prot,
                                       &base_exec)) {
      return false;
    }
    if ((base_prot & PROT_READ) == 0) return false;
    const auto* mem_ehdr = reinterpret_cast<const uint8_t*>(base_);
    if (!elf_detail::isElf(mem_ehdr, sizeof(ElfW(Ehdr)))) return false;
    const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(base_);
    if (eh->e_type != ET_DYN && eh->e_type != ET_EXEC) return false;
    if (!captureBaseIdentity()) return false;
    is_dyn_ = (eh->e_type == ET_DYN);
    uintptr_t ph_addr = 0;
    size_t ph_bytes = 0;
    if (eh->e_phnum > 0 && eh->e_phentsize == sizeof(ElfW(Phdr)) &&
        !__builtin_mul_overflow(static_cast<size_t>(eh->e_phnum),
                                sizeof(ElfW(Phdr)), &ph_bytes) &&
        !__builtin_add_overflow(base_, static_cast<uintptr_t>(eh->e_phoff),
                                &ph_addr) &&
        ph_addr % alignof(ElfW(Phdr)) == 0 &&
        process::findMemoryProtection(ph_addr, ph_bytes, &base_prot, nullptr,
                                      false) &&
        (base_prot & PROT_READ) != 0) {
      const auto* ph = reinterpret_cast<const ElfW(Phdr)*>(ph_addr);
      const uintptr_t first_vaddr =
          elf_detail::computeFirstLoadVaddr(eh, ph, eh->e_phnum);
      load_bias_ = is_dyn_ ? (base_ - first_vaddr) : 0;
    } else {
      load_bias_ = is_dyn_ ? base_ : 0;
    }
    runtime_only_ = true;
    valid_ = true;
    return true;
  };

  const std::string inner_compat = elf_detail::extractCompat16kPath(path_);
  if (!inner_compat.empty()) {
    path_ = inner_compat;
  }

  const bool is_container_path = path_.find("!/") != std::string::npos ||
                                 elf_detail::hasDeletedSuffix(path_);
  if (base_ == 0 && (is_container_path || path_.empty() || path_[0] != '/')) {
    base_ = findLibraryBase(path_.c_str(), 0);
  }

  std::string compat_dlpi_name;
  if (base_ != 0) {
    uintptr_t normalized_header = 0;
    if (elf_detail::resolveSlidingCompatHeader(base_, path_, &normalized_header,
                                               &compat_dlpi_name) &&
        normalized_header != 0) {
      base_ = normalized_header;
    }
  }

  elf_detail::ResolvedMapFile mapped{};
  std::string open_path;
  std::string zip_entry_subpath;
  uint64_t zip_entry_size = 0;
  base_file_offset_ = 0;
  if (base_ != 0) {
    mapped = elf_detail::resolveMapFile(path_.c_str(), base_);
    base_file_offset_ = mapped.file_offset;
    open_path = mapped.path;
    if (mapped.is_deleted) {
      (void)tryInitRuntimeOnly();
      return;
    }
    if (open_path.empty()) {
      if (compat_dlpi_name.empty()) {
        compat_dlpi_name = elf_detail::findDlpiNameByBase(base_);
      }
      if (!compat_dlpi_name.empty()) {
        if (elf_detail::hasDeletedSuffix(compat_dlpi_name)) {
          (void)tryInitRuntimeOnly();
          return;
        }
        if (compat_dlpi_name[0] == '/') {
          if (compat_dlpi_name.find("!/") == std::string::npos) {
            open_path = compat_dlpi_name;
          } else if (elf_detail::splitZipContainerSpec(
                         compat_dlpi_name, &open_path, &zip_entry_subpath) &&
                     path_.find("!/") == std::string::npos) {
            path_ = compat_dlpi_name;
          }
        }
      }
    }
  }
  if (open_path.empty()) {
    if (elf_detail::hasDeletedSuffix(path_)) {
      (void)tryInitRuntimeOnly();
      return;
    }
    const std::string_view host_part =
        elf_detail::splitContainerHostPath(path_);
    if (!host_part.empty() && host_part[0] == '/' &&
        path_.find("!/") == std::string::npos) {
      open_path.assign(host_part.data(), host_part.size());
    } else if (path_.find("!/") != std::string::npos) {
      if (base_ == 0) {
        mapped = elf_detail::resolveMapFile(path_.c_str(), 0);
        base_file_offset_ = mapped.file_offset;
        if (mapped.is_deleted) {
          (void)tryInitRuntimeOnly();
          return;
        }
        open_path = mapped.path;
      }
      if (open_path.empty()) {
        (void)elf_detail::splitZipContainerSpec(path_, &open_path,
                                                &zip_entry_subpath);
      }
    } else if (base_ == 0) {
      mapped = elf_detail::resolveMapFile(path_.c_str(), 0);
      base_file_offset_ = mapped.file_offset;
      if (mapped.is_deleted) {
        (void)tryInitRuntimeOnly();
        return;
      }
      open_path = mapped.path;
      if (open_path.empty() && !host_part.empty() &&
          path_.find("!/") == std::string::npos) {
        open_path.assign(host_part.data(), host_part.size());
      }
    }
  }

  int fd = -1;
  if (!open_path.empty()) {
    fd = open(open_path.c_str(), O_RDONLY | O_CLOEXEC);
  }
  if (fd < 0) {
    (void)tryInitRuntimeOnly();
    return;
  }
  const bool has_zip_sep = (path_.find("!/") != std::string::npos);
  if (!has_zip_sep) {
    path_ = open_path;
  }

  elf_detail::FileStat64 st{};
  if (elf_detail::fstatFd64(fd, &st) != 0 || st.st_size <= 0) {
    close(fd);
    (void)tryInitRuntimeOnly();
    return;
  }
  if (!zip_entry_subpath.empty() &&
      !elf_detail::findZipStoredEntryOffset(
          fd, static_cast<uint64_t>(st.st_size), zip_entry_subpath,
          &base_file_offset_, &zip_entry_size)) {
    close(fd);
    (void)tryInitRuntimeOnly();
    return;
  }
  if (base_file_offset_ >= static_cast<uint64_t>(st.st_size)) {
    close(fd);
    (void)tryInitRuntimeOnly();
    return;
  }
  if (mapped.has_identity &&
      (static_cast<uint64_t>(st.st_dev) != static_cast<uint64_t>(mapped.dev) ||
       static_cast<uint64_t>(st.st_ino) != mapped.inode)) {
    close(fd);
    (void)tryInitRuntimeOnly();
    return;
  }

  uint64_t avail_bytes = static_cast<uint64_t>(st.st_size) - base_file_offset_;
  if (zip_entry_size > 0 && zip_entry_size < avail_bytes) {
    avail_bytes = zip_entry_size;
  }
  size_t slice_size = 0;
  if (!elf_detail::computeEmbeddedElfSpan(fd, base_file_offset_, avail_bytes,
                                          &slice_size)) {
    close(fd);
    (void)tryInitRuntimeOnly();
    return;
  }

  if (base_ == 0) base_ = findLibraryBase(path_.c_str(), slice_size);
  if (base_ == 0) {
    char fd_proc_path[64];
    snprintf(fd_proc_path, sizeof(fd_proc_path), "/proc/self/fd/%d", fd);
    char resolved_buf[PATH_MAX];
    const ssize_t n =
        readlink(fd_proc_path, resolved_buf, sizeof(resolved_buf) - 1);
    if (n > 0) {
      resolved_buf[n] = '\0';
      const std::string resolved_path(resolved_buf, static_cast<size_t>(n));
      if (has_zip_sep) {
        std::string entry = zip_entry_subpath;
        if (entry.empty()) {
          (void)elf_detail::splitZipContainerSpec(path_, nullptr, &entry);
        }
        if (!entry.empty()) {
          const std::string resolved_query = resolved_path + "!/" + entry;
          if (resolved_query != path_) {
            base_ = findLibraryBase(resolved_query.c_str(), slice_size);
          }
        }
      } else if (resolved_path != path_) {
        base_ = findLibraryBase(resolved_path.c_str(), slice_size);
        if (base_ != 0) {
          path_ = resolved_path;
        }
      }
    }
  }
  if (base_ == 0) {
    std::string mapped_path;
    base_ = elf_detail::findBaseByInodeAndOffset(
        static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino),
        base_file_offset_, &mapped_path);
    if (base_ != 0 && !mapped_path.empty() && !has_zip_sep) {
      path_ = mapped_path;
    }
  }

  if (base_ != 0 && !mapped.has_identity) {
    const elf_detail::ResolvedMapFile live_map =
        elf_detail::resolveMapFile(path_.c_str(), base_);
    if (live_map.is_deleted) {
      close(fd);
      (void)tryInitRuntimeOnly();
      return;
    }
    if (live_map.has_identity &&
        (live_map.file_offset != base_file_offset_ ||
         static_cast<uint64_t>(st.st_dev) !=
             static_cast<uint64_t>(live_map.dev) ||
         static_cast<uint64_t>(st.st_ino) != live_map.inode)) {
      std::string mapped_path;
      const uintptr_t exact_base = (initial_base == 0)
                                       ? elf_detail::findBaseByInodeAndOffset(
                                             static_cast<uint64_t>(st.st_dev),
                                             static_cast<uint64_t>(st.st_ino),
                                             base_file_offset_, &mapped_path)
                                       : 0;
      if (exact_base != 0) {
        base_ = exact_base;
        if (!mapped_path.empty() && !has_zip_sep) {
          path_ = mapped_path;
        }
      } else {
        base_ = 0;
        close(fd);
        return;
      }
    }
  }

  const uint64_t ps = static_cast<uint64_t>(elf_detail::runtimePageSize());
  const uint64_t map_off = base_file_offset_ & ~(ps - 1);
  const size_t lead = static_cast<size_t>(base_file_offset_ - map_off);
  const uint64_t max_off = static_cast<uint64_t>(
      std::numeric_limits<elf_detail::FileOffset64>::max());
  size_t total_map = 0;
  if (map_off > max_off || (lead % alignof(ElfW(Ehdr))) != 0 ||
      __builtin_add_overflow(lead, slice_size, &total_map)) {
    close(fd);
    (void)tryInitRuntimeOnly();
    return;
  }

  map_ptr_ = static_cast<uint8_t*>(
      elf_detail::mmapAt64(nullptr, total_map, PROT_READ, MAP_PRIVATE, fd,
                           static_cast<elf_detail::FileOffset64>(map_off)));
  close(fd);
  if (map_ptr_ == MAP_FAILED) {
    map_ptr_ = nullptr;
    (void)tryInitRuntimeOnly();
    return;
  }
  map_size_ = total_map;
  file_ = map_ptr_ + lead;
  file_size_ = slice_size;

  ehdr_ = reinterpret_cast<const ElfW(Ehdr)*>(file_);
  if (!elf_detail::isElf(file_, file_size_) ||
      !elf_detail::sectionTableInFile(ehdr_, file_size_) ||
      !elf_detail::programTableInFile(ehdr_, file_size_)) {
    releaseMapping();
    (void)tryInitRuntimeOnly();
    return;
  }

  uintptr_t first_vaddr = 0;
  if (ehdr_->e_phnum > 0) {
    const auto* phdrs =
        reinterpret_cast<const ElfW(Phdr)*>(file_ + ehdr_->e_phoff);
    first_vaddr =
        elf_detail::computeFirstLoadVaddr(ehdr_, phdrs, ehdr_->e_phnum);
  }

  if (ehdr_->e_type != ET_DYN && ehdr_->e_type != ET_EXEC) {
    releaseMapping();
    return;
  }
  is_dyn_ = (ehdr_->e_type == ET_DYN);
  if (!is_dyn_) {
    if (base_ == 0) base_ = first_vaddr;
    int base_prot = 0;
    bool base_exec = false;
    if (base_ == 0 || (base_ % alignof(ElfW(Ehdr))) != 0 ||
        !process::findMemoryProtection(base_, sizeof(ElfW(Ehdr)), &base_prot,
                                       &base_exec) ||
        (base_prot & PROT_READ) == 0 ||
        !elf_detail::isElf(reinterpret_cast<const uint8_t*>(base_),
                           sizeof(ElfW(Ehdr)))) {
      releaseMapping();
      return;
    }
    load_bias_ = 0;
  } else if (base_ == 0) {
    releaseMapping();
    return;
  } else {
    int base_prot = 0;
    bool base_exec = false;
    if ((base_ % alignof(ElfW(Ehdr))) != 0 ||
        !process::findMemoryProtection(base_, sizeof(ElfW(Ehdr)), &base_prot,
                                       &base_exec) ||
        (base_prot & PROT_READ) == 0 ||
        !elf_detail::isElf(reinterpret_cast<const uint8_t*>(base_),
                           sizeof(ElfW(Ehdr)))) {
      ELF_LOGW("ElfImage %s: base %p does not look like a readable ELF header",
               path_.c_str(), reinterpret_cast<void*>(base_));
      releaseMapping();
      return;
    }
    load_bias_ = base_ - first_vaddr;
  }

  if (!captureBaseIdentity()) {
    releaseMapping();
    return;
  }

  if (ehdr_->e_shnum > 0 && ehdr_->e_shoff != 0 &&
      ehdr_->e_shstrndx != SHN_UNDEF && ehdr_->e_shstrndx < ehdr_->e_shnum) {
    const ElfW(Shdr)* shdrs =
        reinterpret_cast<const ElfW(Shdr)*>(file_ + ehdr_->e_shoff);
    const ElfW(Shdr)* shstr = &shdrs[ehdr_->e_shstrndx];
    if (elf_detail::sectionInFile(*shstr, file_size_)) {
      section_names_ = reinterpret_cast<const char*>(file_ + shstr->sh_offset);
    }
  }

  valid_ = true;
}

bool ElfImage::isBaseStillMapped() const {
  if (!valid_ || base_ == 0 || !has_base_mapping_) return false;
  const auto maps = parseMaps("self");
  for (const auto& m : maps) {
    if (base_ < m.start || base_ >= m.end) continue;
    if ((m.perms & PROT_READ) == 0 ||
        static_cast<size_t>(m.end - base_) < sizeof(ElfW(Ehdr))) {
      return false;
    }
    if (inode_ != 0) {
      const uint64_t cur_off =
          m.offset + static_cast<uint64_t>(base_ - m.start);
      if (m.dev != dev_ || m.inode != inode_ || cur_off != base_file_offset_) {
        return false;
      }
    } else {
      if (m.inode != 0 || !m.is_private) return false;
      if (base_vma_start_ != 0 && m.start < base_vma_start_ &&
          base_ - m.start > 64u * 1024u * 1024u) {
        return false;
      }
    }
    return elf_detail::isElf(reinterpret_cast<const uint8_t*>(base_),
                             sizeof(ElfW(Ehdr)));
  }
  return false;
}

ElfImage::~ElfImage() {
  if (map_ptr_) munmap(map_ptr_, map_size_);
}

}  // namespace znn
