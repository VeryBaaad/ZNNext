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

#pragma once

#include <android/log.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "elf_util.h"

#ifndef DT_GNU_HASH
#define DT_GNU_HASH 0x6ffffef5
#endif

#ifndef DT_VERSYM
#define DT_VERSYM 0x6ffffff0
#endif

#ifndef STT_GNU_IFUNC
#define STT_GNU_IFUNC 10
#endif

#ifndef STT_COMMON
#define STT_COMMON 5
#endif

#define ELF_LOGW(...) \
  __android_log_print(ANDROID_LOG_WARN, "znnloader", __VA_ARGS__)

namespace znn {
namespace elf_detail {

#if defined(__LP64__)
using FileOffset64 = off_t;
using FileStat64 = struct stat;
inline int fstatFd64(int fd, FileStat64* st) { return fstat(fd, st); }
inline ssize_t preadOnce64(int fd, void* buf, size_t len, FileOffset64 off) {
  return pread(fd, buf, len, off);
}
inline void* mmapAt64(void* addr, size_t len, int prot, int flags, int fd,
                      FileOffset64 off) {
  return mmap(addr, len, prot, flags, fd, off);
}
#else
using FileOffset64 = off64_t;
using FileStat64 = struct stat64;
inline int fstatFd64(int fd, FileStat64* st) { return fstat64(fd, st); }
inline ssize_t preadOnce64(int fd, void* buf, size_t len, FileOffset64 off) {
  return pread64(fd, buf, len, off);
}
inline void* mmapAt64(void* addr, size_t len, int prot, int flags, int fd,
                      FileOffset64 off) {
  return mmap64(addr, len, prot, flags, fd, off);
}
#endif

struct ResolvedMapFile {
  std::string path;
  uint64_t file_offset = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  bool has_identity = false;
  bool is_deleted = false;
};

struct ScopedLoadedHandle {
  void* handle = nullptr;
  bool probed = false;

  void* get(const std::string& path, uintptr_t header_base);
  ~ScopedLoadedHandle();
};

size_t runtimePageSize();
bool isElf(const uint8_t* p, size_t size);
bool sectionInFile(const ElfW(Shdr) & sh, size_t file_size);
uintptr_t computeFirstLoadVaddr(const ElfW(Ehdr) * ehdr,
                                const ElfW(Phdr) * phdrs, size_t phnum);
bool programTableInFile(const ElfW(Ehdr) * ehdr, size_t file_size);
bool sectionTableInFile(const ElfW(Ehdr) * ehdr, size_t file_size);

bool hasDeletedSuffix(std::string_view p);
std::string_view stripDeletedSuffix(std::string_view p);
std::string_view splitContainerHostPath(std::string_view p);

std::string extractCompat16kPath(std::string_view map_path);
bool resolveSlidingCompatHeader(uintptr_t input_base,
                                const std::string& hint_path,
                                uintptr_t* out_header,
                                std::string* out_dlpi_name);

bool mapMatchesName(const MapEntry& m, const char* name);
bool isRangeReadableInMaps(const std::vector<MapEntry>& maps, uintptr_t address,
                           size_t len);
bool candidateHasMappedExecLoad(const std::vector<MapEntry>& maps,
                                const MapEntry& cand);
std::string findDlpiNameByBase(uintptr_t header_base);
uintptr_t findBaseByPhdr(const char* name);
uintptr_t findBaseByInodeAndOffset(uint64_t target_dev, uint64_t target_ino,
                                   uint64_t target_offset,
                                   std::string* out_path = nullptr);
ResolvedMapFile resolveMapFile(const char* name, uintptr_t base = 0);

bool preadFull64(int fd, void* buf, size_t len, uint64_t offset);
bool computeEmbeddedElfSpan(int fd, uint64_t elf_offset, uint64_t avail_bytes,
                            size_t* out_span);
bool splitZipContainerSpec(std::string_view spec, std::string* out_host_path,
                           std::string* out_entry_path);
bool findZipStoredEntryOffset(int fd, uint64_t file_size,
                              std::string_view target_entry,
                              uint64_t* out_offset, uint64_t* out_size);

uintptr_t resolveLoadedIfuncWithHandle(void* handle, uintptr_t header_base,
                                       const ElfW(Phdr) * phdrs, size_t phnum,
                                       uintptr_t load_bias,
                                       const char* sym_name);
uintptr_t resolveLoadedIfunc(const std::string& path, uintptr_t header_base,
                             const ElfW(Phdr) * phdrs, size_t phnum,
                             uintptr_t load_bias, const char* sym_name);

}  // namespace elf_detail
}  // namespace znn
