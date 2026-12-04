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
#include <ur/memory.h>

#include <cstdio>
#include <cstring>

#include "process/self.h"

namespace ur::memory {

bool read(uintptr_t address, void* buffer, size_t size) {
  if (!address || !buffer) return false;
  memcpy(buffer, reinterpret_cast<const void*>(address), size);
  return true;
}

bool write(uintptr_t address, const void* buffer, size_t size) {
  if (!address || !buffer) return false;
  memcpy(reinterpret_cast<void*>(address), buffer, size);
  return true;
}

bool protect(uintptr_t address, size_t size, int prot) {
  uintptr_t page_start = 0;
  size_t page_len = 0;
  if (!znn::process::computePageRange(address, size, &page_start, &page_len)) {
    return false;
  }
  return mprotect(reinterpret_cast<void*>(page_start), page_len, prot) == 0;
}

void flush_instruction_cache(uintptr_t address, size_t size) {
  if (address == 0 || size == 0) return;
  char* start = reinterpret_cast<char*>(address);
  __builtin___clear_cache(start, start + size);
#if defined(__aarch64__)
  asm volatile("isb" : : : "memory");
#endif
}

bool find_mapped_region(uintptr_t address, MappedRegion& region) {
  FILE* file = fopen("/proc/self/maps", "re");
  if (!file) return false;

  char line[2048];
  bool found = false;
  while (!found && fgets(line, sizeof(line), file)) {
    unsigned long start = 0;
    unsigned long end = 0;
    unsigned long offset = 0;
    unsigned long long inode = 0;
    char perms[8] = {};
    char dev[16] = {};
    int path_offset = 0;
    if (sscanf(line, "%lx-%lx %7s %lx %15s %llu %n", &start, &end, perms,
               &offset, dev, &inode, &path_offset) < 6) {
      continue;
    }
    if (address < start || address >= end) continue;

    const char* path = path_offset > 0 ? (line + path_offset) : "";
    while (*path == ' ' || *path == '\t') ++path;
    size_t length = strlen(path);
    while (length > 0 &&
           (path[length - 1] == '\n' || path[length - 1] == '\r')) {
      --length;
    }

    region.start = start;
    region.end = end;
    region.offset = offset;
    region.perms = perms;
    region.path.assign(path, length);
    found = true;
  }

  fclose(file);
  return found;
}

bool atomic_patch(uintptr_t address, const uint8_t* patch_code,
                  size_t patch_size) {
  if (!patch_code) return false;
  if (patch_size == 0) return true;
  if (patch_size > 4 && !znn::process::isSingleThreadedSelf()) return false;

  int original_prot = 0;
  bool exec = false;
  if (!znn::process::findMemoryProtection(address, patch_size, &original_prot,
                                          &exec) ||
      !exec) {
    return false;
  }

  const bool single_threaded = znn::process::isSingleThreadedSelf();
  const bool keep_exec = (original_prot & PROT_EXEC) != 0;
  (void)znn::process::recordCodeEntryBti(address);
  // Keep PROT_EXEC across file-backed COW patching first so SELinux enforcing
  // does not deny re-enabling PROT_EXEC with FILE__EXECMOD; fall back to RW
  // only when single-threaded on strict W^X kernels.
  bool made_writable = znn::process::makeCodePagesWritable(
      address, patch_size, original_prot, keep_exec);
  if (!made_writable && single_threaded) {
    made_writable = znn::process::makeCodePagesWritable(address, patch_size,
                                                        original_prot, false);
  }
  if (!made_writable) {
    return false;
  }

  if (patch_size == 4 && (address % 4) == 0) {
    uint32_t insn = 0;
    memcpy(&insn, patch_code, sizeof(insn));
    __atomic_store_n(reinterpret_cast<uint32_t*>(address), insn,
                     __ATOMIC_RELEASE);
  } else {
    if (patch_size > 4) {
      memcpy(reinterpret_cast<void*>(address + 4), patch_code + 4,
             patch_size - 4);
    }
    if ((address % 4) == 0 && patch_size >= 4) {
      uint32_t insn = 0;
      memcpy(&insn, patch_code, sizeof(insn));
      __atomic_store_n(reinterpret_cast<uint32_t*>(address), insn,
                       __ATOMIC_RELEASE);
    } else {
      memcpy(reinterpret_cast<void*>(address), patch_code,
             patch_size < 4 ? patch_size : 4);
    }
  }

  flush_instruction_cache(address, patch_size);
  return znn::process::applyCodePageProtection(address, patch_size,
                                               original_prot, false, true);
}

}  // namespace ur::memory
