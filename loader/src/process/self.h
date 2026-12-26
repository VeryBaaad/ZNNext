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

#pragma once

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "hook/backend.h"

namespace znn::process {

const hook::backend::HostServices* hostServices();

void bindHostServices(const hook::backend::HostServices* host);

void setCurrentHookCallerOwner(const void* owner);

const void* currentHookCallerOwner();

struct MapEntry {
  uintptr_t start = 0;
  uintptr_t end = 0;
  uint64_t offset = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint8_t perms = 0;
  bool is_private = false;
  std::string path;
};

std::string exePath();

std::string exeName();

bool isSpawnerProcess();

std::vector<MapEntry> parseMaps(const std::string& pid);

std::vector<MapEntry> parseMapsPath(const std::string& path);

bool isSingleThreadedSelf();

bool withinSinglePage(uintptr_t addr, size_t len);

bool computePageRange(uintptr_t addr, size_t len, uintptr_t* out_begin,
                      size_t* out_len);

bool makeCodePagesWritable(uintptr_t code_addr, size_t span, int orig_prot,
                           bool keep_exec = true);

bool recordCodeEntryBti(uintptr_t code_addr);

bool applyCodePageProtection(uintptr_t code_addr, size_t span, int orig_prot,
                             bool is_unhook = false,
                             bool release_writer = true);

class CodePageWriteGuard {
 public:
  CodePageWriteGuard(uintptr_t code_addr, size_t span, int orig_prot,
                     bool keep_exec = true,
                     bool default_is_unhook = true) noexcept
      : addr_(code_addr),
        span_(span),
        orig_prot_(orig_prot),
        default_is_unhook_(default_is_unhook),
        writable_(
            makeCodePagesWritable(code_addr, span, orig_prot, keep_exec)) {}

  ~CodePageWriteGuard() noexcept {
    if (writable_) {
      (void)finish(default_is_unhook_);
    }
  }

  CodePageWriteGuard(const CodePageWriteGuard&) = delete;
  CodePageWriteGuard& operator=(const CodePageWriteGuard&) = delete;

  bool writable() const noexcept { return writable_; }

  bool finish(bool is_unhook) noexcept {
    if (!writable_) return false;
    writable_ = false;
    return applyCodePageProtection(addr_, span_, orig_prot_, is_unhook, true);
  }

 private:
  uintptr_t addr_ = 0;
  size_t span_ = 0;
  int orig_prot_ = 0;
  bool default_is_unhook_ = true;
  bool writable_ = false;
};

bool writeCodeBytes(uintptr_t code_addr, const void* data, size_t len,
                    int orig_prot, bool is_unhook = false);

bool probeAnonymousExecmem();

bool probeAnonymousRwx();

bool checkArm64RelocatedBtiSafety(uintptr_t code_addr, size_t patch_bytes);

bool patchGotSlots(const uintptr_t* slots, size_t count, void* value,
                   bool require_expected = false,
                   void* expected_value = nullptr,
                   bool allow_compat_exec = true,
                   void** out_first_old = nullptr);

bool findMemoryProtection(uintptr_t addr, size_t len, int* out_prot,
                          bool* out_exec = nullptr,
                          bool require_uniform = true);

size_t queryExecutableSpan(uintptr_t addr, size_t max_len,
                           int* out_prot = nullptr);

void btiAtforkPrepare();
void btiAtforkParent();
void btiAtforkChild();

bool pathHasDuplicateHeaderMapping(const char* path, uintptr_t expected_base,
                                   uint64_t expected_offset = 0,
                                   uintptr_t self_vma_start = 0,
                                   uintptr_t self_vma_end = 0,
                                   size_t file_size = 0);

bool hasDuplicateBasenameHeaderMapping(const char* linker_path,
                                       uintptr_t expected_base,
                                       uint64_t expected_offset = 0,
                                       uintptr_t self_vma_start = 0,
                                       uintptr_t self_vma_end = 0,
                                       size_t file_size = 0);

bool hasDuplicateInodeMapping(dev_t dev, uint64_t inode,
                              uintptr_t expected_base,
                              uint64_t expected_offset = 0,
                              uintptr_t self_vma_start = 0,
                              uintptr_t self_vma_end = 0, size_t file_size = 0);

}  // namespace znn::process
