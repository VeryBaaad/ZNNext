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

#include <elf.h>
#include <link.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "process/self.h"

#ifndef DT_ANDROID_REL
#define DT_ANDROID_REL 0x6000000f
#endif
#ifndef DT_ANDROID_RELSZ
#define DT_ANDROID_RELSZ 0x60000010
#endif
#ifndef DT_ANDROID_RELA
#define DT_ANDROID_RELA 0x60000011
#endif
#ifndef DT_ANDROID_RELASZ
#define DT_ANDROID_RELASZ 0x60000012
#endif
#ifndef DT_VERSYM
#define DT_VERSYM 0x6ffffff0
#endif
#ifndef DT_VERDEF
#define DT_VERDEF 0x6ffffffc
#endif
#ifndef DT_VERDEFNUM
#define DT_VERDEFNUM 0x6ffffffd
#endif
#ifndef DT_VERNEED
#define DT_VERNEED 0x6ffffffe
#endif
#ifndef DT_VERNEEDNUM
#define DT_VERNEEDNUM 0x6fffffff
#endif

namespace znn::hook::elfscan {

struct ImageScanResult {
  bool valid_elf = false;
  bool has_android_packed_relocs = false;
  bool android_packed_error = false;
  bool has_rela = false;
  bool has_pltrel = false;
  bool has_compat_exec_slots = false;
  bool has_anon_slot_vma = false;
  bool has_non_jmprel_slots = false;
  bool has_invalid_relent = false;
  bool has_unresolved_plt_slots = false;
  std::vector<uintptr_t> slots;
  std::vector<void*> values;
  std::vector<uintptr_t> uncompressed_slots;
  std::vector<uintptr_t> android_packed_slots;
  std::vector<std::pair<uintptr_t, void*>> nonzero_addend_slots;
};

struct LiveImageCheck {
  uintptr_t base = 0;
  uintptr_t load_bias = 0;
  uintptr_t actual_bias = 0;
  uintptr_t vma_start = 0;
  uintptr_t vma_end = 0;
  std::vector<ElfW(Phdr)> phdrs;
  bool alive = false;
};

bool deriveFileOffsetFromLoad(uintptr_t backing_start, uintptr_t backing_end,
                              uint64_t backing_offset, uintptr_t load_bias,
                              const ElfW(Phdr) & phdr,
                              uint64_t* out_file_offset);

bool deriveElfFileOffsetForMapping(const std::vector<ElfW(Phdr)>& phdrs,
                                   uintptr_t load_bias, uintptr_t header,
                                   const process::MapEntry& backing,
                                   bool is_header_mapping,
                                   uint64_t* out_file_offset);

bool isImageStillLive(uintptr_t base, uintptr_t load_bias = 0,
                      dev_t expected_dev = 0, uint64_t expected_inode = 0,
                      uint64_t expected_file_offset = UINT64_MAX);

bool isAnonymousTransitionMap(dev_t dev, uint64_t inode,
                              const std::string& path);

bool findProtInMaps(const std::vector<process::MapEntry>& maps, uintptr_t addr,
                    size_t len, int* out_prot, bool* out_exec = nullptr,
                    bool require_uniform = false,
                    bool allow_anon_transition = false);

bool isCompat16kExecMap(const process::MapEntry& m);

bool isReadableDataSlotInMaps(const std::vector<process::MapEntry>& maps,
                              uintptr_t slot_addr, int* out_prot = nullptr,
                              bool allow_compat_exec = true,
                              bool* out_compat_exec = nullptr,
                              bool* out_anon_vma = nullptr);

bool isReadableDataSlot(uintptr_t slot_addr, int* out_prot = nullptr,
                        bool allow_compat_exec = true);

bool readSleb128(const uint8_t*& cur, const uint8_t* end, int64_t* out_val);

ImageScanResult inspectSymbolSlotsLen(uintptr_t base, uintptr_t load_bias,
                                      const char* symbol, size_t sym_len);

ImageScanResult inspectSymbolSlots(uintptr_t base, uintptr_t load_bias,
                                   const char* symbol);

namespace detail {

struct GnuVersionTables {
  uintptr_t versym_addr = 0;
  uintptr_t verneed_addr = 0;
  size_t verneed_num = 0;
  uintptr_t verdef_addr = 0;
  size_t verdef_num = 0;
  const char* strs = nullptr;
  size_t strsz = 0;
  const char* query_ver_ptr = nullptr;
  size_t query_ver_len = 0;
};

using PackedRelocCallback = void (*)(void* ctx, uintptr_t r_offset,
                                     uint64_t r_info, bool is_rela,
                                     int64_t addend);

bool matchesGnuVersion(const std::vector<process::MapEntry>& maps,
                       const GnuVersionTables& vt, uint32_t sym_idx);

bool decodeAndroidPackedRelocs(const std::vector<process::MapEntry>& maps,
                               uintptr_t addr, size_t bytes, bool is_rela,
                               PackedRelocCallback cb, void* ctx);

}  // namespace detail

}  // namespace znn::hook::elfscan
