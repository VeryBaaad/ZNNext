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

#include <string.h>

#include "hook/plt_elf_scan.h"

namespace znn::hook::elfscan {

bool readSleb128(const uint8_t*& cur, const uint8_t* end, int64_t* out_val) {
  uint64_t result = 0;
  int shift = 0;
  for (int i = 0; i < 10; ++i) {
    if (cur >= end) return false;
    const uint8_t byte = *cur++;
    if (i == 9) {
      if (byte != 0x00u && byte != 0x7fu) return false;
      if (byte == 0x7fu) result |= (uint64_t{1} << 63);
      *out_val = static_cast<int64_t>(result);
      return true;
    }
    result |= static_cast<uint64_t>(byte & 0x7fu) << shift;
    shift += 7;
    if ((byte & 0x80u) == 0) {
      if ((byte & 0x40u) != 0) {
        result |= (~uint64_t{0}) << shift;
      }
      *out_val = static_cast<int64_t>(result);
      return true;
    }
  }
  return false;
}

namespace detail {

bool matchesGnuVersion(const std::vector<process::MapEntry>& maps,
                       const GnuVersionTables& vt, uint32_t sym_idx) {
  if (!vt.query_ver_ptr || !vt.strs || vt.versym_addr == 0 ||
      vt.versym_addr % alignof(ElfW(Half)) != 0) {
    return false;
  }
  uintptr_t vs_entry = 0;
  if (__builtin_add_overflow(
          vt.versym_addr, static_cast<uintptr_t>(sym_idx) * sizeof(ElfW(Half)),
          &vs_entry)) {
    return false;
  }
  int vp = 0;
  if (!findProtInMaps(maps, vs_entry, sizeof(ElfW(Half)), &vp, nullptr, false,
                      true)) {
    return false;
  }
  const uint16_t ver_ndx = static_cast<uint16_t>(
      *reinterpret_cast<const ElfW(Half)*>(vs_entry) & 0x7fffu);
  if (ver_ndx < 2u) return false;

  if (vt.verneed_addr != 0 && vt.verneed_num > 0) {
    uintptr_t vn_cur = vt.verneed_addr;
    for (size_t i = 0; i < vt.verneed_num && i < 4096u; ++i) {
      if (vn_cur % alignof(ElfW(Verneed)) != 0 ||
          !findProtInMaps(maps, vn_cur, sizeof(ElfW(Verneed)), &vp, nullptr,
                          false, true)) {
        break;
      }
      const auto* vn = reinterpret_cast<const ElfW(Verneed)*>(vn_cur);
      uintptr_t vna_cur = vn_cur + vn->vn_aux;
      for (size_t j = 0; j < vn->vn_cnt && j < 4096u; ++j) {
        if (vna_cur % alignof(ElfW(Vernaux)) != 0 ||
            !findProtInMaps(maps, vna_cur, sizeof(ElfW(Vernaux)), &vp, nullptr,
                            false, true)) {
          break;
        }
        const auto* vna = reinterpret_cast<const ElfW(Vernaux)*>(vna_cur);
        if ((vna->vna_other & 0x7fffu) == ver_ndx && vna->vna_name < vt.strsz) {
          const char* vname = vt.strs + vna->vna_name;
          if (memchr(vname, '\0', vt.strsz - vna->vna_name) != nullptr &&
              strlen(vname) == vt.query_ver_len &&
              memcmp(vname, vt.query_ver_ptr, vt.query_ver_len) == 0) {
            return true;
          }
        }
        if (vna->vna_next == 0) break;
        vna_cur += vna->vna_next;
      }
      if (vn->vn_next == 0) break;
      vn_cur += vn->vn_next;
    }
  }

  if (vt.verdef_addr != 0 && vt.verdef_num > 0) {
    uintptr_t vd_cur = vt.verdef_addr;
    for (size_t i = 0; i < vt.verdef_num && i < 4096u; ++i) {
      if (vd_cur % alignof(ElfW(Verdef)) != 0 ||
          !findProtInMaps(maps, vd_cur, sizeof(ElfW(Verdef)), &vp, nullptr,
                          false, true)) {
        break;
      }
      const auto* vd = reinterpret_cast<const ElfW(Verdef)*>(vd_cur);
      if ((vd->vd_ndx & 0x7fffu) == ver_ndx && vd->vd_cnt > 0) {
        const uintptr_t vda_cur = vd_cur + vd->vd_aux;
        if (vda_cur % alignof(ElfW(Verdaux)) == 0 &&
            findProtInMaps(maps, vda_cur, sizeof(ElfW(Verdaux)), &vp, nullptr,
                           false, true)) {
          const auto* vda = reinterpret_cast<const ElfW(Verdaux)*>(vda_cur);
          if (vda->vda_name < vt.strsz) {
            const char* vname = vt.strs + vda->vda_name;
            if (memchr(vname, '\0', vt.strsz - vda->vda_name) != nullptr &&
                strlen(vname) == vt.query_ver_len &&
                memcmp(vname, vt.query_ver_ptr, vt.query_ver_len) == 0) {
              return true;
            }
          }
        }
      }
      if (vd->vd_next == 0) break;
      vd_cur += vd->vd_next;
    }
  }
  return false;
}

bool decodeAndroidPackedRelocs(const std::vector<process::MapEntry>& maps,
                               uintptr_t addr, size_t bytes, bool is_rela,
                               PackedRelocCallback cb, void* ctx) {
  if (addr == 0 || bytes == 0) return true;
  int prot = 0;
  if (bytes < 4 ||
      !findProtInMaps(maps, addr, bytes, &prot, nullptr, false, true)) {
    return false;
  }
  const auto* raw = reinterpret_cast<const uint8_t*>(addr);
  if (memcmp(raw, "APS2", 4) != 0) {
    return false;
  }

  constexpr uint64_t kGroupedByInfo = 1u;
  constexpr uint64_t kGroupedByOffsetDelta = 2u;
  constexpr uint64_t kGroupedByAddend = 4u;
  constexpr uint64_t kGroupHasAddend = 8u;
  constexpr uint64_t kKnownFlags = kGroupedByInfo | kGroupedByOffsetDelta |
                                   kGroupedByAddend | kGroupHasAddend;
  constexpr int64_t kMaxPackedRelocs = 16 * 1024 * 1024;

  const uint8_t* cur = raw + 4;
  const uint8_t* end = raw + bytes;
  int64_t total_relocs = 0;
  int64_t raw_initial_offset = 0;
  if (!readSleb128(cur, end, &total_relocs) || total_relocs < 0 ||
      total_relocs > kMaxPackedRelocs) {
    return false;
  }
  if (total_relocs == 0) {
    return true;
  }
  if (!readSleb128(cur, end, &raw_initial_offset)) {
    return false;
  }
  uintptr_t r_offset =
      static_cast<uintptr_t>(static_cast<uint64_t>(raw_initial_offset));

  uint64_t r_addend_u = 0;
  int64_t remaining = total_relocs;
  while (remaining > 0) {
    int64_t group_size = 0;
    int64_t flags_signed = 0;
    if (!readSleb128(cur, end, &group_size) || group_size <= 0 ||
        group_size > remaining) {
      return false;
    }
    if (!readSleb128(cur, end, &flags_signed) || flags_signed < 0) {
      return false;
    }
    const uint64_t flags = static_cast<uint64_t>(flags_signed);
    if ((flags & ~kKnownFlags) != 0) {
      return false;
    }

    const bool grouped_offset = (flags & kGroupedByOffsetDelta) != 0;
    const bool grouped_info = (flags & kGroupedByInfo) != 0;
    const bool has_addend = (flags & kGroupHasAddend) != 0;
    const bool grouped_addend = (flags & kGroupedByAddend) != 0;
    if ((!is_rela && (has_addend || grouped_addend)) ||
        (grouped_addend && !has_addend)) {
      return false;
    }

    int64_t group_offset_delta = 0;
    int64_t group_info = 0;
    if (grouped_offset && !readSleb128(cur, end, &group_offset_delta)) {
      return false;
    }
    if (grouped_info && !readSleb128(cur, end, &group_info)) {
      return false;
    }
    if (grouped_addend) {
      int64_t addend_delta = 0;
      if (!readSleb128(cur, end, &addend_delta)) {
        return false;
      }
      r_addend_u += static_cast<uint64_t>(addend_delta);
    }

    for (int64_t i = 0; i < group_size; ++i) {
      int64_t offset_delta = group_offset_delta;
      if (!grouped_offset && !readSleb128(cur, end, &offset_delta)) {
        return false;
      }
      r_offset = static_cast<uintptr_t>(static_cast<uint64_t>(r_offset) +
                                        static_cast<uint64_t>(offset_delta));
      int64_t info = group_info;
      if (!grouped_info && !readSleb128(cur, end, &info)) {
        return false;
      }
      if (sizeof(void*) == 4 && (info < static_cast<int64_t>(INT32_MIN) ||
                                 info > static_cast<int64_t>(UINT32_MAX))) {
        return false;
      }
      if (has_addend && !grouped_addend) {
        int64_t addend_delta = 0;
        if (!readSleb128(cur, end, &addend_delta)) {
          return false;
        }
        r_addend_u += static_cast<uint64_t>(addend_delta);
      }
      if (!has_addend) r_addend_u = 0;

      const uint64_t normalized_info =
          sizeof(void*) == 4 ? static_cast<uint64_t>(static_cast<uint32_t>(
                                   static_cast<uint64_t>(info)))
                             : static_cast<uint64_t>(info);
      const int64_t effective_addend =
          sizeof(void*) == 4 ? static_cast<int64_t>(static_cast<int32_t>(
                                   static_cast<uint32_t>(r_addend_u)))
                             : static_cast<int64_t>(r_addend_u);
      cb(ctx, r_offset, normalized_info, is_rela, effective_addend);
    }
    remaining -= group_size;
  }
  return true;
}

}  // namespace detail

}  // namespace znn::hook::elfscan
