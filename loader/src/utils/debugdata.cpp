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

#include "debugdata.h"

#include <linux/xz.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>

#include "LzmaDec.h"
#include "debugdata_internal.h"

namespace znn::debugdata {
namespace {

constexpr uint32_t kMaxDictionarySize = 64u * 1024u * 1024u;

constexpr uint8_t kXzMagic[] = {0xFD, '7', 'z', 'X', 'Z', 0x00};

std::atomic<Backend> g_backend{Backend::kLzma};

size_t nextCapacity(size_t current) {
  return current > kMaxDecompressedSize / 2 ? kMaxDecompressedSize
                                            : current * 2;
}

std::once_flag g_crc_tables;

void ensureCrcTables() {
  std::call_once(g_crc_tables, [] {
    xz_crc32_init();
#ifdef XZ_USE_CRC64
    xz_crc64_init();
#endif
  });
}

bool isXzStream(const uint8_t* data, size_t size) {
  return data && size >= sizeof(kXzMagic) &&
         memcmp(data, kXzMagic, sizeof(kXzMagic)) == 0;
}

void* lzmaAlloc(ISzAllocPtr, size_t size) { return malloc(size); }

void lzmaFree(ISzAllocPtr, void* address) { free(address); }

const ISzAlloc g_lzma_alloc = {lzmaAlloc, lzmaFree};

}  // namespace

bool lzmaAlone(const uint8_t* data, size_t size, std::vector<uint8_t>& out) {
  if (!data || size < 13 || isXzStream(data, size)) return false;

  uint64_t declared_size = 0;
  for (int i = 0; i < 8; ++i)
    declared_size |= static_cast<uint64_t>(data[5 + i]) << (8 * i);

  const bool sized = declared_size != UINT64_MAX;
  if (sized && declared_size > kMaxDecompressedSize) return false;

  const uint8_t* payload = data + 13;
  const size_t payload_size = size - 13;
  if (payload_size < 5 || data[0] >= 9u * 5u * 5u) return false;
  uint32_t dict_size = 0;
  for (int i = 0; i < 4; ++i) {
    dict_size |= static_cast<uint32_t>(data[1 + i]) << (8 * i);
  }
  if (dict_size > kMaxDictionarySize) return false;

  if (sized && declared_size == 0) {
    if (payload[0] != 0) return false;
    SizeT dest_len = 0;
    SizeT src_len = payload_size;
    ELzmaStatus status;
    uint8_t dummy = 0;
    const SRes result = LzmaDecode(&dummy, &dest_len, payload, &src_len, data,
                                   5, LZMA_FINISH_END, &status, &g_lzma_alloc);
    if (result != SZ_OK || dest_len != 0) return false;
    if (status != LZMA_STATUS_FINISHED_WITH_MARK &&
        status != LZMA_STATUS_MAYBE_FINISHED_WITHOUT_MARK) {
      return false;
    }
    out.clear();
    return true;
  }

  size_t capacity =
      sized ? static_cast<size_t>(declared_size) : kInitialOutputSize;
  while (true) {
    out.resize(capacity);

    SizeT dest_len = capacity;
    SizeT src_len = payload_size;
    ELzmaStatus status;

    const SRes result = LzmaDecode(
        out.data(), &dest_len, payload, &src_len, data, 5,
        sized ? LZMA_FINISH_END : LZMA_FINISH_ANY, &status, &g_lzma_alloc);
    if (result != SZ_OK) return false;

    if (status == LZMA_STATUS_FINISHED_WITH_MARK) {
      if (sized && dest_len != static_cast<SizeT>(declared_size)) return false;
      if (dest_len > kMaxDecompressedSize) return false;
      out.resize(dest_len);
      return true;
    }
    if (sized && status == LZMA_STATUS_MAYBE_FINISHED_WITHOUT_MARK &&
        dest_len == static_cast<SizeT>(declared_size)) {
      out.resize(dest_len);
      return true;
    }

    if (sized || status == LZMA_STATUS_NEEDS_MORE_INPUT ||
        dest_len < capacity || capacity > kMaxDecompressedSize) {
      return false;
    }
    capacity = (capacity == kMaxDecompressedSize) ? (kMaxDecompressedSize + 1)
                                                  : nextCapacity(capacity);
  }
}

bool xzStream(const uint8_t* data, size_t size, std::vector<uint8_t>& out) {
  if (!isXzStream(data, size)) return false;

  ensureCrcTables();

  std::unique_ptr<xz_dec, decltype(&xz_dec_end)> state(
      xz_dec_init(XZ_DYNALLOC, kMaxDictionarySize), xz_dec_end);
  if (!state) return false;

  out.resize(kInitialOutputSize);

  xz_buf buffer{};
  buffer.in = data;
  buffer.in_size = size;
  buffer.out = out.data();
  buffer.out_size = out.size();

  bool done = false;
  while (true) {
    const xz_ret result = xz_dec_run(state.get(), &buffer);
    if (result == XZ_STREAM_END) {
      out.resize(buffer.out_pos);
      done = true;
      break;
    }
    if (result != XZ_OK) break;
    if (buffer.out_pos < buffer.out_size) break;
    if (out.size() >= kMaxDecompressedSize) {
      uint8_t probe = 0;
      buffer.out = &probe;
      buffer.out_pos = 0;
      buffer.out_size = 1;
      while (true) {
        const size_t prev_in_pos = buffer.in_pos;
        const xz_ret tail_res = xz_dec_run(state.get(), &buffer);
        if (tail_res == XZ_STREAM_END && buffer.out_pos == 0) {
          out.resize(kMaxDecompressedSize);
          done = true;
          break;
        }
        if (tail_res != XZ_OK || buffer.out_pos != 0 ||
            buffer.in_pos == prev_in_pos) {
          break;
        }
      }
      break;
    }

    const size_t grown = nextCapacity(out.size());
    out.resize(grown);
    buffer.out = out.data();
    buffer.out_size = grown;
  }

  return done;
}

namespace {

bool tryBackend(Backend backend, const uint8_t* data, size_t size,
                std::vector<uint8_t>& out) {
  switch (backend) {
    case Backend::kXz:
      return xzStream(data, size, out);
    case Backend::kArchive:
      return archiveStream(data, size, out);
    default:
      return lzmaAlone(data, size, out);
  }
}

}  // namespace

Backend backend() { return g_backend.load(std::memory_order_acquire); }

void setBackend(Backend value) {
  g_backend.store(value, std::memory_order_release);
}

bool parseBackend(const char* name, Backend* out) {
  if (!name || !out) return false;
  if (strcmp(name, "lzma") == 0) {
    *out = Backend::kLzma;
  } else if (strcmp(name, "xz") == 0) {
    *out = Backend::kXz;
  } else if (strcmp(name, "libarchive") == 0) {
    *out = Backend::kArchive;
  } else {
    return false;
  }
  return true;
}

const char* backendName(Backend value) {
  switch (value) {
    case Backend::kXz:
      return "xz";
    case Backend::kArchive:
      return "libarchive";
    default:
      return "lzma";
  }
}

bool decompress(const uint8_t* data, size_t size, std::vector<uint8_t>& out) {
  out.clear();
  if (!data || size == 0) return false;

  const Backend preferred = backend();
  if (tryBackend(preferred, data, size, out)) return true;
  out.clear();

  for (Backend candidate : {Backend::kLzma, Backend::kXz, Backend::kArchive}) {
    if (candidate == preferred) continue;
    if (tryBackend(candidate, data, size, out)) return true;
    out.clear();
  }
  return false;
}

}  // namespace znn::debugdata
