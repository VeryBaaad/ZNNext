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

#include "process/deny.h"

#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>

#include "ipc/channel.h"
#include "log.h"

namespace znn::process {
namespace {

constexpr uint32_t kDenyStateChannelIndex = 0xFFFFFFFFu;
constexpr uint32_t kDenyStateMagic = 0x5A4E4459;
constexpr size_t kDenyStateSize = 4096;
constexpr size_t kDenyBitmapOffset = 16;
constexpr size_t kDenyBitmapBytes = 1250;
constexpr size_t kDenyBitmapBits = kDenyBitmapBytes * 8;
constexpr size_t kDenyGrantedCountOffset = 1268;
constexpr size_t kDenyGrantedUidsOffset = 1272;
constexpr size_t kDenyGrantedMax = 512;

const uint8_t* g_state = nullptr;
size_t g_state_size = 0;
uint32_t g_nonce = 0;
uint8_t g_token[16] = {};
bool g_configured = false;

uint32_t small_read(const uint8_t* address) {
  uint32_t value = 0;
  std::memcpy(&value, address, sizeof(value));
  return value;
}

}  // namespace

bool loadDenyStateNow() {
  if (g_state) return true;
  if (!g_configured) return false;
  const int fd =
      ipc::connectModuleDirChannel(g_nonce, kDenyStateChannelIndex, g_token);
  if (fd < 0) {
    LOGW("deny state: helper request failed");
    return false;
  }
  struct stat stat{};
  if (fstat(fd, &stat) != 0 ||
      stat.st_size < static_cast<off_t>(kDenyStateSize)) {
    close(fd);
    LOGW("deny state: invalid descriptor");
    return false;
  }
  void* mapped = mmap(nullptr, kDenyStateSize, PROT_READ, MAP_SHARED, fd, 0);
  close(fd);
  if (mapped == MAP_FAILED) {
    LOGW("deny state: mmap failed: %s", strerror(errno));
    return false;
  }
  g_state = static_cast<const uint8_t*>(mapped);
  g_state_size = kDenyStateSize;
  return true;
}

void configureDenyState(uint32_t nonce, const uint8_t* token) {
  if (!token) return;
  g_nonce = nonce;
  std::memcpy(g_token, token, sizeof(g_token));
  g_configured = true;
}

bool loadDenyState(uint32_t nonce, const uint8_t* token) {
  configureDenyState(nonce, token);
  return loadDenyStateNow();
}

uint32_t denyFlags(uint32_t uid) {
  if (!g_state && g_configured) (void)loadDenyStateNow();
  if (!g_state || g_state_size < kDenyStateSize) return 0;
  const uint32_t app_id = uid % 100000U;
  for (int attempt = 0; attempt < 8; ++attempt) {
    const uint32_t version = __atomic_load_n(
        reinterpret_cast<const uint32_t*>(g_state + 4), __ATOMIC_ACQUIRE);
    if ((version & 1U) != 0) continue;
    const uint32_t magic = __atomic_load_n(
        reinterpret_cast<const uint32_t*>(g_state), __ATOMIC_RELAXED);
    const uint32_t policy = __atomic_load_n(
        reinterpret_cast<const uint32_t*>(g_state + 8), __ATOMIC_RELAXED);
    bool denied = false;
    if (app_id >= 10000U && app_id < 10000U + kDenyBitmapBits) {
      const uint32_t bit = app_id - 10000U;
      const uint8_t* byte = g_state + kDenyBitmapOffset + (bit >> 3);
      denied =
          ((__atomic_load_n(byte, __ATOMIC_RELAXED) >> (bit & 7U)) & 1U) != 0;
    }
    uint32_t granted_count = __atomic_load_n(
        reinterpret_cast<const uint32_t*>(g_state + kDenyGrantedCountOffset),
        __ATOMIC_RELAXED);
    if (granted_count > kDenyGrantedMax) granted_count = kDenyGrantedMax;
    bool granted = false;
    for (uint32_t i = 0; i < granted_count; ++i) {
      const uint32_t value = __atomic_load_n(
          reinterpret_cast<const uint32_t*>(g_state + kDenyGrantedUidsOffset +
                                            static_cast<size_t>(i) * 4),
          __ATOMIC_RELAXED);
      if (value == uid) {
        granted = true;
        break;
      }
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    const uint32_t finished = __atomic_load_n(
        reinterpret_cast<const uint32_t*>(g_state + 4), __ATOMIC_ACQUIRE);
    if (version == finished && (finished & 1U) == 0) {
      if (magic != kDenyStateMagic) return 0;
      return (policy << 1) | static_cast<uint32_t>(denied) |
             (granted ? (1U << 3) : 0U);
    }
  }
  return 0;
}

void releaseDenyState() {
  if (!g_state) return;
  munmap(const_cast<uint8_t*>(g_state), g_state_size);
  g_state = nullptr;
  g_state_size = 0;
}

}  // namespace znn::process
