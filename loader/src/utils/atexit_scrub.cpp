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

#include "utils/atexit_scrub.h"

#include <pthread.h>
#include <sched.h>
#include <sys/auxv.h>
#include <sys/mman.h>

#include <cstdint>
#include <cstring>

#include "utils/elf_util.h"

namespace znn::atexit_scrub {
namespace {

struct AtexitEntry {
  void (*fn)(void*);
  void* arg;
  void* dso;
};

struct AtexitState {
  AtexitEntry* entries;
  size_t size;
  size_t extracted;
  size_t capacity;
  uint64_t total_appends;
};

constexpr size_t kMaxEntries = 1u << 20;
constexpr int kLockAttempts = 8;

size_t pageSize() {
  static const size_t size = [] {
    const unsigned long page = getauxval(AT_PAGESZ);
    if (page > 0 && (page & (page - 1)) == 0) return static_cast<size_t>(page);
    return static_cast<size_t>(4096);
  }();
  return size;
}

bool setProtection(void* address, size_t bytes, int protection) {
  if (bytes == 0) return true;
  return mprotect(address, bytes, protection) == 0;
}

size_t roundUpPages(size_t bytes) {
  const size_t ps = pageSize();
  return (bytes + ps - 1) & ~(ps - 1);
}

bool validState(const AtexitState* state) {
  if (!state || !state->entries) return false;
  if (state->size > kMaxEntries || state->capacity > kMaxEntries) return false;
  if (state->capacity < state->size || state->extracted > state->size)
    return false;
  if (state->total_appends < state->size) return false;
  return reinterpret_cast<uintptr_t>(state->entries) % pageSize() == 0;
}

bool scrubLocked(AtexitState* state) {
  if (!validState(state)) return false;

  if (state->extracted == 0) {
    state->total_appends = state->size;
    return true;
  }

  const size_t old_size = state->size;
  if (old_size == 0) {
    state->extracted = 0;
    state->total_appends = 0;
    return true;
  }

  const size_t protected_bytes = roundUpPages(old_size * sizeof(AtexitEntry));
  if (!setProtection(state->entries, protected_bytes, PROT_READ | PROT_WRITE)) {
    return false;
  }

  AtexitEntry* entries = state->entries;
  size_t write_index = 0;
  for (size_t i = 0; i < old_size; ++i) {
    const AtexitEntry entry = entries[i];
    entries[i] = {};
    if (entry.fn) entries[write_index++] = entry;
  }

  state->size = write_index;
  state->extracted = 0;
  state->total_appends = write_index;

  (void)setProtection(state->entries, protected_bytes, PROT_READ);
  return true;
}

uintptr_t findLock(const ElfImage& libc) {
  if (const SymbolInfo* symbol = libc.lookup("_ZL13g_atexit_lock", false)) {
    return symbol->addr;
  }
  if (const SymbolInfo* symbol = libc.lookup("_ZL13g_atexit_lock", true)) {
    return symbol->addr;
  }
  return 0;
}

}  // namespace

bool scrubFingerprint() {
  ElfImage libc("libc.so");
  if (!libc.valid()) return false;

  uintptr_t state_address = 0;
  if (const SymbolInfo* symbol = libc.lookup("_ZL7g_array.0", false)) {
    state_address = symbol->addr;
  } else if (const SymbolInfo* symbol = libc.lookup("_ZL7g_array", false)) {
    state_address = symbol->addr;
  }
  if (!state_address) return false;

  const uintptr_t lock_address = findLock(libc);
  if (!lock_address) return false;
  auto* lock = reinterpret_cast<pthread_mutex_t*>(lock_address);

  bool locked = false;
  for (int attempt = 0; attempt < kLockAttempts && !locked; ++attempt) {
    if (pthread_mutex_trylock(lock) == 0) {
      locked = true;
    } else {
      sched_yield();
    }
  }
  if (!locked) return false;

  const bool result =
      scrubLocked(reinterpret_cast<AtexitState*>(state_address));
  pthread_mutex_unlock(lock);
  return result;
}

}  // namespace znn::atexit_scrub
