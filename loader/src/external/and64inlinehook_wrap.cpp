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

// clang-format off
#include <android/log.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

namespace {
using ZnnA64MakeWritableFn = bool (*)(uintptr_t addr, size_t len, int orig_prot);

int g_znn_a64_patch_active = 0;
uintptr_t g_znn_a64_target = 0;
size_t g_znn_a64_len = 0;
size_t g_znn_a64_actual_len = 0;
int g_znn_a64_orig_prot = PROT_READ | PROT_EXEC;
ZnnA64MakeWritableFn g_znn_a64_make_writable = nullptr;
void* g_znn_a64_trampoline = nullptr;
size_t g_znn_a64_tramp_len = 0;
void** g_znn_a64_orig_out = nullptr;
}  // namespace

extern "C" void znn_a64_set_patch_context(bool active, uintptr_t target,
                                          size_t len, int orig_prot,
                                          ZnnA64MakeWritableFn make_writable,
                                          void* trampoline, size_t tramp_len,
                                          void** orig_out) {
  __atomic_store_n(&g_znn_a64_target, active ? target : 0, __ATOMIC_RELEASE);
  __atomic_store_n(&g_znn_a64_len, active ? len : 0, __ATOMIC_RELEASE);
  if (active) {
    __atomic_store_n(&g_znn_a64_actual_len, 0, __ATOMIC_RELEASE);
  }
  __atomic_store_n(&g_znn_a64_orig_prot,
                   active ? orig_prot : (PROT_READ | PROT_EXEC),
                   __ATOMIC_RELEASE);
  __atomic_store_n(&g_znn_a64_make_writable, active ? make_writable : nullptr,
                   __ATOMIC_RELEASE);
  __atomic_store_n(&g_znn_a64_trampoline, active ? trampoline : nullptr,
                   __ATOMIC_RELEASE);
  __atomic_store_n(&g_znn_a64_tramp_len, active ? tramp_len : 0,
                   __ATOMIC_RELEASE);
  __atomic_store_n(&g_znn_a64_orig_out, active ? orig_out : nullptr,
                   __ATOMIC_RELEASE);
  __atomic_store_n(&g_znn_a64_patch_active, active ? 1 : 0, __ATOMIC_RELEASE);
}

extern "C" size_t znn_a64_last_mprotect_len() {
  return __atomic_load_n(&g_znn_a64_actual_len, __ATOMIC_ACQUIRE);
}

static inline int znn_a64_mprotect(void* addr, size_t len, int prot) {
  if (__atomic_load_n(&g_znn_a64_patch_active, __ATOMIC_ACQUIRE) == 0) {
    return 0;
  }

  // A64HookFunctionV finishes __fix_instructions (including cache flush) on the
  // trampoline before calling __make_rwx(original, ...). Finalize trampoline RX
  // and publish *original before allowing the target page to become writable.
  void* tramp = __atomic_load_n(&g_znn_a64_trampoline, __ATOMIC_ACQUIRE);
  const size_t tramp_len =
      __atomic_load_n(&g_znn_a64_tramp_len, __ATOMIC_ACQUIRE);
  if (tramp != nullptr && tramp_len > 0) {
    __builtin___clear_cache(static_cast<char*>(tramp),
                            static_cast<char*>(tramp) + tramp_len);
    if (::mprotect(tramp, tramp_len, PROT_READ | PROT_EXEC) != 0) {
      return -1;
    }
    void** orig_out = __atomic_load_n(&g_znn_a64_orig_out, __ATOMIC_ACQUIRE);
    if (orig_out != nullptr) {
      __atomic_store_n(orig_out, tramp, __ATOMIC_RELEASE);
    }
  }

  const uintptr_t target = __atomic_load_n(&g_znn_a64_target, __ATOMIC_ACQUIRE);
  const size_t target_len = __atomic_load_n(&g_znn_a64_len, __ATOMIC_ACQUIRE);
  const int orig_prot = __atomic_load_n(&g_znn_a64_orig_prot, __ATOMIC_ACQUIRE);
  const ZnnA64MakeWritableFn make_writable =
      __atomic_load_n(&g_znn_a64_make_writable, __ATOMIC_ACQUIRE);
  if (target != 0 && target_len > 0 && make_writable != nullptr) {
    const size_t effective_len = target_len >= 4 ? target_len : 4;
    if (make_writable(target, effective_len, orig_prot)) {
      const size_t prev =
          __atomic_load_n(&g_znn_a64_actual_len, __ATOMIC_ACQUIRE);
      if (effective_len > prev) {
        __atomic_store_n(&g_znn_a64_actual_len, effective_len,
                         __ATOMIC_RELEASE);
      }
      return 0;
    }
    return -1;
  }
  return ::mprotect(addr, len, prot);
}

#define mprotect znn_a64_mprotect
#include "and64inlinehook/And64InlineHook.cpp"
#undef mprotect
// clang-format on
