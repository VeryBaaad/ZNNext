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

#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>

namespace znn::hook::backend::yuki_patch {

constexpr size_t kMaxPatchSize = 64;
constexpr size_t kMaxSpanBytes = 24;

#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif

struct PendingPatchContext {
  bool active = false;
  uintptr_t page_size = 0;
  uintptr_t page0 = 0;
  int prot0 = 0;
  uintptr_t page1 = 0;
  int prot1 = 0;
  bool touched_page0 = false;
  bool touched_page1 = false;
  bool used_mprotect = false;
  size_t max_written_end = 0;
};

inline PendingPatchContext g_patch_ctx{};

inline bool rawSyscallErr(long rc) {
  return static_cast<unsigned long>(rc) >= static_cast<unsigned long>(-4095L);
}

#if defined(__aarch64__)
inline long yzRawSyscall(long nr, long a0 = 0, long a1 = 0, long a2 = 0,
                         long a3 = 0, long a4 = 0, long a5 = 0) {
  register long x8 __asm__("x8") = nr;
  register long x0 __asm__("x0") = a0;
  register long x1 __asm__("x1") = a1;
  register long x2 __asm__("x2") = a2;
  register long x3 __asm__("x3") = a3;
  register long x4 __asm__("x4") = a4;
  register long x5 __asm__("x5") = a5;
  __asm__ volatile("svc #0"
                   : "+r"(x0)
                   : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                   : "memory", "cc");
  return x0;
}
#elif defined(__arm__)
inline long yzRawSyscall(long nr, long a0 = 0, long a1 = 0, long a2 = 0,
                         long a3 = 0, long a4 = 0, long a5 = 0) {
  register long r0 __asm__("r0") = a0;
  register long r1 __asm__("r1") = a1;
  register long r2 __asm__("r2") = a2;
  register long r3 __asm__("r3") = a3;
  register long r4 __asm__("r4") = a4;
  register long r5 __asm__("r5") = a5;
  register long ip __asm__("ip");
  __asm__ volatile(
      "mov r12, r7\n\t"
      "mov r7, %[nr_reg]\n\t"
      "svc #0\n\t"
      "mov r7, r12\n\t"
      : "+r"(r0), "=&r"(ip)
      : [nr_reg] "r"(nr), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
      : "memory", "cc");
  return r0;
}
#endif

inline void signalSafeClearCache(uintptr_t addr, size_t size) {
#if defined(__arm__)
  constexpr long kArmNrCacheflush = 0x0f0002L;
  (void)yzRawSyscall(kArmNrCacheflush, static_cast<long>(addr),
                     static_cast<long>(addr + size), 0);
#else
  __builtin___clear_cache(reinterpret_cast<char*>(addr),
                          reinterpret_cast<char*>(addr) + size);
#endif
}

inline bool signalSafeMemEq(const void* a, const void* b, size_t len) {
  const auto* pa = static_cast<const volatile uint8_t*>(a);
  const auto* pb = static_cast<const volatile uint8_t*>(b);
  uint8_t diff = 0;
  for (size_t i = 0; i < len; ++i) {
    diff |= static_cast<uint8_t>(pa[i] ^ pb[i]);
  }
  return diff == 0;
}

inline void signalSafeMemCopy(void* dst, const void* src, size_t len) {
  auto* pd = static_cast<volatile uint8_t*>(dst);
  const auto* ps = static_cast<const uint8_t*>(src);
  for (size_t i = 0; i < len; ++i) {
    pd[i] = ps[i];
  }
}

inline int signalSafeMprotect(void* addr, size_t len, int prot) {
#if defined(__aarch64__) || defined(__arm__)
  const long rc = yzRawSyscall(__NR_mprotect, reinterpret_cast<long>(addr),
                               static_cast<long>(len), prot);
  return rawSyscallErr(rc) ? -1 : 0;
#else
  return mprotect(addr, len, prot);
#endif
}

inline int lookupPageProtSignalSafe(uintptr_t page) {
  if (!g_patch_ctx.active) return -1;
  if (page == g_patch_ctx.page0) return g_patch_ctx.prot0;
  if (g_patch_ctx.page1 != 0 && page == g_patch_ctx.page1) {
    return g_patch_ctx.prot1;
  }
  return -1;
}

inline void recordTouchedSignalSafe(uintptr_t page, uintptr_t addr,
                                    size_t size) {
  if (page == g_patch_ctx.page0) {
    g_patch_ctx.touched_page0 = true;
  } else if (g_patch_ctx.page1 != 0 && page == g_patch_ctx.page1) {
    g_patch_ctx.touched_page1 = true;
  }
  if (addr >= g_patch_ctx.page0) {
    const size_t rel_end =
        static_cast<size_t>((addr - g_patch_ctx.page0) + size);
    if (rel_end > g_patch_ctx.max_written_end) {
      g_patch_ctx.max_written_end = rel_end;
    }
  }
}

inline uint8_t patchViaMprotectSignalSafe(uintptr_t addr,
                                          const void* replacement, size_t size,
                                          bool partial_already) {
  const uintptr_t ps = g_patch_ctx.page_size;
  if (ps == 0 || (ps & (ps - 1)) != 0) return partial_already ? 2 : 0;
  const uintptr_t page = addr & ~(ps - 1);
  if (((addr + size - 1) & ~(ps - 1)) != page) return partial_already ? 2 : 0;

  const int orig_prot = lookupPageProtSignalSafe(page);
  if (orig_prot < 0 || (orig_prot & PROT_EXEC) == 0) {
    return partial_already ? 2 : 0;
  }

  const int rw_prot =
      (orig_prot & ~PROT_BTI) | PROT_READ | PROT_WRITE | PROT_EXEC;
  if (signalSafeMprotect(reinterpret_cast<void*>(page), static_cast<size_t>(ps),
                         rw_prot) != 0) {
    return partial_already ? 2 : 0;
  }
  g_patch_ctx.used_mprotect = true;

  if (size == 8 && (addr & 7u) == 0) {
    uint64_t word = 0;
    signalSafeMemCopy(&word, replacement, sizeof(word));
    __atomic_store_n(reinterpret_cast<uint64_t*>(addr), word, __ATOMIC_RELEASE);
  } else if (size == 4 && (addr & 3u) == 0) {
    uint32_t word = 0;
    signalSafeMemCopy(&word, replacement, sizeof(word));
    __atomic_store_n(reinterpret_cast<uint32_t*>(addr), word, __ATOMIC_RELEASE);
  } else {
    signalSafeMemCopy(reinterpret_cast<void*>(addr), replacement, size);
  }

  signalSafeClearCache(addr, size);

  const int rx_prot = (orig_prot & ~PROT_BTI) | PROT_READ | PROT_EXEC;
  (void)signalSafeMprotect(reinterpret_cast<void*>(page),
                           static_cast<size_t>(ps), rx_prot);
  recordTouchedSignalSafe(page, addr, size);

  return signalSafeMemEq(reinterpret_cast<const void*>(addr), replacement, size)
             ? 1
             : 2;
}

inline uint8_t patchTextCheckedSignalSafe(uintptr_t addr, const void* expected,
                                          const void* replacement,
                                          unsigned int len) {
  const size_t size = len;
  if (addr == 0 || !expected || !replacement || size == 0 ||
      size > kMaxPatchSize || addr > UINTPTR_MAX - size ||
      !g_patch_ctx.active) {
    return 0;
  }
  const uintptr_t ps = g_patch_ctx.page_size;
  if (ps == 0 || (ps & (ps - 1)) != 0) return 0;
  const uintptr_t page = addr & ~(ps - 1);
  if (((addr + size - 1) & ~(ps - 1)) != page) return 0;
  if (lookupPageProtSignalSafe(page) < 0) return 0;

  if (!signalSafeMemEq(reinterpret_cast<const void*>(addr), expected, size)) {
    return 0;
  }

  static constexpr char kProcSelfMem[] = "/proc/self/mem";
  int fd = -1;
#if defined(__aarch64__) || defined(__arm__)
  for (;;) {
    const long open_rc = yzRawSyscall(__NR_openat, AT_FDCWD,
                                      reinterpret_cast<long>(kProcSelfMem),
                                      O_RDWR | O_CLOEXEC, 0);
    if (open_rc == -EINTR) continue;
    if (!rawSyscallErr(open_rc)) fd = static_cast<int>(open_rc);
    break;
  }
#else
  do {
    fd = open(kProcSelfMem, O_RDWR | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
#endif

  if (fd >= 0) {
    const auto* bytes = static_cast<const uint8_t*>(replacement);
    size_t written = 0;
    while (written < size) {
#if defined(__aarch64__)
      const long step = yzRawSyscall(
          __NR_pwrite64, fd, reinterpret_cast<long>(bytes + written),
          static_cast<long>(size - written), static_cast<long>(addr + written));
      if (step == -EINTR) continue;
      if (rawSyscallErr(step) || step <= 0) {
        (void)yzRawSyscall(__NR_close, fd);
        return patchViaMprotectSignalSafe(addr, replacement, size, written > 0);
      }
      written += static_cast<size_t>(step);
#elif defined(__arm__)
      const uint64_t off64 = static_cast<uint64_t>(addr + written);
      const long step = yzRawSyscall(
          __NR_pwrite64, fd, reinterpret_cast<long>(bytes + written),
          static_cast<long>(size - written), 0,
          static_cast<long>(static_cast<uint32_t>(off64)),
          static_cast<long>(static_cast<uint32_t>(off64 >> 32)));
      if (step == -EINTR) continue;
      if (rawSyscallErr(step) || step <= 0) {
        (void)yzRawSyscall(__NR_close, fd);
        return patchViaMprotectSignalSafe(addr, replacement, size, written > 0);
      }
      written += static_cast<size_t>(step);
#else
      const ssize_t step = pwrite(fd, bytes + written, size - written,
                                  static_cast<off_t>(addr + written));
      if (step < 0 && errno == EINTR) continue;
      if (step <= 0) {
        close(fd);
        return patchViaMprotectSignalSafe(addr, replacement, size, written > 0);
      }
      written += static_cast<size_t>(step);
#endif
    }
#if defined(__aarch64__) || defined(__arm__)
    (void)yzRawSyscall(__NR_close, fd);
#else
    close(fd);
#endif
    recordTouchedSignalSafe(page, addr, size);
    signalSafeClearCache(addr, size);
    return signalSafeMemEq(reinterpret_cast<const void*>(addr), replacement,
                           size)
               ? 1
               : 2;
  }

  return patchViaMprotectSignalSafe(addr, replacement, size, false);
}

}  // namespace znn::hook::backend::yuki_patch
