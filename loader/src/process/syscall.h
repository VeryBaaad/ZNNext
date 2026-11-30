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
#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace znn::process::detail {

#ifndef MREMAP_MAYMOVE
#define MREMAP_MAYMOVE 1
#endif
#ifndef MREMAP_FIXED
#define MREMAP_FIXED 2
#endif

inline bool isSyscallError(long ret) {
  return static_cast<unsigned long>(ret) >= static_cast<unsigned long>(-4095L);
}

#if defined(__aarch64__)
inline long rawSyscall(long nr, long a0 = 0, long a1 = 0, long a2 = 0,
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
#elif defined(__x86_64__)
inline long rawSyscall(long nr, long a0 = 0, long a1 = 0, long a2 = 0,
                       long a3 = 0, long a4 = 0, long a5 = 0) {
  long ret = 0;
  register long r10 __asm__("r10") = a3;
  register long r8 __asm__("r8") = a4;
  register long r9 __asm__("r9") = a5;
  __asm__ volatile("syscall"
                   : "=a"(ret)
                   : "a"(nr), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8),
                     "r"(r9)
                   : "rcx", "r11", "memory", "cc");
  return ret;
}
#elif defined(__riscv) && __riscv_xlen == 64
inline long rawSyscall(long nr, long a0 = 0, long a1 = 0, long a2 = 0,
                       long a3 = 0, long a4 = 0, long a5 = 0) {
  register long a7 __asm__("a7") = nr;
  register long r0 __asm__("a0") = a0;
  register long r1 __asm__("a1") = a1;
  register long r2 __asm__("a2") = a2;
  register long r3 __asm__("a3") = a3;
  register long r4 __asm__("a4") = a4;
  register long r5 __asm__("a5") = a5;
  __asm__ volatile("ecall"
                   : "+r"(r0)
                   : "r"(a7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
                   : "memory");
  return r0;
}
#elif defined(__arm__)
inline long rawSyscall(long nr, long a0 = 0, long a1 = 0, long a2 = 0,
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
#elif defined(__i386__)
inline long rawSyscall5(long nr, long a0, long a1, long a2, long a3, long a4) {
  long ret = 0;
  __asm__ volatile(
      "xchgl %%ebx, %[arg0]\n\t"
      "int $0x80\n\t"
      "xchgl %%ebx, %[arg0]\n\t"
      : "=a"(ret), [arg0] "+r"(a0)
      : "a"(nr), "c"(a1), "d"(a2), "S"(a3), "D"(a4)
      : "memory", "cc");
  return ret;
}
#endif

inline int sysOpenAt(int dirfd, const char* path, int flags, mode_t mode = 0) {
  for (;;) {
#if defined(__aarch64__) || defined(__x86_64__) || \
    (defined(__riscv) && __riscv_xlen == 64) || defined(__arm__)
    const long rc = rawSyscall(__NR_openat, dirfd, reinterpret_cast<long>(path),
                               flags, static_cast<long>(mode));
    if (rc == -EINTR) continue;
    return isSyscallError(rc) ? -1 : static_cast<int>(rc);
#elif defined(__i386__)
    const long rc =
        rawSyscall5(__NR_openat, dirfd, reinterpret_cast<long>(path), flags,
                    static_cast<long>(mode), 0);
    if (rc == -EINTR) continue;
    return isSyscallError(rc) ? -1 : static_cast<int>(rc);
#else
    const int fd = openat(dirfd, path, flags, mode);
    if (fd < 0 && errno == EINTR) continue;
    return fd;
#endif
  }
}

inline int sysOpenRdWr(const char* path) {
  return sysOpenAt(AT_FDCWD, path, O_RDWR | O_CLOEXEC, 0);
}

inline void sysClose(int fd) {
  if (fd < 0) return;
#if defined(__aarch64__) || defined(__x86_64__) || \
    (defined(__riscv) && __riscv_xlen == 64) || defined(__arm__)
  (void)rawSyscall(__NR_close, fd);
#elif defined(__i386__)
  (void)rawSyscall5(__NR_close, fd, 0, 0, 0, 0);
#else
  (void)close(fd);
#endif
}

inline ssize_t sysPwrite64(int fd, const void* buf, size_t len,
                           uint64_t offset) {
#if defined(__aarch64__) || defined(__x86_64__) || \
    (defined(__riscv) && __riscv_xlen == 64)
  const long rc = rawSyscall(__NR_pwrite64, fd, reinterpret_cast<long>(buf),
                             static_cast<long>(len), static_cast<long>(offset));
  if (rc == -EINTR) return -EINTR;
  return isSyscallError(rc) ? -1 : static_cast<ssize_t>(rc);
#elif defined(__arm__)
  const long lo = static_cast<long>(static_cast<uint32_t>(offset));
  const long hi = static_cast<long>(static_cast<uint32_t>(offset >> 32));
  const long rc = rawSyscall(__NR_pwrite64, fd, reinterpret_cast<long>(buf),
                             static_cast<long>(len), 0, lo, hi);
  if (rc == -EINTR) return -EINTR;
  return isSyscallError(rc) ? -1 : static_cast<ssize_t>(rc);
#elif defined(__i386__)
  const long lo = static_cast<long>(static_cast<uint32_t>(offset));
  const long hi = static_cast<long>(static_cast<uint32_t>(offset >> 32));
  const long rc = rawSyscall5(__NR_pwrite64, fd, reinterpret_cast<long>(buf),
                              static_cast<long>(len), lo, hi);
  if (rc == -EINTR) return -EINTR;
  return isSyscallError(rc) ? -1 : static_cast<ssize_t>(rc);
#else
  for (;;) {
#if defined(__ANDROID__) || defined(_LARGEFILE64_SOURCE) || defined(_GNU_SOURCE)
    const ssize_t rc = pwrite64(fd, buf, len, static_cast<off64_t>(offset));
#else
    const ssize_t rc = pwrite(fd, buf, len, static_cast<off_t>(offset));
#endif
    if (rc < 0 && errno == EINTR) continue;
    return rc;
  }
#endif
}

inline bool sysPwriteFull(int fd, const void* buf, size_t len, uint64_t offset,
                          size_t* out_written = nullptr) {
  const auto* src = static_cast<const uint8_t*>(buf);
  size_t done = 0;
  while (done < len) {
    const ssize_t n = sysPwrite64(fd, src + done, len - done, offset + done);
    if (n == -EINTR) continue;
    if (n <= 0) {
      if (out_written) *out_written = done;
      return false;
    }
    done += static_cast<size_t>(n);
  }
  if (out_written) *out_written = done;
  return true;
}

inline int sysMprotect(void* addr, size_t len, int prot) {
#if defined(__aarch64__) || defined(__x86_64__) || \
    (defined(__riscv) && __riscv_xlen == 64) || defined(__arm__)
  const long rc = rawSyscall(__NR_mprotect, reinterpret_cast<long>(addr),
                             static_cast<long>(len), prot);
  return isSyscallError(rc) ? -1 : 0;
#elif defined(__i386__)
  const long rc = rawSyscall5(__NR_mprotect, reinterpret_cast<long>(addr),
                              static_cast<long>(len), prot, 0, 0);
  return isSyscallError(rc) ? -1 : 0;
#else
  return mprotect(addr, len, prot);
#endif
}

inline void* sysMmapAnon(size_t len, int prot) {
#if defined(__aarch64__) || defined(__x86_64__) || \
    (defined(__riscv) && __riscv_xlen == 64)
  const long rc = rawSyscall(__NR_mmap, 0, static_cast<long>(len), prot,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  return isSyscallError(rc) ? MAP_FAILED : reinterpret_cast<void*>(rc);
#elif defined(__arm__)
  const long rc = rawSyscall(__NR_mmap2, 0, static_cast<long>(len), prot,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  return isSyscallError(rc) ? MAP_FAILED : reinterpret_cast<void*>(rc);
#elif defined(__i386__)
  long ret = 0;
  long flags = MAP_PRIVATE | MAP_ANONYMOUS;
  long fd_arg = -1;
  __asm__ volatile(
      "pushl %%ebx\n\t"
      "pushl %%ebp\n\t"
      "xorl %%ebx, %%ebx\n\t"
      "xorl %%ebp, %%ebp\n\t"
      "int $0x80\n\t"
      "popl %%ebp\n\t"
      "popl %%ebx\n\t"
      : "=a"(ret)
      : "a"(static_cast<long>(__NR_mmap2)), "c"(static_cast<long>(len)),
        "d"(static_cast<long>(prot)), "S"(flags), "D"(fd_arg)
      : "memory", "cc");
  return isSyscallError(ret) ? MAP_FAILED : reinterpret_cast<void*>(ret);
#else
  return mmap(nullptr, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
#endif
}

inline void sysMunmap(void* addr, size_t len) {
  if (!addr || addr == MAP_FAILED || len == 0) return;
#if defined(__aarch64__) || defined(__x86_64__) || \
    (defined(__riscv) && __riscv_xlen == 64) || defined(__arm__)
  (void)rawSyscall(__NR_munmap, reinterpret_cast<long>(addr),
                   static_cast<long>(len));
#elif defined(__i386__)
  (void)rawSyscall5(__NR_munmap, reinterpret_cast<long>(addr),
                    static_cast<long>(len), 0, 0, 0);
#else
  (void)munmap(addr, len);
#endif
}

inline void* sysMremapFixed(void* old_addr, size_t len, void* new_addr) {
#if defined(__aarch64__) || defined(__x86_64__) || \
    (defined(__riscv) && __riscv_xlen == 64) || defined(__arm__)
  const long rc = rawSyscall(__NR_mremap, reinterpret_cast<long>(old_addr),
                             static_cast<long>(len), static_cast<long>(len),
                             MREMAP_MAYMOVE | MREMAP_FIXED,
                             reinterpret_cast<long>(new_addr));
  return isSyscallError(rc) ? MAP_FAILED : reinterpret_cast<void*>(rc);
#elif defined(__i386__)
  const long rc = rawSyscall5(__NR_mremap, reinterpret_cast<long>(old_addr),
                              static_cast<long>(len), static_cast<long>(len),
                              MREMAP_MAYMOVE | MREMAP_FIXED,
                              reinterpret_cast<long>(new_addr));
  return isSyscallError(rc) ? MAP_FAILED : reinterpret_cast<void*>(rc);
#else
  return mremap(old_addr, len, len, MREMAP_MAYMOVE | MREMAP_FIXED, new_addr);
#endif
}

inline void inlineByteCopy(void* dst, const void* src, size_t len) {
  constexpr size_t kAlign32 = alignof(std::atomic<uint32_t>) >= sizeof(uint32_t)
                                  ? alignof(std::atomic<uint32_t>)
                                  : sizeof(uint32_t);
  if (len == sizeof(uint32_t) &&
      (reinterpret_cast<uintptr_t>(dst) % kAlign32) == 0) {
    uint32_t v = 0;
    std::memcpy(&v, src, sizeof(v));
    reinterpret_cast<std::atomic<uint32_t>*>(dst)->store(
        v, std::memory_order_release);
    return;
  }
#if defined(__GCC_ATOMIC_LLONG_LOCK_FREE) && __GCC_ATOMIC_LLONG_LOCK_FREE == 2
  constexpr size_t kAlign64 = alignof(std::atomic<uint64_t>) >= sizeof(uint64_t)
                                  ? alignof(std::atomic<uint64_t>)
                                  : sizeof(uint64_t);
  if (len == sizeof(uint64_t) &&
      (reinterpret_cast<uintptr_t>(dst) % kAlign64) == 0) {
    uint64_t v = 0;
    std::memcpy(&v, src, sizeof(v));
    reinterpret_cast<std::atomic<uint64_t>*>(dst)->store(
        v, std::memory_order_release);
    return;
  }
#endif
  auto* d = static_cast<volatile uint8_t*>(dst);
  const auto* s = static_cast<const uint8_t*>(src);
  for (size_t i = 0; i < len; ++i) {
    d[i] = s[i];
  }
}

}  // namespace znn::process::detail
