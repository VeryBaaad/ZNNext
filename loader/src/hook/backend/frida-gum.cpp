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

#include <config.h>
#include <dlfcn.h>
#include <gum/gum.h>
#include <gum/guminterceptor.h>
#include <pthread.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <vector>

#include "hook/backend.h"
#include "log.h"
#include "process/self.h"

namespace znn::hook::backend {
namespace {

constexpr size_t kPatchSpanBytes = 32;
#if defined(__aarch64__)
constexpr size_t kMaxBtiSpanBytes = kPatchSpanBytes + 4;
#else
constexpr size_t kMaxBtiSpanBytes = kPatchSpanBytes;
#endif

struct HookEntry {
  void* gum_target = nullptr;
  uintptr_t actual_addr = 0;
  int orig_prot = 0;
  size_t patched_len = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  uint8_t pre_bytes[kPatchSpanBytes] = {};
};

struct LockedPageRange {
  uintptr_t begin = 0;
  uintptr_t end = 0;
  pid_t owner_tid = 0;
};

std::once_flag g_init_once;
GumInterceptor* g_interceptor = nullptr;
pthread_rwlock_t g_op_rwlock = PTHREAD_RWLOCK_INITIALIZER;
std::mutex g_mutex;
std::condition_variable g_page_cv;
std::map<uintptr_t, HookEntry> g_hooked;
std::set<uintptr_t> g_in_flight;
std::set<uintptr_t> g_unmapped_retired;
std::vector<LockedPageRange> g_in_flight_pages;
bool g_fork_child_dirty = false;
uint64_t g_fork_epoch = 0;
thread_local uint32_t t_op_rdlock_depth = 0;
thread_local bool t_atfork_skipped_wrlock = false;

void cleanPostForkStateLocked() {
  if (g_fork_child_dirty) {
    g_in_flight.clear();
    g_in_flight_pages.clear();
    g_fork_child_dirty = false;
  }
}

struct OpReadLock {
  uint64_t epoch;
  OpReadLock() : epoch(__atomic_load_n(&g_fork_epoch, __ATOMIC_RELAXED)) {
    if (t_op_rdlock_depth++ == 0) {
      pthread_rwlock_rdlock(&g_op_rwlock);
    }
  }
  ~OpReadLock() {
    if (__atomic_load_n(&g_fork_epoch, __ATOMIC_RELAXED) != epoch) {
      return;
    }
    if (t_op_rdlock_depth > 0 && --t_op_rdlock_depth == 0) {
      pthread_rwlock_unlock(&g_op_rwlock);
    }
  }
};

void fridaAtforkPrepare() {
  t_atfork_skipped_wrlock = (t_op_rdlock_depth > 0);
  if (!t_atfork_skipped_wrlock) {
    pthread_rwlock_wrlock(&g_op_rwlock);
  }
  g_mutex.lock();
}

void fridaAtforkParent() {
  g_mutex.unlock();
  if (!t_atfork_skipped_wrlock) {
    pthread_rwlock_unlock(&g_op_rwlock);
  }
  t_atfork_skipped_wrlock = false;
}

void fridaAtforkChild() {
  g_fork_child_dirty = true;
  g_mutex.unlock();
  __atomic_add_fetch(&g_fork_epoch, 1, __ATOMIC_RELAXED);
  t_op_rdlock_depth = 0;
  pthread_rwlock_init(&g_op_rwlock, nullptr);
  t_atfork_skipped_wrlock = false;
}

bool pageRangesOverlap(uintptr_t a_begin, uintptr_t a_end, uintptr_t b_begin,
                       uintptr_t b_end) {
  return a_begin < b_end && b_begin < a_end;
}

class PageRangeLock {
 public:
  PageRangeLock(uintptr_t addr, size_t span) {
    uintptr_t begin = 0;
    size_t len = 0;
    if (process::computePageRange(addr, span, &begin, &len)) {
      begin_ = begin;
      end_ = begin + len;
      owner_tid_ = gettid();
      std::unique_lock<std::mutex> lk(g_mutex);
      cleanPostForkStateLocked();
      for (;;) {
        bool blocked = false;
        for (const auto& r : g_in_flight_pages) {
          if (!pageRangesOverlap(begin_, end_, r.begin, r.end)) continue;
          if (r.owner_tid == owner_tid_) {
            reentrant_conflict_ = true;
            return;
          }
          blocked = true;
          break;
        }
        if (!blocked) break;
        g_page_cv.wait(lk);
      }
      g_in_flight_pages.push_back(LockedPageRange{begin_, end_, owner_tid_});
      locked_ = true;
    }
  }
  bool acquired() const { return !reentrant_conflict_; }
  ~PageRangeLock() {
    if (!locked_) return;
    std::lock_guard<std::mutex> lk(g_mutex);
    cleanPostForkStateLocked();
    for (auto it = g_in_flight_pages.begin(); it != g_in_flight_pages.end();
         ++it) {
      if (it->begin == begin_ && it->end == end_ &&
          it->owner_tid == owner_tid_) {
        g_in_flight_pages.erase(it);
        break;
      }
    }
    g_page_cv.notify_all();
  }

 private:
  uintptr_t begin_ = 0;
  uintptr_t end_ = 0;
  pid_t owner_tid_ = 0;
  bool locked_ = false;
  bool reentrant_conflict_ = false;
};

uintptr_t canonicalAddr(uintptr_t addr) {
#if defined(__arm__)
  addr &= ~static_cast<uintptr_t>(1);
#endif
  return addr;
}

uintptr_t canonicalAddr(void* target) {
  return canonicalAddr(reinterpret_cast<uintptr_t>(target));
}

bool captureCodeIdentityInMaps(const std::vector<process::MapEntry>& maps,
                               uintptr_t code_addr, dev_t* out_dev,
                               uint64_t* out_inode, uint64_t* out_offset,
                               bool* out_exec = nullptr) {
  for (const auto& m : maps) {
    if (code_addr >= m.start && code_addr < m.end) {
      *out_dev = m.dev;
      *out_inode = m.inode;
      *out_offset = m.offset + (code_addr - m.start);
      if (out_exec) *out_exec = (m.perms & PROT_EXEC) != 0;
      return true;
    }
  }
  return false;
}

bool captureCodeIdentity(uintptr_t code_addr, dev_t* out_dev,
                         uint64_t* out_inode, uint64_t* out_offset) {
  const auto maps = process::parseMaps("self");
  return captureCodeIdentityInMaps(maps, code_addr, out_dev, out_inode,
                                   out_offset);
}

bool isEntryStillLiveInMaps(const std::vector<process::MapEntry>& maps,
                            const HookEntry& entry) {
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  bool exec = false;
  return captureCodeIdentityInMaps(maps, entry.actual_addr, &dev, &inode,
                                   &map_offset, &exec) &&
         exec && dev == entry.dev && inode == entry.inode &&
         map_offset == entry.map_offset;
}

bool isEntryStillLive(const HookEntry& entry) {
  const auto maps = process::parseMaps("self");
  return isEntryStillLiveInMaps(maps, entry);
}

uintptr_t resolveUnconditionalRedirect(uintptr_t raw_addr) {
  uintptr_t cur = raw_addr;
  std::set<uintptr_t> visited;
  for (int depth = 0; depth < 32; ++depth) {
    const uintptr_t code_cur = canonicalAddr(cur);
    if (!visited.insert(code_cur).second) break;
    int prot = 0;
    bool exec = false;
    if (!process::findMemoryProtection(code_cur, 16, &prot, &exec) || !exec) {
      break;
    }
    uintptr_t next = 0;
#if defined(__aarch64__)
    if ((code_cur & 3u) != 0) break;
    uintptr_t scan_cur = code_cur;
    uint32_t insn0 = 0;
    memcpy(&insn0, reinterpret_cast<const void*>(scan_cur), sizeof(insn0));
    // Skip leading BTI c (0xd503245f) or BTI jc (0xd50324df).
    if (insn0 == 0xd503245fu || insn0 == 0xd50324dfu) {
      scan_cur += 4;
      if (!process::findMemoryProtection(scan_cur, 12, &prot, &exec) || !exec) {
        break;
      }
      memcpy(&insn0, reinterpret_cast<const void*>(scan_cur), sizeof(insn0));
    }
    if ((insn0 & 0xfc000000u) == 0x14000000u) {
      int32_t imm26 = static_cast<int32_t>(insn0 << 6) >> 4;
      next = static_cast<uintptr_t>(static_cast<intptr_t>(scan_cur) + imm26);
    } else if ((insn0 == 0x58000050u || insn0 == 0x58000051u)) {
      uint32_t insn1 = 0;
      memcpy(&insn1, reinterpret_cast<const void*>(scan_cur + 4),
             sizeof(insn1));
      if ((insn0 == 0x58000050u && insn1 == 0xd61f0200u) ||
          (insn0 == 0x58000051u && insn1 == 0xd61f0220u)) {
        memcpy(&next, reinterpret_cast<const void*>(scan_cur + 8),
               sizeof(next));
      }
    } else if ((insn0 & 0x9f000000u) == 0x90000000u) {
      // Follow static ADRP Xd, #page; ADD Xd, Xd, #imm; BR Xd veneers only.
      // Never follow GOT-indirect ADRP + LDR + BR PLT stubs, which may point
      // to the dynamic linker's shared lazy-resolution trampoline.
      const uint32_t reg = insn0 & 0x1fu;
      if (reg != 31u) {
        const uint64_t immlo = (insn0 >> 29) & 0x3u;
        const uint64_t immhi = (insn0 >> 5) & 0x7ffffu;
        int64_t page_off = static_cast<int64_t>((immhi << 2) | immlo);
        page_off = (page_off << 43) >> 31;
        const uintptr_t page_base = static_cast<uintptr_t>(
            static_cast<int64_t>(scan_cur & ~uintptr_t{0xfff}) + page_off);
        uint32_t insn1 = 0;
        uint32_t insn2 = 0;
        memcpy(&insn1, reinterpret_cast<const void*>(scan_cur + 4),
               sizeof(insn1));
        memcpy(&insn2, reinterpret_cast<const void*>(scan_cur + 8),
               sizeof(insn2));
        if ((insn2 & 0xfffffc1fu) == 0xd61f0000u &&
            ((insn2 >> 5) & 0x1fu) == reg &&
            (insn1 & 0xffc00000u) == 0x91000000u && (insn1 & 0x1fu) == reg &&
            ((insn1 >> 5) & 0x1fu) == reg) {
          next = page_base + static_cast<uintptr_t>((insn1 >> 10) & 0xfffu);
        }
      }
    }
#elif defined(__arm__)
    const bool is_thumb = (cur & 1u) != 0;
    if (!is_thumb) {
      if ((code_cur & 3u) != 0) break;
      uint32_t insn0 = 0;
      memcpy(&insn0, reinterpret_cast<const void*>(code_cur), sizeof(insn0));
      if ((insn0 & 0xff000000u) == 0xea000000u) {
        int32_t imm24 = static_cast<int32_t>(insn0 << 8) >> 6;
        next =
            static_cast<uintptr_t>(static_cast<intptr_t>(code_cur + 8) + imm24);
      } else if (insn0 == 0xe51ff004u) {
        // ldr pc, [pc, #-4] -> literal at code_cur + 4 (preserve Thumb bit 0).
        memcpy(&next, reinterpret_cast<const void*>(code_cur + 4),
               sizeof(next));
      }
    } else {
      if ((code_cur & 1u) != 0) break;
      uint16_t h0 = 0;
      memcpy(&h0, reinterpret_cast<const void*>(code_cur), sizeof(h0));
      if ((h0 & 0xf800u) == 0xe000u) {
        int32_t imm11 =
            static_cast<int32_t>(static_cast<uint32_t>(h0) << 21) >> 20;
        next = static_cast<uintptr_t>(static_cast<intptr_t>(code_cur + 4) +
                                      imm11) |
               1u;
      } else if ((h0 & 0xf800u) == 0xf000u) {
        uint16_t h1 = 0;
        memcpy(&h1, reinterpret_cast<const void*>(code_cur + 2), sizeof(h1));
        if ((h1 & 0xd000u) == 0x9000u) {
          const uint32_t s = (h0 >> 10) & 1u;
          const uint32_t imm10 = h0 & 0x3ffu;
          const uint32_t j1 = (h1 >> 13) & 1u;
          const uint32_t j2 = (h1 >> 11) & 1u;
          const uint32_t i1 = (~(j1 ^ s)) & 1u;
          const uint32_t i2 = (~(j2 ^ s)) & 1u;
          const uint32_t raw = (s << 24) | (i1 << 23) | (i2 << 22) |
                               (imm10 << 12) | ((h1 & 0x7ffu) << 1);
          const int32_t disp = static_cast<int32_t>(raw << 7) >> 7;
          next = static_cast<uintptr_t>(static_cast<intptr_t>(code_cur + 4) +
                                        disp) |
                 1u;
        }
      } else if (h0 == 0xf8dfu && (code_cur & 3u) == 0) {
        uint16_t h1 = 0;
        memcpy(&h1, reinterpret_cast<const void*>(code_cur + 2), sizeof(h1));
        if (h1 == 0xf000u) {
          memcpy(&next, reinterpret_cast<const void*>(code_cur + 4),
                 sizeof(next));
        }
      }
    }
#elif defined(__x86_64__) || defined(__i386__)
    uintptr_t scan_cur = code_cur;
    const auto* b = reinterpret_cast<const uint8_t*>(scan_cur);
    if (b[0] == 0xf3 && b[1] == 0x0f && b[2] == 0x1e &&
        (b[3] == 0xfa || b[3] == 0xfb)) {
      scan_cur += 4;
      if (!process::findMemoryProtection(scan_cur, 8, &prot, &exec) || !exec) {
        break;
      }
      b = reinterpret_cast<const uint8_t*>(scan_cur);
    }
    if (b[0] == 0xe9) {
      int32_t rel = 0;
      memcpy(&rel, b + 1, sizeof(rel));
      next = static_cast<uintptr_t>(static_cast<intptr_t>(scan_cur + 5) + rel);
    } else if (b[0] == 0xeb) {
      const int8_t rel8 = static_cast<int8_t>(b[1]);
      next = static_cast<uintptr_t>(static_cast<intptr_t>(scan_cur + 2) + rel8);
    }
#endif
    if (next == 0 || canonicalAddr(next) == code_cur) break;
    cur = next;
  }
  return cur;
}

bool isGotIndirectStub(uintptr_t raw_addr) {
  const uintptr_t code_cur = canonicalAddr(raw_addr);
  int prot = 0;
  bool exec = false;
  if (!process::findMemoryProtection(code_cur, 16, &prot, &exec) || !exec) {
    return false;
  }
#if defined(__aarch64__)
  if ((code_cur & 3u) != 0) return false;
  uint32_t insn[5]{};
  const size_t exec_span = process::queryExecutableSpan(code_cur, sizeof(insn));
  if (exec_span < 12) return false;
  const size_t avail_words = exec_span / sizeof(uint32_t);
  memcpy(insn, reinterpret_cast<const void*>(code_cur),
         avail_words * sizeof(uint32_t));
  size_t idx = 0;
  // Optional leading BTI c (0xd503245f) or BTI jc (0xd50324df).
  if (idx < avail_words &&
      (insn[idx] == 0xd503245fu || insn[idx] == 0xd50324dfu)) {
    ++idx;
  }
  if (idx + 2 < avail_words && (insn[idx] & 0x9f000000u) == 0x90000000u) {
    const uint32_t r1 = insn[idx] & 0x1fu;
    const uint32_t ldr = insn[idx + 1];
    if (r1 != 31u && (ldr & 0xffc00000u) == 0xf9400000u &&
        ((ldr >> 5) & 0x1fu) == r1) {
      const uint32_t r2 = ldr & 0x1fu;
      if (r2 != 31u) {
        size_t br_idx = idx + 2;
        // Standard 4-insn ELF PLT stub has ADD xR1, xR1, #imm before BR xR2.
        if (br_idx + 1 < avail_words &&
            (insn[br_idx] & 0xff800000u) == 0x91000000u &&
            (insn[br_idx] & 0x1fu) == r1 &&
            ((insn[br_idx] >> 5) & 0x1fu) == r1) {
          ++br_idx;
        }
        if (br_idx < avail_words &&
            (insn[br_idx] & 0xfffffc1fu) == 0xd61f0000u &&
            ((insn[br_idx] >> 5) & 0x1fu) == r2) {
          return true;
        }
      }
    }
  }
#elif defined(__arm__)
  if ((raw_addr & 1u) == 0 && (code_cur & 3u) == 0) {
    uint32_t insn[3]{};
    if (process::queryExecutableSpan(code_cur, sizeof(insn)) >= sizeof(insn)) {
      memcpy(insn, reinterpret_cast<const void*>(code_cur), sizeof(insn));
      // Standard ARM32 PLT stub: add ip, pc, #...; add ip, ip, #...; ldr pc,
      // [ip, #...]!
      if ((insn[0] & 0xFFFFF000u) == 0xE28FC000u &&
          (insn[1] & 0xFFFFF000u) == 0xE28CC000u &&
          (insn[2] & 0xFFFFF000u) == 0xE5BCF000u) {
        return true;
      }
      // 2-insn ARM32 PLT stub: add ip, pc, #...; ldr pc, [ip, #...]!
      if ((insn[0] & 0xFFFFF000u) == 0xE28FC000u &&
          (insn[1] & 0xFFFFF000u) == 0xE5BCF000u) {
        return true;
      }
    }
  }
#elif defined(__x86_64__) || defined(__i386__)
  const auto* b = reinterpret_cast<const uint8_t*>(code_cur);
  size_t off = 0;
  // Skip optional ENDBR64 (F3 0F 1E FA) or ENDBR32 (F3 0F 1E FB).
  if (b[0] == 0xf3 && b[1] == 0x0f && b[2] == 0x1e &&
      (b[3] == 0xfa || b[3] == 0xfb)) {
    off = 4;
  }
  if (b[off] == 0xff && b[off + 1] == 0x25) return true;
#endif
  return false;
}

const char* replaceResultName(GumReplaceReturn result) {
  switch (result) {
    case GUM_REPLACE_OK:
      return "ok";
    case GUM_REPLACE_INVALID_INSTRUCTION:
      return "invalid instruction";
    case GUM_REPLACE_WRONG_SIGNATURE:
      return "wrong signature";
    case GUM_REPLACE_ALREADY_REPLACED:
      return "already replaced";
    case GUM_REPLACE_POLICY_VIOLATION:
      return "policy violation";
    case GUM_REPLACE_WRONG_TYPE:
      return "wrong type";
  }
  return "unknown error";
}

struct GumPatchContext {
  uintptr_t active_entry = 0;
  int active_orig_prot = 0;
  bool reverting = false;
  uintptr_t external_addr = 0;
  uintptr_t external_end = 0;
  int external_orig_prot = 0;
  uint8_t external_pre_bytes[kPatchSpanBytes] = {};
  size_t external_pre_len = 0;
};

thread_local GumPatchContext t_gum_ctx;

struct GumPatchScope {
  GumPatchContext prev;
  GumPatchScope(uintptr_t entry, int orig_prot, bool reverting)
      : prev(t_gum_ctx) {
    t_gum_ctx = GumPatchContext{};
    t_gum_ctx.active_entry = entry;
    t_gum_ctx.active_orig_prot = orig_prot;
    t_gum_ctx.reverting = reverting;
  }
  ~GumPatchScope() { t_gum_ctx = prev; }
};

bool canPatchCodePages(uintptr_t code_addr, size_t span, int orig_prot,
                       const uint8_t* existing_bytes) {
  {
    process::CodePageWriteGuard probe_guard(code_addr, span, orig_prot, true,
                                            true);
    if (probe_guard.writable()) {
      (void)probe_guard.finish(true);
      return true;
    }
  }
  return process::writeCodeBytes(code_addr, existing_bytes, span, orig_prot,
                                 true);
}

gboolean znnGumPatchCode(gpointer address, gconstpointer data, gsize size,
                         gpointer) {
  if (!address || !data || size == 0) return FALSE;
  const uintptr_t sub_addr = reinterpret_cast<uintptr_t>(address);
  uintptr_t sub_end = 0;
  if (__builtin_add_overflow(sub_addr, static_cast<uintptr_t>(size),
                             &sub_end)) {
    return FALSE;
  }
  int orig_prot = PROT_READ | PROT_EXEC;
  bool exec = false;
  if (process::findMemoryProtection(sub_addr, size, &orig_prot, &exec, false)) {
    if (!exec) {
      if ((orig_prot & PROT_WRITE) != 0) {
        memcpy(address, data, size);
        return TRUE;
      }
      return FALSE;
    }
  }

  auto writeMergedFromBase = [&](uintptr_t base_addr, int base_prot) -> bool {
    const size_t full_len = static_cast<size_t>(sub_end - base_addr);
    if (full_len == 0 || full_len > kPatchSpanBytes) return false;
    uint8_t merged[kPatchSpanBytes];
    memcpy(merged, reinterpret_cast<const void*>(base_addr), full_len);
    memcpy(merged + (sub_addr - base_addr), data, size);
    const int write_prot = base_prot != 0 ? base_prot : orig_prot;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    return process::writeCodeBytes(base_addr, merged, full_len, write_prot,
                                   t_gum_ctx.reverting);
  };

  if (t_gum_ctx.active_entry != 0 && sub_addr >= t_gum_ctx.active_entry &&
      sub_end <= t_gum_ctx.active_entry + kPatchSpanBytes) {
    return writeMergedFromBase(t_gum_ctx.active_entry,
                               t_gum_ctx.active_orig_prot)
               ? TRUE
               : FALSE;
  }

  if (!t_gum_ctx.reverting) {
    if (t_gum_ctx.external_addr == 0) {
      t_gum_ctx.external_addr = sub_addr;
      t_gum_ctx.external_end = sub_end;
      t_gum_ctx.external_orig_prot = orig_prot;
      const size_t snap_len =
          std::min(kPatchSpanBytes,
                   process::queryExecutableSpan(sub_addr, kPatchSpanBytes));
      if (snap_len > 0) {
        memcpy(t_gum_ctx.external_pre_bytes,
               reinterpret_cast<const void*>(sub_addr), snap_len);
        t_gum_ctx.external_pre_len = snap_len;
      }
      (void)process::recordCodeEntryBti(sub_addr);
    } else if (sub_addr >= t_gum_ctx.external_addr &&
               sub_end <= t_gum_ctx.external_addr + kPatchSpanBytes) {
      if (sub_end > t_gum_ctx.external_end) t_gum_ctx.external_end = sub_end;
      return writeMergedFromBase(t_gum_ctx.external_addr,
                                 t_gum_ctx.external_orig_prot)
                 ? TRUE
                 : FALSE;
    } else {
      (void)process::recordCodeEntryBti(sub_addr);
    }
  }

  __atomic_thread_fence(__ATOMIC_RELEASE);
  return process::writeCodeBytes(sub_addr, data, size, orig_prot,
                                 t_gum_ctx.reverting)
             ? TRUE
             : FALSE;
}

void initFridaGum() {
  if (!process::probeAnonymousRwx()) {
    LOGW("frida-gum: anonymous RWX is denied by SELinux");
    return;
  }

  GumMemoryHooks hooks{};
  hooks.patch_code = &znnGumPatchCode;
  gum_memory_set_hooks(&hooks);

  gum_init_embedded();
  g_interceptor = gum_interceptor_obtain();
  if (g_interceptor) {
    pthread_atfork(fridaAtforkPrepare, fridaAtforkParent, fridaAtforkChild);
    LOGI("frida-gum engine ready (fast replace)");
  }
}

bool fridaGumInit() {
  std::call_once(g_init_once, initFridaGum);
  if (!g_interceptor) {
    LOGE("frida-gum initialization failed");
    return false;
  }
  return true;
}

bool fridaGumHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!fridaGumInit()) return false;

  OpReadLock op_lock;

  const uintptr_t raw_target = reinterpret_cast<uintptr_t>(target);
  const uintptr_t key = canonicalAddr(raw_target);
  const uintptr_t resolved_raw = resolveUnconditionalRedirect(raw_target);
  if (isGotIndirectStub(resolved_raw)) {
    LOGE("frida-gum: refusing GOT-indirect PLT stub at %p", target);
    return false;
  }
  void* const gum_target = reinterpret_cast<void*>(resolved_raw);
  const uintptr_t actual_addr = canonicalAddr(resolved_raw);

  const auto maps_snapshot = process::parseMaps("self");
  {
    std::lock_guard<std::mutex> lk(g_mutex);
    cleanPostForkStateLocked();
    for (auto it = g_hooked.begin(); it != g_hooked.end();) {
      if (!isEntryStillLiveInMaps(maps_snapshot, it->second)) {
        g_unmapped_retired.insert(it->first);
        g_unmapped_retired.insert(it->second.actual_addr);
        it = g_hooked.erase(it);
      } else {
        ++it;
      }
    }
    if (g_unmapped_retired.find(key) != g_unmapped_retired.end() ||
        g_unmapped_retired.find(actual_addr) != g_unmapped_retired.end()) {
      LOGE(
          "frida-gum: refusing to reuse VA %p after an active hooked image "
          "unloaded",
          target);
      return false;
    }
    if (g_in_flight.find(key) != g_in_flight.end() ||
        g_in_flight.find(actual_addr) != g_in_flight.end()) {
      LOGE("frida-gum: inlineHook %p is already in flight", target);
      return false;
    }
    if (g_hooked.find(key) != g_hooked.end()) {
      LOGE("frida-gum: inlineHook %p failed: already hooked", target);
      return false;
    }
    for (std::map<uintptr_t, HookEntry>::const_iterator it = g_hooked.begin();
         it != g_hooked.end(); ++it) {
      if (it->first == actual_addr || it->second.actual_addr == actual_addr) {
        LOGE("frida-gum: resolved target %p for %p is already hooked",
             reinterpret_cast<void*>(actual_addr), target);
        return false;
      }
    }
    g_in_flight.insert(key);
    g_in_flight.insert(actual_addr);
  }
  struct InFlightGuard {
    uintptr_t k;
    uintptr_t a;
    ~InFlightGuard() {
      std::lock_guard<std::mutex> lk(g_mutex);
      g_in_flight.erase(k);
      g_in_flight.erase(a);
    }
  } in_flight_guard{key, actual_addr};

  const size_t lock_span = std::max<size_t>(
      kPatchSpanBytes,
      process::queryExecutableSpan(actual_addr, kMaxBtiSpanBytes));
  PageRangeLock page_lock(actual_addr, lock_span);
  if (!page_lock.acquired()) {
    LOGE("frida-gum: re-entrant same-page inlineHook %p refused", target);
    return false;
  }

  int orig_prot = 0;
  bool exec = false;
  if (!process::findMemoryProtection(actual_addr, kPatchSpanBytes, &orig_prot,
                                     &exec) ||
      !exec) {
    LOGE("frida-gum: target %p (resolved %p) is not mapped executable", target,
         reinterpret_cast<void*>(actual_addr));
    return false;
  }

#if defined(__aarch64__)
  if ((actual_addr & 3u) != 0) {
    LOGE("frida-gum: unaligned ARM64 target %p",
         reinterpret_cast<void*>(actual_addr));
    return false;
  }
  uint32_t entry_w0 = 0;
  memcpy(&entry_w0, reinterpret_cast<const void*>(actual_addr),
         sizeof(entry_w0));
  const bool has_bti_pad = entry_w0 == 0xd503245fu || entry_w0 == 0xd503249fu ||
                           entry_w0 == 0xd50324dfu;
  if (!process::checkArm64RelocatedBtiSafety(actual_addr, 4u) ||
      !process::checkArm64RelocatedBtiSafety(actual_addr, 8u) ||
      !process::checkArm64RelocatedBtiSafety(actual_addr, 16u) ||
      (has_bti_pad &&
       (!process::checkArm64RelocatedBtiSafety(actual_addr, 12u) ||
        !process::checkArm64RelocatedBtiSafety(actual_addr, 20u)))) {
    LOGE("frida-gum: ARM64 BTI relocation hazard at %p",
         reinterpret_cast<void*>(actual_addr));
    return false;
  }
#endif

  HookEntry entry;
  entry.gum_target = gum_target;
  entry.actual_addr = actual_addr;
  entry.orig_prot = orig_prot;
  memcpy(entry.pre_bytes, reinterpret_cast<const void*>(actual_addr),
         sizeof(entry.pre_bytes));

  if (!canPatchCodePages(actual_addr, kPatchSpanBytes, orig_prot,
                         entry.pre_bytes)) {
    LOGE("frida-gum: target %p (resolved %p) code pages are not patchable",
         target, reinterpret_cast<void*>(actual_addr));
    return false;
  }

  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  if (!captureCodeIdentity(actual_addr, &dev, &inode, &map_offset)) {
    return false;
  }
  entry.dev = dev;
  entry.inode = inode;
  entry.map_offset = map_offset;

  (void)process::recordCodeEntryBti(actual_addr);

  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  void* local_orig = nullptr;
  void** const orig_out = original ? original : &local_orig;
  GumReplaceReturn result = GUM_REPLACE_WRONG_TYPE;
  uintptr_t ext_addr = 0;
  uintptr_t ext_end = 0;
  int ext_orig_prot = 0;
  uint8_t ext_pre_bytes[kPatchSpanBytes] = {};
  size_t ext_pre_len = 0;
  {
    GumPatchScope patch_scope(actual_addr, orig_prot, false);
    result = gum_interceptor_replace_fast(g_interceptor, gum_target,
                                          replacement, orig_out, nullptr);
    ext_addr = t_gum_ctx.external_addr;
    ext_end = t_gum_ctx.external_end;
    ext_orig_prot = t_gum_ctx.external_orig_prot;
    ext_pre_len = t_gum_ctx.external_pre_len;
    if (ext_pre_len > 0) {
      memcpy(ext_pre_bytes, t_gum_ctx.external_pre_bytes, ext_pre_len);
    }
  }

  void* const resolved_orig = __atomic_load_n(orig_out, __ATOMIC_ACQUIRE);
  size_t diff_end = 0;
  const auto* cur_bytes = reinterpret_cast<const uint8_t*>(actual_addr);
  for (size_t i = 0; i < sizeof(entry.pre_bytes); ++i) {
    if (cur_bytes[i] != entry.pre_bytes[i]) diff_end = i + 1;
  }

  if (result == GUM_REPLACE_OK && resolved_orig != nullptr && diff_end == 0 &&
      ext_addr != 0 && ext_end > ext_addr && !process::isSingleThreadedSelf()) {
    const size_t ext_len = static_cast<size_t>(ext_end - ext_addr);
    dev_t ext_dev = 0;
    uint64_t ext_inode = 0;
    uint64_t ext_offset = 0;
    if (ext_len <= kPatchSpanBytes && ext_pre_len >= ext_len &&
        captureCodeIdentity(ext_addr, &ext_dev, &ext_inode, &ext_offset)) {
      entry.actual_addr = ext_addr;
      entry.orig_prot =
          ext_orig_prot != 0 ? ext_orig_prot : (PROT_READ | PROT_EXEC);
      entry.patched_len = ext_len;
      entry.dev = ext_dev;
      entry.inode = ext_inode;
      entry.map_offset = ext_offset;
      memset(entry.pre_bytes, 0, sizeof(entry.pre_bytes));
      memcpy(entry.pre_bytes, ext_pre_bytes, ext_pre_len);
#if defined(__aarch64__)
      const size_t ext_wanted_bti = entry.patched_len + 4;
      const size_t ext_exec_bti =
          process::queryExecutableSpan(entry.actual_addr, ext_wanted_bti);
      const size_t ext_bti_span =
          ext_exec_bti >= entry.patched_len ? ext_exec_bti : entry.patched_len;
#else
      const size_t ext_bti_span = entry.patched_len;
#endif
      process::applyCodePageProtection(entry.actual_addr, ext_bti_span,
                                       entry.orig_prot, false, false);
      {
        std::lock_guard<std::mutex> lk(g_mutex);
        g_hooked.insert(std::make_pair(key, entry));
      }
      return true;
    }
  }

  if (result != GUM_REPLACE_OK || resolved_orig == nullptr || diff_end == 0) {
    bool reverted = (result != GUM_REPLACE_OK || diff_end == 0);
    if (result == GUM_REPLACE_OK) {
      if (process::isSingleThreadedSelf()) {
        const uintptr_t revert_base =
            (diff_end == 0 && ext_addr != 0) ? ext_addr : actual_addr;
        const int revert_prot =
            (diff_end == 0 && ext_addr != 0 && ext_orig_prot != 0)
                ? ext_orig_prot
                : orig_prot;
        {
          GumPatchScope revert_scope(revert_base, revert_prot, true);
          gum_interceptor_revert(g_interceptor, gum_target);
          gum_interceptor_flush(g_interceptor);
        }
        if (diff_end > 0) {
          reverted = (memcmp(reinterpret_cast<const void*>(actual_addr),
                             entry.pre_bytes, sizeof(entry.pre_bytes)) == 0);
        } else if (ext_addr != 0 && ext_end > ext_addr && ext_pre_len > 0) {
          const size_t ext_len =
              std::min(ext_pre_len, static_cast<size_t>(ext_end - ext_addr));
          const bool ext_restored =
              (memcmp(reinterpret_cast<const void*>(ext_addr), ext_pre_bytes,
                      ext_len) == 0);
          process::applyCodePageProtection(ext_addr, ext_len, revert_prot,
                                           ext_restored, false);
          reverted = true;
        }
        if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
      } else {
        LOGW(
            "frida-gum: skipping unsafe revert of %p in multi-threaded process",
            target);
        if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
      }
    } else if (original) {
      __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    }
    if (result != GUM_REPLACE_ALREADY_REPLACED) {
      process::applyCodePageProtection(actual_addr, kPatchSpanBytes, orig_prot,
                                       reverted, false);
    }
    LOGE("frida-gum: inlineHook %p failed: %s (%d)", target,
         replaceResultName(result), result);
    return false;
  }

  entry.patched_len = diff_end;
#if defined(__aarch64__)
  const size_t wanted_bti_span = entry.patched_len + 4;
  const size_t exec_bti_span =
      process::queryExecutableSpan(actual_addr, wanted_bti_span);
  const size_t bti_span =
      exec_bti_span >= entry.patched_len ? exec_bti_span : entry.patched_len;
#else
  const size_t bti_span = entry.patched_len;
#endif
  process::applyCodePageProtection(actual_addr, bti_span, orig_prot, false,
                                   false);
  {
    std::lock_guard<std::mutex> lk(g_mutex);
    g_hooked.insert(std::make_pair(key, entry));
  }
  return true;
}

bool fridaGumUnhook(void* target) {
  if (!target) return false;
  if (!fridaGumInit()) return false;

  OpReadLock op_lock;

  const uintptr_t key = canonicalAddr(target);
  HookEntry entry{};
  {
    std::lock_guard<std::mutex> lk(g_mutex);
    cleanPostForkStateLocked();
    if (g_in_flight.find(key) != g_in_flight.end()) {
      LOGE("frida-gum: inlineUnhook %p is already in flight", target);
      return false;
    }
    const std::map<uintptr_t, HookEntry>::iterator it = g_hooked.find(key);
    if (it == g_hooked.end()) {
      LOGE("frida-gum: inlineUnhook %p failed: not hooked", target);
      return false;
    }
    entry = it->second;
    if (!isEntryStillLive(entry)) {
      LOGW("frida-gum: target %p image was unloaded, dropping hook state",
           target);
      g_unmapped_retired.insert(key);
      g_unmapped_retired.insert(entry.actual_addr);
      g_hooked.erase(it);
      return true;
    }
    if (!process::isSingleThreadedSelf()) {
      LOGE("frida-gum: inlineUnhook %p refused in multi-threaded process",
           target);
      return false;
    }
    g_in_flight.insert(key);
    g_in_flight.insert(entry.actual_addr);
  }
  struct InFlightGuard {
    uintptr_t k;
    uintptr_t a;
    ~InFlightGuard() {
      std::lock_guard<std::mutex> lk(g_mutex);
      g_in_flight.erase(k);
      g_in_flight.erase(a);
    }
  } in_flight_guard{key, entry.actual_addr};

  const size_t check_len =
      entry.patched_len > 0 ? entry.patched_len : sizeof(entry.pre_bytes);
#if defined(__aarch64__)
  const size_t wanted_bti_span = check_len + 4;
  const size_t exec_bti_span =
      process::queryExecutableSpan(entry.actual_addr, wanted_bti_span);
  const size_t bti_span =
      exec_bti_span >= check_len ? exec_bti_span : check_len;
#else
  const size_t bti_span = check_len;
#endif
  PageRangeLock page_lock(entry.actual_addr, bti_span);
  if (!page_lock.acquired()) {
    LOGE("frida-gum: re-entrant same-page inlineUnhook %p refused", target);
    return false;
  }

  {
    GumPatchScope revert_scope(entry.actual_addr, entry.orig_prot, true);
    gum_interceptor_revert(g_interceptor, entry.gum_target);
    gum_interceptor_flush(g_interceptor);
  }

  const bool restored = memcmp(reinterpret_cast<const void*>(entry.actual_addr),
                               entry.pre_bytes, check_len) == 0;
  process::applyCodePageProtection(entry.actual_addr, bti_span, entry.orig_prot,
                                   restored, false);
  if (!restored) {
    LOGE("frida-gum: inlineUnhook %p failed to restore original prologue",
         target);
    return false;
  }

  {
    std::lock_guard<std::mutex> lk(g_mutex);
    g_hooked.erase(key);
  }
  return true;
}

const InlineBackendVtable kFridaGumVtable = {
    kBackendAbiVersion, kCapSupportsUnhook | kCapUnhookRequiresSingleThread,
    "frida-gum",        fridaGumInit,
    fridaGumHook,       fridaGumUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kFridaGumVtable;
}
