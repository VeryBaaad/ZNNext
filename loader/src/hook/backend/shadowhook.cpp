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

#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <shadowhook.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "hook/backend.h"
#include "log.h"
#include "process/self.h"

namespace znn::hook::backend {
namespace {

constexpr size_t kPatchSpanBytes = 20;
#if defined(__aarch64__)
constexpr size_t kMaxBtiSpanBytes = kPatchSpanBytes + 4;
#else
constexpr size_t kMaxBtiSpanBytes = kPatchSpanBytes;
#endif

struct StubEntry {
  void* stub = nullptr;
  int orig_prot = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  bool has_soinfo = false;
};

std::once_flag g_atfork_once;
std::once_flag g_init_once;
int g_init_result = -1;
pthread_rwlock_t g_op_rwlock = PTHREAD_RWLOCK_INITIALIZER;
std::mutex g_mutex;
std::condition_variable g_page_cv;
std::map<uintptr_t, StubEntry> g_stubs;
struct LockedPageRange {
  uintptr_t begin = 0;
  uintptr_t end = 0;
  pid_t owner_tid = 0;
};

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

void shadowhookAtforkPrepare() {
  t_atfork_skipped_wrlock = (t_op_rdlock_depth > 0);
  if (!t_atfork_skipped_wrlock) {
    pthread_rwlock_wrlock(&g_op_rwlock);
  }
  g_mutex.lock();
}

void shadowhookAtforkParent() {
  g_mutex.unlock();
  if (!t_atfork_skipped_wrlock) {
    pthread_rwlock_unlock(&g_op_rwlock);
  }
  t_atfork_skipped_wrlock = false;
}

void shadowhookAtforkChild() {
  g_fork_child_dirty = true;
  g_mutex.unlock();
  __atomic_add_fetch(&g_fork_epoch, 1, __ATOMIC_RELAXED);
  t_op_rdlock_depth = 0;
  pthread_rwlock_init(&g_op_rwlock, nullptr);
  t_atfork_skipped_wrlock = false;
}

void ensureShadowhookAtforkRegistered() {
  std::call_once(g_atfork_once, [] {
    pthread_atfork(shadowhookAtforkPrepare, shadowhookAtforkParent,
                   shadowhookAtforkChild);
  });
}

bool isLinkerVmaPath(const std::string& path) {
  auto endsWith = [&](const char* suffix) {
    const size_t slen = strlen(suffix);
    return path.size() >= slen &&
           path.compare(path.size() - slen, slen, suffix) == 0;
  };
  return path == "linker" || path == "linker64" || endsWith("/linker") ||
         endsWith("/linker64");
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

uintptr_t canonicalAddr(void* target) {
  uintptr_t addr = reinterpret_cast<uintptr_t>(target);
#if defined(__arm__)
  addr &= ~static_cast<uintptr_t>(1);
#endif
  return addr;
}

bool captureCodeIdentity(uintptr_t code_addr, dev_t* out_dev,
                         uint64_t* out_inode, uint64_t* out_offset) {
  const auto maps = process::parseMaps("self");
  for (const auto& m : maps) {
    if (code_addr >= m.start && code_addr < m.end) {
      *out_dev = m.dev;
      *out_inode = m.inode;
      *out_offset = m.offset + (code_addr - m.start);
      return true;
    }
  }
  return false;
}

bool hasNonZeroElfDynsymSize(uintptr_t sym_code_addr) {
  struct SymSizeCtx {
    uintptr_t target;
    bool has_nonzero;
  } ctx{sym_code_addr, false};

  dl_iterate_phdr(
      [](struct dl_phdr_info* info, size_t, void* data) -> int {
        auto* c = static_cast<SymSizeCtx*>(data);
        if (!info || !info->dlpi_phdr || info->dlpi_phnum == 0) return 0;
        const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
        bool contains_target = false;
        std::vector<std::pair<uintptr_t, uintptr_t>> readable_segs;
        const ElfW(Dyn)* dyn = nullptr;
        size_t dyn_count = 0;

        for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
          const ElfW(Phdr) & ph = info->dlpi_phdr[i];
          if (ph.p_type == PT_LOAD && ph.p_memsz > 0) {
            uintptr_t seg_start = 0;
            uintptr_t seg_end = 0;
            if (__builtin_add_overflow(bias, static_cast<uintptr_t>(ph.p_vaddr),
                                       &seg_start) ||
                __builtin_add_overflow(
                    seg_start, static_cast<uintptr_t>(ph.p_memsz), &seg_end)) {
              continue;
            }
            if ((ph.p_flags & PF_R) != 0) {
              readable_segs.emplace_back(seg_start, seg_end);
            }
            if ((ph.p_flags & PF_X) != 0 && c->target >= seg_start &&
                c->target < seg_end) {
              contains_target = true;
            }
          } else if (ph.p_type == PT_DYNAMIC &&
                     ph.p_memsz >= sizeof(ElfW(Dyn))) {
            uintptr_t dyn_va = 0;
            if (!__builtin_add_overflow(
                    bias, static_cast<uintptr_t>(ph.p_vaddr), &dyn_va)) {
              dyn = reinterpret_cast<const ElfW(Dyn)*>(dyn_va);
              dyn_count = static_cast<size_t>(ph.p_memsz) / sizeof(ElfW(Dyn));
            }
          }
        }
        if (!contains_target || !dyn || dyn_count == 0) return 0;

        auto readableBytesFrom = [&](uintptr_t va) -> size_t {
          for (const auto& seg : readable_segs) {
            if (va >= seg.first && va < seg.second) return seg.second - va;
          }
          return 0;
        };
        auto resolveDynPtr = [&](uintptr_t raw, size_t min_bytes) -> uintptr_t {
          if (raw != 0 && readableBytesFrom(raw) >= min_bytes) return raw;
          uintptr_t biased = 0;
          if (!__builtin_add_overflow(bias, raw, &biased) &&
              readableBytesFrom(biased) >= min_bytes) {
            return biased;
          }
          return 0;
        };

        if (readableBytesFrom(reinterpret_cast<uintptr_t>(dyn)) <
            sizeof(ElfW(Dyn))) {
          return 1;
        }
        const size_t max_dyn = std::min(
            dyn_count, readableBytesFrom(reinterpret_cast<uintptr_t>(dyn)) /
                           sizeof(ElfW(Dyn)));
        uintptr_t raw_symtab = 0;
        uintptr_t raw_hash = 0;
        uintptr_t raw_gnu_hash = 0;
        size_t syment = sizeof(ElfW(Sym));
        for (size_t i = 0; i < max_dyn; ++i) {
          if (dyn[i].d_tag == DT_NULL) break;
          switch (dyn[i].d_tag) {
            case DT_SYMTAB:
              raw_symtab = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
              break;
            case DT_SYMENT:
              syment = static_cast<size_t>(dyn[i].d_un.d_val);
              break;
            case DT_HASH:
              raw_hash = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
              break;
            case DT_GNU_HASH:
              raw_gnu_hash = static_cast<uintptr_t>(dyn[i].d_un.d_ptr);
              break;
            default:
              break;
          }
        }
        if (syment != sizeof(ElfW(Sym))) return 1;
        const uintptr_t symtab_va =
            resolveDynPtr(raw_symtab, sizeof(ElfW(Sym)));
        if (symtab_va == 0) return 1;
        const size_t max_syms =
            readableBytesFrom(symtab_va) / sizeof(ElfW(Sym));
        size_t sym_count = 0;

        if (const uintptr_t hash_va = resolveDynPtr(raw_hash, 8);
            hash_va != 0) {
          const auto* h = reinterpret_cast<const uint32_t*>(hash_va);
          sym_count = std::max(sym_count, static_cast<size_t>(h[1]));
        }
        if (const uintptr_t gh_va = resolveDynPtr(raw_gnu_hash, 16);
            gh_va != 0) {
          const size_t gh_avail = readableBytesFrom(gh_va);
          const auto* gh = reinterpret_cast<const uint32_t*>(gh_va);
          const size_t nbuckets = gh[0];
          const size_t symoffset = gh[1];
          const size_t bloom_sz = gh[2];
          const size_t buckets_off = 16u + bloom_sz * sizeof(ElfW(Addr));
          const size_t chains_off = buckets_off + nbuckets * sizeof(uint32_t);
          if (nbuckets > 0 && chains_off <= gh_avail) {
            const auto* buckets =
                reinterpret_cast<const uint32_t*>(gh_va + buckets_off);
            uint32_t max_idx = 0;
            for (size_t b = 0; b < nbuckets; ++b) {
              if (buckets[b] > max_idx) max_idx = buckets[b];
            }
            if (max_idx >= symoffset) {
              const auto* chains =
                  reinterpret_cast<const uint32_t*>(gh_va + chains_off);
              const size_t max_chains =
                  (gh_avail - chains_off) / sizeof(uint32_t);
              size_t chain_idx = max_idx - symoffset;
              while (chain_idx < max_chains) {
                const uint32_t entry = chains[chain_idx];
                ++chain_idx;
                if ((entry & 1u) != 0) {
                  sym_count = std::max(sym_count, symoffset + chain_idx);
                  break;
                }
              }
            }
          }
        }

        sym_count = std::min(sym_count, max_syms);
        const auto* syms = reinterpret_cast<const ElfW(Sym)*>(symtab_va);
        for (size_t i = 1; i < sym_count; ++i) {
          if (syms[i].st_shndx == SHN_UNDEF || syms[i].st_value == 0) continue;
          const uintptr_t addr = canonicalAddr(reinterpret_cast<void*>(
              bias + static_cast<uintptr_t>(syms[i].st_value)));
          if (addr == c->target && syms[i].st_size > 0) {
            c->has_nonzero = true;
            return 1;
          }
        }
        return 1;
      },
      &ctx);
  return ctx.has_nonzero;
}

bool shadowhookInit() {
  ensureShadowhookAtforkRegistered();
  std::call_once(g_init_once, [] {
    if (!process::probeAnonymousRwx()) {
      LOGW("shadowhook: anonymous RWX denied by SELinux");
      g_init_result = SHADOWHOOK_ERRNO_MPROT;
      return;
    }

    std::vector<std::pair<uintptr_t, uintptr_t>> linker_rx_ranges;
    const auto pre_maps = process::parseMaps("self");
    for (const auto& m : pre_maps) {
      if (isLinkerVmaPath(m.path) && (m.perms & PROT_EXEC) != 0 &&
          (m.perms & PROT_WRITE) == 0 && m.end > m.start) {
        linker_rx_ranges.emplace_back(m.start, m.end);
      }
    }

    g_init_result = shadowhook_init(SHADOWHOOK_MODE_UNIQUE, false);

    if (!linker_rx_ranges.empty()) {
      const auto post_maps = process::parseMaps("self");
      for (const auto& m : post_maps) {
        if (!isLinkerVmaPath(m.path) ||
            (m.perms & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC)) {
          continue;
        }
        for (const auto& rx : linker_rx_ranges) {
          const uintptr_t s = std::max(m.start, rx.first);
          const uintptr_t e = std::min(m.end, rx.second);
          if (e > s) {
            (void)process::applyCodePageProtection(
                s, e - s, PROT_READ | PROT_EXEC, false, false);
          }
        }
      }
    }

    if (g_init_result == 0) {
      LOGI("shadowhook engine ready (mode: unique)");
    } else {
      LOGE("shadowhook_init failed: %s",
           shadowhook_to_errmsg(shadowhook_get_init_errno()));
    }
  });
  return g_init_result == 0;
}

bool shadowhookHook(void* target, void* replacement, void** original) {
  if (!target || !replacement) return false;
  if (!shadowhookInit()) return false;

  Dl_info dli{};
  const bool dladdr_ok = dladdr(target, &dli) != 0;
  const bool has_exact_sym = dladdr_ok && dli.dli_saddr == target;
  const bool has_soinfo = dladdr_ok && dli.dli_fbase != nullptr;

  OpReadLock op_lock;

  const uintptr_t key = canonicalAddr(target);
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  if (!captureCodeIdentity(key, &dev, &inode, &map_offset)) {
    LOGE("shadowhook: target %p is not mapped", target);
    return false;
  }

  {
    std::lock_guard<std::mutex> lk(g_mutex);
    cleanPostForkStateLocked();
    if (g_unmapped_retired.find(key) != g_unmapped_retired.end()) {
      LOGE(
          "shadowhook: refusing to reuse VA %p after an active non-soinfo "
          "mapping unloaded",
          target);
      return false;
    }
    if (g_in_flight.find(key) != g_in_flight.end()) {
      LOGE("shadowhook: inlineHook %p is already in flight", target);
      return false;
    }
    const auto existing = g_stubs.find(key);
    if (existing != g_stubs.end()) {
      if (existing->second.dev == dev && existing->second.inode == inode &&
          existing->second.map_offset == map_offset) {
        LOGE("shadowhook: inlineHook %p failed: already hooked", target);
        return false;
      }
      if (existing->second.inode == 0 || !existing->second.has_soinfo) {
        g_unmapped_retired.insert(key);
        g_stubs.erase(existing);
        LOGE(
            "shadowhook: refusing to reuse VA %p after an active non-soinfo "
            "mapping unloaded",
            target);
        return false;
      }
      g_stubs.erase(existing);
    }
    g_in_flight.insert(key);
  }

  struct InFlightGuard {
    uintptr_t key;
    ~InFlightGuard() {
      std::lock_guard<std::mutex> lk(g_mutex);
      g_in_flight.erase(key);
    }
  } guard{key};

  const size_t exec_bti_span =
      process::queryExecutableSpan(key, kMaxBtiSpanBytes);
  const size_t bti_span =
      exec_bti_span >= kPatchSpanBytes ? exec_bti_span : kPatchSpanBytes;

  PageRangeLock page_lock(key, bti_span);
  if (!page_lock.acquired()) {
    LOGE("shadowhook: re-entrant same-page inlineHook %p refused", target);
    return false;
  }

  int orig_prot = 0;
  bool exec = false;
  if (!process::findMemoryProtection(key, kPatchSpanBytes, &orig_prot, &exec) ||
      !exec) {
    LOGE("shadowhook: target %p is not mapped executable", target);
    return false;
  }

#if defined(__aarch64__)
  if (!process::checkArm64RelocatedBtiSafety(key, kPatchSpanBytes) ||
      !process::checkArm64RelocatedBtiSafety(key, 16u)) {
    LOGE("shadowhook: target %p failed ARM64 BTI relocation check", target);
    return false;
  }
  {
    const long raw_ps = sysconf(_SC_PAGESIZE);
    const uintptr_t ps = (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
                             ? static_cast<uintptr_t>(raw_ps)
                             : 4096u;
    if (((key + 4u) & ~(ps - 1)) != (key & ~(ps - 1)) &&
        !process::checkArm64RelocatedBtiSafety(key, 4u)) {
      LOGE("shadowhook: target %p failed ARM64 near-BTI check", target);
      return false;
    }
  }
#endif

  {
    process::CodePageWriteGuard probe_guard(key, kPatchSpanBytes, orig_prot,
                                            true, true);
    if (!probe_guard.writable()) {
      LOGE("shadowhook: SELinux W^X policy forbids patching %p", target);
      return false;
    }
    (void)probe_guard.finish(true);
  }
  (void)process::recordCodeEntryBti(key);

  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  void* unused_orig = nullptr;
  void** orig_out = original ? original : &unused_orig;

  void* stub = nullptr;
  if (has_exact_sym) {
    stub = shadowhook_hook_sym_addr(target, replacement, orig_out);
    if (!stub && shadowhook_get_errno() == SHADOWHOOK_ERRNO_HOOK_SYMSZ &&
        !hasNonZeroElfDynsymSize(key) &&
        process::queryExecutableSpan(key, kPatchSpanBytes) >= kPatchSpanBytes) {
      if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
      unused_orig = nullptr;
      stub = shadowhook_hook_func_addr(target, replacement, orig_out);
    }
  } else {
    stub = shadowhook_hook_func_addr(target, replacement, orig_out);
  }

  if (!stub || __atomic_load_n(orig_out, __ATOMIC_ACQUIRE) == nullptr) {
    bool reverted = (stub == nullptr);
    if (stub) {
      if (process::isSingleThreadedSelf()) {
        reverted = (shadowhook_unhook(stub) == 0);
      } else {
        LOGW(
            "shadowhook: skipping unsafe rollback unhook of %p in "
            "multi-threaded process",
            target);
      }
    }
    if (reverted) {
      process::applyCodePageProtection(key, kPatchSpanBytes, orig_prot, true,
                                       false);
      if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    } else {
      process::applyCodePageProtection(key, bti_span, orig_prot, false, false);
    }
    LOGE("shadowhook: inlineHook %p failed: %s", target,
         shadowhook_to_errmsg(shadowhook_get_errno()));
    return false;
  }

  process::applyCodePageProtection(key, bti_span, orig_prot, false, false);
  std::lock_guard<std::mutex> lk(g_mutex);
  g_stubs[key] = StubEntry{stub, orig_prot, dev, inode, map_offset, has_soinfo};
  return true;
}

bool shadowhookUnhook(void* target) {
  if (!target) return false;
  if (!shadowhookInit()) return false;

  OpReadLock op_lock;

  const uintptr_t key = canonicalAddr(target);
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  int live_prot = 0;
  bool exec = false;
  const bool mapped =
      process::findMemoryProtection(key, 4, &live_prot, &exec) && exec &&
      captureCodeIdentity(key, &dev, &inode, &map_offset);

  StubEntry entry{};
  {
    std::lock_guard<std::mutex> lk(g_mutex);
    cleanPostForkStateLocked();
    if (g_in_flight.find(key) != g_in_flight.end()) return false;
    const auto it = g_stubs.find(key);
    if (it == g_stubs.end()) {
      LOGE("shadowhook: inlineUnhook %p failed: not hooked", target);
      return false;
    }
    if (!mapped || it->second.dev != dev || it->second.inode != inode ||
        it->second.map_offset != map_offset) {
      LOGW("shadowhook: target %p image was unloaded, dropping hook state",
           target);
      if (it->second.inode == 0 || !it->second.has_soinfo) {
        g_unmapped_retired.insert(key);
      }
      g_stubs.erase(it);
      return true;
    }
    if (!process::isSingleThreadedSelf()) {
      LOGE("shadowhook: inlineUnhook %p refused in multi-threaded process",
           target);
      return false;
    }
    entry = it->second;
    g_in_flight.insert(key);
  }

  struct InFlightGuard {
    uintptr_t key;
    ~InFlightGuard() {
      std::lock_guard<std::mutex> lk(g_mutex);
      g_in_flight.erase(key);
    }
  } guard{key};

  const size_t exec_bti_span =
      process::queryExecutableSpan(key, kMaxBtiSpanBytes);
  const size_t bti_span =
      exec_bti_span >= kPatchSpanBytes ? exec_bti_span : kPatchSpanBytes;
  PageRangeLock page_lock(key, bti_span);
  if (!page_lock.acquired()) {
    LOGE("shadowhook: re-entrant same-page inlineUnhook %p refused", target);
    return false;
  }

  const int rc = shadowhook_unhook(entry.stub);
  const int sh_err = (rc != 0) ? shadowhook_get_errno() : SHADOWHOOK_ERRNO_OK;
  process::applyCodePageProtection(key, bti_span, entry.orig_prot, rc == 0,
                                   false);
  const bool stub_consumed = (rc == 0) || (entry.stub == nullptr) ||
                             (sh_err != SHADOWHOOK_ERRNO_INVALID_ARG &&
                              sh_err != SHADOWHOOK_ERRNO_UNINIT &&
                              sh_err != SHADOWHOOK_ERRNO_DISABLED &&
                              sh_err != SHADOWHOOK_ERRNO_INIT_ERRNO &&
                              sh_err != SHADOWHOOK_ERRNO_INIT_SIGSEGV &&
                              sh_err != SHADOWHOOK_ERRNO_INIT_SIGBUS &&
                              sh_err != SHADOWHOOK_ERRNO_INIT_SAFE &&
                              sh_err != SHADOWHOOK_ERRNO_INIT_LINKER &&
                              sh_err != SHADOWHOOK_ERRNO_INIT_HUB &&
                              sh_err != SHADOWHOOK_ERRNO_INIT_TASK);
  if (stub_consumed) {
    std::lock_guard<std::mutex> lk(g_mutex);
    g_stubs.erase(key);
  }
  if (rc != 0) {
    LOGE("shadowhook: inlineUnhook %p failed: %s", target,
         shadowhook_to_errmsg(sh_err));
    return false;
  }
  return true;
}

const InlineBackendVtable kShadowHookVtable = {
    kBackendAbiVersion, kCapSupportsUnhook | kCapUnhookRequiresSingleThread,
    "shadowhook",       shadowhookInit,
    shadowhookHook,     shadowhookUnhook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &znn::hook::backend::kShadowHookVtable;
}
