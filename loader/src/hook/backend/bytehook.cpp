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

#include <bytehook.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <sys/auxv.h>
#include <unistd.h>
#if defined(ZNN_BYTEHOOK_USES_SHADOWHOOK)
#include <shadowhook.h>
#endif

extern "C" {
#include "bh_const.h"
#include "bh_dl_monitor.h"
#include "bh_elf_manager.h"
#include "bh_linker.h"
#include "bh_task.h"
#include "bh_task_manager.h"
}

#include <atomic>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "hook/backend.h"
#include "hook/plt_direct_patch.h"
#include "hook/plt_elf_scan.h"
#include "log.h"
#include "process/self.h"

namespace znn::hook::backend {
namespace {

struct HookContext {
  std::atomic<void*> first_original{nullptr};
  std::atomic<void*> latest_original{nullptr};
  std::atomic<int> status{BYTEHOOK_STATUS_CODE_UNINIT};
  std::atomic<void**> caller_output{nullptr};
};

struct LiveDsoInfo {
  uintptr_t header = 0;
  uintptr_t load_bias = 0;
  uintptr_t vma_start = 0;
  uintptr_t vma_end = 0;
  const ElfW(Phdr) * phdr = nullptr;
  size_t phnum = 0;
  std::string pathname;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t file_offset = 0;
};

struct BhElfIdentity {
  uintptr_t header = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t file_offset = 0;
  std::string pathname;
};

struct LiveDsoScanContext {
  std::map<uintptr_t, LiveDsoInfo>* out = nullptr;
  const std::vector<process::MapEntry>* maps = nullptr;
  uintptr_t page_mask = 4095;
};

int collectLiveDsosCb(struct dl_phdr_info* info, size_t, void* arg) {
  auto* ctx = static_cast<LiveDsoScanContext*>(arg);
  if (!ctx || !ctx->out || !info || !info->dlpi_phdr || info->dlpi_phnum == 0) {
    return 0;
  }
  const uintptr_t load_bias = static_cast<uintptr_t>(info->dlpi_addr);
  uintptr_t header = 0;
  uintptr_t fallback = 0;
  uintptr_t min_vma = UINTPTR_MAX;
  uintptr_t max_vma = 0;
  bool have_fallback = false;
  std::vector<ElfW(Phdr)> phdrs(info->dlpi_phdr,
                                info->dlpi_phdr + info->dlpi_phnum);
  for (const ElfW(Phdr) & ph : phdrs) {
    if (ph.p_type != PT_LOAD) continue;
    const uintptr_t seg_start = load_bias + static_cast<uintptr_t>(ph.p_vaddr);
    uintptr_t seg_end = 0;
    if (!__builtin_add_overflow(seg_start, static_cast<uintptr_t>(ph.p_memsz),
                                &seg_end)) {
      const uintptr_t aligned_start = seg_start & ~ctx->page_mask;
      uintptr_t padded_end = seg_end;
      if (!__builtin_add_overflow(seg_end, ctx->page_mask, &padded_end)) {
        padded_end &= ~ctx->page_mask;
      }
      if (aligned_start < min_vma) min_vma = aligned_start;
      if (padded_end > max_vma) max_vma = padded_end;
    }
    if (!have_fallback) {
      fallback = seg_start;
      have_fallback = true;
    }
    if (ph.p_offset == 0 && header == 0) {
      header = seg_start;
    }
  }
  if (header == 0) header = fallback;
  if (header == 0) return 0;

  LiveDsoInfo dso{};
  dso.header = header;
  dso.load_bias = load_bias;
  if (min_vma < max_vma) {
    dso.vma_start = min_vma;
    dso.vma_end = max_vma;
  }
  dso.phdr = info->dlpi_phdr;
  dso.phnum = static_cast<size_t>(info->dlpi_phnum);
  if (info->dlpi_name) dso.pathname = info->dlpi_name;

  if (ctx->maps) {
    const process::MapEntry* header_map = nullptr;
    for (const auto& m : *ctx->maps) {
      if (header >= m.start && header < m.end) {
        header_map = &m;
        break;
      }
    }
    if (header_map) {
      if (header_map->inode != 0) {
        dso.dev = header_map->dev;
        dso.inode = header_map->inode;
        if (!elfscan::deriveElfFileOffsetForMapping(phdrs, load_bias, header,
                                                    *header_map, true,
                                                    &dso.file_offset)) {
          dso.file_offset = header_map->offset +
                            static_cast<uint64_t>(header - header_map->start);
        }
      } else if (dso.vma_end > dso.vma_start) {
        for (const auto& m : *ctx->maps) {
          if (m.inode == 0 || m.perms == 0) continue;
          if (m.start < dso.vma_start || m.end > dso.vma_end) continue;
          uint64_t derived = 0;
          if (elfscan::deriveElfFileOffsetForMapping(phdrs, load_bias, header,
                                                     m, false, &derived)) {
            dso.dev = m.dev;
            dso.inode = m.inode;
            dso.file_offset = derived;
            break;
          }
        }
      }
    }
  }

  (*ctx->out)[load_bias] = std::move(dso);
  return 0;
}

std::map<uintptr_t, BhElfIdentity> g_bh_elf_identities;

struct StaleElfsQuery {
  const std::map<uintptr_t, LiveDsoInfo>* live_dsos = nullptr;
  uintptr_t target_load_bias = 0;
  const char* expected_caller = nullptr;
  std::vector<uintptr_t>* stale_biases = nullptr;
};

bool collectStaleElfsCb(bh_elf_t* elf, void* arg) {
  auto* query = static_cast<StaleElfsQuery*>(arg);
  if (!elf || !query || !query->live_dsos || !query->stale_biases) return true;

  const auto live_it = query->live_dsos->find(elf->load_bias);
  bool stale = false;
  if (live_it == query->live_dsos->end()) {
    stale = true;
  } else {
    const LiveDsoInfo& live = live_it->second;
    if (elf->dlpi_phdr != live.phdr || elf->dlpi_phnum != live.phnum) {
      stale = true;
    } else if (query->target_load_bias != 0 &&
               elf->load_bias == query->target_load_bias &&
               query->expected_caller && query->expected_caller[0] &&
               (!elf->pathname || !bh_linker_elf_is_match(
                                      elf->pathname, query->expected_caller))) {
      stale = true;
    } else if (elf->pathname && !live.pathname.empty() &&
               strcmp(elf->pathname, BH_CONST_PATHNAME_APP_PROCESS) != 0 &&
               strcmp(elf->pathname, BH_CONST_PATHNAME_LINKER) != 0 &&
               !bh_linker_elf_is_match(elf->pathname, live.pathname.c_str())) {
      stale = true;
    } else {
      const auto id_it = g_bh_elf_identities.find(elf->load_bias);
      if (id_it != g_bh_elf_identities.end()) {
        const BhElfIdentity& prev = id_it->second;
        if (prev.header != live.header || prev.dev != live.dev ||
            prev.inode != live.inode || prev.file_offset != live.file_offset) {
          stale = true;
        }
      }
    }
  }
  if (stale) {
    query->stale_biases->push_back(elf->load_bias);
  }
  return true;
}

uintptr_t pageSizeMask() {
  const long raw_ps = sysconf(_SC_PAGESIZE);
  return (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
             ? (static_cast<uintptr_t>(raw_ps) - 1)
             : static_cast<uintptr_t>(4095);
}

std::map<uintptr_t, LiveDsoInfo> pruneStaleBytehookElfsOpLocked(
    uintptr_t target_load_bias = 0, const char* expected_caller = nullptr,
    uintptr_t explicit_del_bias = 0) {
  const auto maps = process::parseMaps("self");
  std::map<uintptr_t, LiveDsoInfo> live_dsos;
  LiveDsoScanContext scan_ctx{&live_dsos, &maps, pageSizeMask()};
  dl_iterate_phdr(collectLiveDsosCb, &scan_ctx);

  std::vector<uintptr_t> stale_biases;
  StaleElfsQuery query{&live_dsos, target_load_bias, expected_caller,
                       &stale_biases};
  bh_elf_manager_iterate(collectStaleElfsCb, &query);
  if (explicit_del_bias != 0) {
    stale_biases.push_back(explicit_del_bias);
  }
  for (uintptr_t bias : stale_biases) {
    struct dl_phdr_info stale{};
    stale.dlpi_addr = static_cast<ElfW(Addr)>(bias);
    bh_elf_manager_del(&stale);
    g_bh_elf_identities.erase(bias);
  }
  return live_dsos;
}

void refreshBytehookElfsOpLocked(uintptr_t target_load_bias = 0,
                                 const char* expected_caller = nullptr) {
  const auto live_dsos =
      pruneStaleBytehookElfsOpLocked(target_load_bias, expected_caller, 0);
#if BH_LINKER_MAYBE_NOT_SUPPORT_DL_INIT_FINI_MONITOR
  if (!bh_linker_is_support_dl_init_fini_monitor()) {
    bh_dl_monitor_dlclose_rdlock();
    bh_elf_manager_refresh(false, nullptr, nullptr);
    bh_dl_monitor_dlclose_unlock();
  } else
#endif
  {
    bh_elf_manager_load();
  }
  for (const auto& kv : live_dsos) {
    const LiveDsoInfo& live = kv.second;
    g_bh_elf_identities[kv.first] = BhElfIdentity{
        live.header, live.dev, live.inode, live.file_offset, live.pathname};
  }
}

struct Record {
  uintptr_t caller_base = 0;
  uintptr_t base = 0;
  uintptr_t load_bias = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t file_offset = 0;
  std::string path;
  std::string symbol;
  bytehook_stub_t stub = nullptr;
  void* original = nullptr;
  void* replacement = nullptr;
  std::vector<uintptr_t> slots;
  std::unique_ptr<HookContext> context;
  bool direct_patch = false;
};

std::once_flag g_init_once;
int g_init_result = -1;
pthread_mutex_t g_op_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_atfork_once;
bool g_atfork_ok = false;
std::atomic<bool> g_monitor_active{false};
bool g_fork_was_multithreaded = false;
std::atomic<bool> g_fork_child_safe_mode{false};
std::atomic<bool> g_fork_child_dirty{false};
std::map<std::string, Record> g_records;
std::vector<std::unique_ptr<HookContext>> g_retired_contexts;
std::set<std::string> g_pending;

bool isSingleThreadedNoAlloc() {
  const int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  char buf[4096];
  size_t total = 0;
  while (total + 1 < sizeof(buf)) {
    const ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);
    if (n < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return false;
    }
    if (n == 0) break;
    total += static_cast<size_t>(n);
  }
  close(fd);
  buf[total] = '\0';
  const char* p = buf;
  while (*p) {
    if (strncmp(p, "Threads:", 8) == 0) {
      p += 8;
      while (*p == ' ' || *p == '\t') ++p;
      return *p == '1' && (p[1] == '\n' || p[1] == '\r' || p[1] == '\0');
    }
    const char* nl = strchr(p, '\n');
    if (!nl) break;
    p = nl + 1;
  }
  return false;
}

void retireTaskOpLocked(bytehook_stub_t stub) {
  if (!stub) return;
  auto* task = static_cast<bh_task_t*>(stub);
  bh_task_manager_del(task);
  bh_task_destroy(&task);
}

struct BhOpLock {
  BhOpLock() { pthread_mutex_lock(&g_op_mutex); }
  ~BhOpLock() { pthread_mutex_unlock(&g_op_mutex); }
  BhOpLock(const BhOpLock&) = delete;
  BhOpLock& operator=(const BhOpLock&) = delete;
};

struct BhLock {
  BhLock() {
    pthread_mutex_lock(&g_mutex);
    if (g_fork_child_dirty.exchange(false, std::memory_order_acq_rel)) {
      g_pending.clear();
    }
  }
  ~BhLock() { pthread_mutex_unlock(&g_mutex); }
  BhLock(const BhLock&) = delete;
  BhLock& operator=(const BhLock&) = delete;
};

void bhAtforkPrepare() {
  g_fork_was_multithreaded = !isSingleThreadedNoAlloc();
  pthread_mutex_lock(&g_op_mutex);
  pthread_mutex_lock(&g_mutex);
}
void bhAtforkParent() {
  pthread_mutex_unlock(&g_mutex);
  pthread_mutex_unlock(&g_op_mutex);
}
void bhAtforkChild() {
  if (g_monitor_active.load(std::memory_order_acquire) &&
      g_fork_was_multithreaded) {
    g_fork_child_safe_mode.store(true, std::memory_order_release);
  }
  g_fork_child_dirty.store(true, std::memory_order_relaxed);
  pthread_mutex_unlock(&g_mutex);
  pthread_mutex_unlock(&g_op_mutex);
}

bool ensureAtforkRegistered() {
  std::call_once(g_atfork_once, [] {
    g_atfork_ok =
        (pthread_atfork(bhAtforkPrepare, bhAtforkParent, bhAtforkChild) == 0);
  });
  return g_atfork_ok;
}

std::string hookKey(const PltTarget& target, const char* symbol) {
  std::string key = std::to_string(target.base);
  key += '\x01';
  key += target.linker_path ? target.linker_path : "";
  key += '\x01';
  key += symbol;
  return key;
}

bool matchesTargetBase(const Record& rec, const PltTarget& target) {
  return rec.base == target.base ||
         (target.caller_base != 0 && (rec.caller_base == target.caller_base ||
                                      rec.base == target.caller_base));
}

bool anySlotStillHooked(const std::vector<uintptr_t>& slots,
                        void* replacement) {
  for (uintptr_t addr : slots) {
    int prot = 0;
    if (!elfscan::isReadableDataSlot(addr, &prot)) continue;
    if (__atomic_load_n(reinterpret_cast<void**>(addr), __ATOMIC_ACQUIRE) ==
        replacement) {
      return true;
    }
  }
  return false;
}

extern "C" void bytehookHooked(bytehook_stub_t stub, int status_code,
                               const char* caller_path_name,
                               const char* sym_name, void* new_func,
                               void* prev_func, void* arg) {
  (void)stub;
  (void)caller_path_name;
  (void)sym_name;
  (void)new_func;
  if (!arg) return;
  auto* context = static_cast<HookContext*>(arg);
  if (status_code == BYTEHOOK_STATUS_CODE_ORIG_ADDR) {
    if (prev_func) {
      void* expected = nullptr;
      context->first_original.compare_exchange_strong(expected, prev_func);
      context->latest_original.store(prev_func, std::memory_order_release);
      void** const out = context->caller_output.load(std::memory_order_acquire);
      if (out) {
        __atomic_store_n(out, prev_func, __ATOMIC_RELEASE);
      }
    }
    return;
  }
  context->status.store(status_code, std::memory_order_release);
  if (status_code == BYTEHOOK_STATUS_CODE_OK && prev_func) {
    context->latest_original.store(prev_func, std::memory_order_release);
  }
}

bool hasOtherLiveRecordOnBiasLocked(uintptr_t load_bias,
                                    const std::string& exclude_key) {
  if (load_bias == 0) return false;
  for (const auto& kv : g_records) {
    if (kv.first == exclude_key) continue;
    const Record& other = kv.second;
    if (other.direct_patch || other.load_bias != load_bias) continue;
    if (elfscan::isImageStillLive(other.base, other.load_bias, other.dev,
                                  other.inode, other.file_offset)) {
      return true;
    }
  }
  return false;
}

bool bytehookInit() {
  if (!ensureAtforkRegistered()) {
    LOGE("bytehook: pthread_atfork registration failed");
    return false;
  }
  if (g_fork_child_safe_mode.load(std::memory_order_acquire)) {
    return true;
  }
  std::call_once(g_init_once, [] {
    BhOpLock op_lk;
#if defined(ZNN_BYTEHOOK_USES_SHADOWHOOK)
    const int sh_result = shadowhook_init(SHADOWHOOK_MODE_UNIQUE, false);
    if (sh_result != 0) {
      g_init_result = sh_result;
      LOGE("bytehook: shadowhook_init failed: %d", sh_result);
      return;
    }
#endif
    g_init_result = bytehook_init(BYTEHOOK_MODE_MANUAL, false);
    if (g_init_result == 0) {
      LOGI("bytehook engine ready (mode: manual)");
    } else {
      LOGE("bytehook_init failed: %d", g_init_result);
    }
  });
  return g_init_result == 0;
}

bool isMainExecutableTarget(const PltTarget& target) {
  const uintptr_t phdr = static_cast<uintptr_t>(getauxval(AT_PHDR));
  if (phdr == 0) return false;
  if ((phdr & ~pageSizeMask()) == target.base) return true;
  return target.vma_end > target.vma_start && phdr >= target.vma_start &&
         phdr < target.vma_end;
}

bool isLinkerTargetUnmatchedByBytehook(const PltTarget& target,
                                       const std::string& caller_path) {
  if (caller_path.empty()) return false;
  bool is_linker = false;
  const uintptr_t at_base = static_cast<uintptr_t>(getauxval(AT_BASE));
  if (at_base != 0 &&
      (at_base == target.base ||
       (target.vma_end > target.vma_start && at_base >= target.vma_start &&
        at_base < target.vma_end))) {
    is_linker = true;
  } else {
    const char* slash = strrchr(caller_path.c_str(), '/');
    const char* base = slash ? slash + 1 : caller_path.c_str();
    is_linker = (strcmp(base, BH_CONST_BASENAME_LINKER) == 0);
  }
  if (!is_linker) return false;
  return !bh_linker_elf_is_match(BH_CONST_PATHNAME_LINKER, caller_path.c_str());
}

bool bytehookHook(const PltTarget* target, const char* symbol,
                  void* replacement, void** original) {
  if (!target || target->base == 0 || !symbol || !symbol[0] || !replacement) {
    return false;
  }
  if (!bytehookInit()) return false;

  const std::string caller_path =
      (target->linker_path && target->linker_path[0]) ? target->linker_path
                                                      : "";
  std::string key = hookKey(*target, symbol);
  const bool target_live =
      !caller_path.empty() &&
      elfscan::isImageStillLive(target->base, target->load_bias, target->dev,
                                target->inode, target->file_offset);
  bytehook_stub_t unhook_stub = nullptr;
  void* unhook_previous = nullptr;
  void* unhook_original = nullptr;
  uintptr_t unhook_load_bias = 0;
  bool unhook_direct = false;
  bool unhook_unloaded = false;
  bool unhook_has_other_live_on_bias = false;
  bool stale_evict_only = false;
  std::string unhook_path = caller_path;
  std::vector<uintptr_t> unhook_slots;
  if (!ensureAtforkRegistered()) return false;
  const bool safe_mode = g_fork_child_safe_mode.load(std::memory_order_acquire);
  {
    BhLock lk;
    auto sameBytehookInstance = [&](const Record& rec) {
      if (!target_live || rec.base != target->base ||
          rec.load_bias != target->load_bias) {
        return false;
      }
      if (!caller_path.empty() && !rec.path.empty() &&
          rec.path != caller_path) {
        return false;
      }
      if (rec.inode == 0 && target->inode == 0) {
        return rec.path == caller_path;
      }
      if (rec.inode == 0 || target->inode == 0) return false;
      return rec.dev == target->dev && rec.inode == target->inode &&
             rec.file_offset == target->file_offset;
    };
    auto it = g_records.end();
    if (target->caller_base != 0 && target->caller_base != target->base) {
      for (auto scan_it = g_records.begin(); scan_it != g_records.end();
           ++scan_it) {
        const Record& scan_rec = scan_it->second;
        if (scan_rec.symbol == symbol &&
            (scan_rec.base == target->caller_base ||
             scan_rec.caller_base == target->caller_base) &&
            !sameBytehookInstance(scan_rec)) {
          it = scan_it;
          key = scan_it->first;
          break;
        }
      }
    }
    if (it == g_records.end() && !caller_path.empty()) {
      it = g_records.find(key);
    }
    if (it == g_records.end()) {
      for (auto scan_it = g_records.begin(); scan_it != g_records.end();
           ++scan_it) {
        if (scan_it->second.symbol == symbol &&
            matchesTargetBase(scan_it->second, *target) &&
            !sameBytehookInstance(scan_it->second)) {
          it = scan_it;
          key = scan_it->first;
          break;
        }
      }
    }
    if (it != g_records.end()) {
      Record& rec = it->second;
      unhook_path = rec.path;
      unhook_load_bias = rec.load_bias;
      void* first = rec.original;
      void* latest = rec.original;
      if (rec.context) {
        first = rec.context->first_original.load(std::memory_order_acquire);
        latest = rec.context->latest_original.load(std::memory_order_acquire);
      }
      const bool same_instance = sameBytehookInstance(rec);
      const bool is_unhook_call =
          (replacement == first || replacement == latest);
      if (!same_instance) {
        if (g_pending.find(key) != g_pending.end()) return false;
        g_pending.insert(key);
        unhook_stub = rec.stub;
        unhook_previous = rec.replacement;
        unhook_original = rec.original;
        unhook_direct = rec.direct_patch;
        unhook_slots = rec.slots;
        unhook_unloaded = true;
        unhook_has_other_live_on_bias =
            !rec.direct_patch &&
            hasOtherLiveRecordOnBiasLocked(rec.load_bias, key);
        stale_evict_only = !is_unhook_call;
      } else if (is_unhook_call) {
        if (target->caller_base != 0 &&
            target->caller_base != rec.caller_base &&
            target->caller_base != rec.base) {
          LOGE("bytehook: refusing interior-address unhook of %s on %s", symbol,
               unhook_path.c_str());
          return false;
        }
        if (g_pending.find(key) != g_pending.end()) {
          LOGE("bytehook: pltHook %s on %s is already in flight", symbol,
               unhook_path.c_str());
          return false;
        }
        if (!rec.direct_patch && !safe_mode && rec.stub == nullptr) {
          if (!anySlotStillHooked(rec.slots, rec.replacement)) {
            void* const previous = rec.replacement;
            if (rec.context) {
              g_retired_contexts.push_back(std::move(rec.context));
            }
            g_records.erase(it);
            if (original) {
              __atomic_store_n(original, previous, __ATOMIC_RELEASE);
            }
            return true;
          }
          LOGE("bytehook: pltHook %s unhook stub already consumed for %s",
               symbol, unhook_path.c_str());
          return false;
        }
        g_pending.insert(key);
        unhook_stub = rec.stub;
        unhook_previous = rec.replacement;
        unhook_original = rec.original;
        unhook_direct = rec.direct_patch;
        unhook_slots = rec.slots;
        unhook_unloaded = false;
      } else {
        LOGE("bytehook: pltHook %s on %s is already hooked, unhook first",
             symbol, unhook_path.c_str());
        return false;
      }
    }
  }

  if (unhook_stub != nullptr || unhook_direct || unhook_unloaded) {
    int rc = 0;
    bool external_overwrite_done = false;
    bool stub_consumed = false;
    bool still_hooked = false;
    if ((unhook_direct || safe_mode) && !unhook_unloaded) {
      if (!unhook_slots.empty() &&
          !plt_direct::allSlotsEqual(unhook_slots, unhook_previous)) {
        if (plt_direct::anySlotEquals(unhook_slots, unhook_previous)) {
          LOGW("bytehook: refusing to clobber third-party hook on %s in %s",
               symbol, unhook_path.c_str());
          rc = -1;
        } else {
          LOGW("bytehook: %s slot in %s overwritten externally, dropping hook",
               symbol, unhook_path.c_str());
          external_overwrite_done = true;
        }
      } else if (!unhook_slots.empty() &&
                 !plt_direct::restoreSlots(unhook_slots, unhook_original,
                                           unhook_previous, true)) {
        rc = -1;
      }
      still_hooked = !external_overwrite_done &&
                     anySlotStillHooked(unhook_slots, unhook_previous);
      BhLock lk;
      g_pending.erase(key);
      if (rc != 0 || still_hooked) {
        LOGE("bytehook: pltHook %s unhook failed for %s", symbol,
             unhook_path.c_str());
        return false;
      }
      const auto it = g_records.find(key);
      if (it != g_records.end()) {
        if (it->second.context) {
          g_retired_contexts.push_back(std::move(it->second.context));
        }
        g_records.erase(it);
      }
    } else if (safe_mode && unhook_unloaded) {
      if (!stale_evict_only) {
        LOGW("bytehook: %s image was unloaded, dropped hook record for %s",
             unhook_path.c_str(), symbol);
      }
      BhLock lk;
      g_pending.erase(key);
      const auto it = g_records.find(key);
      if (it != g_records.end()) {
        if (it->second.context) {
          g_retired_contexts.push_back(std::move(it->second.context));
        }
        g_records.erase(it);
      }
    } else {
      BhOpLock op_lk;
      if (unhook_stub != nullptr) {
        if (!unhook_unloaded && !unhook_slots.empty() &&
            !plt_direct::allSlotsEqual(unhook_slots, unhook_previous)) {
          if (plt_direct::anySlotEquals(unhook_slots, unhook_previous)) {
            LOGW("bytehook: refusing to clobber third-party hook on %s in %s",
                 symbol, unhook_path.c_str());
            rc = -1;
          } else {
            LOGW(
                "bytehook: %s slot in %s overwritten externally, retiring task",
                symbol, unhook_path.c_str());
            retireTaskOpLocked(unhook_stub);
            stub_consumed = true;
            external_overwrite_done = true;
          }
        } else if (unhook_unloaded) {
          (void)pruneStaleBytehookElfsOpLocked(
              0, nullptr, unhook_has_other_live_on_bias ? 0 : unhook_load_bias);
          if (unhook_has_other_live_on_bias) {
            retireTaskOpLocked(unhook_stub);
          } else {
            rc = bytehook_unhook(unhook_stub);
          }
          stub_consumed = true;
        } else {
          refreshBytehookElfsOpLocked();
          rc = bytehook_unhook(unhook_stub);
          stub_consumed = true;
        }
      }
      still_hooked = !unhook_unloaded && !external_overwrite_done &&
                     anySlotStillHooked(unhook_slots, unhook_previous);
      BhLock lk;
      g_pending.erase(key);
      const auto it = g_records.find(key);
      if (stub_consumed && it != g_records.end()) {
        it->second.stub = nullptr;
      }
      if ((rc != 0 || still_hooked) && !unhook_unloaded) {
        LOGE("bytehook: pltHook %s unhook failed for %s", symbol,
             unhook_path.c_str());
        return false;
      }
      if (unhook_unloaded && !stale_evict_only) {
        LOGW("bytehook: %s image was unloaded, dropped hook record for %s",
             unhook_path.c_str(), symbol);
      }
      if (it != g_records.end()) {
        if (it->second.context) {
          g_retired_contexts.push_back(std::move(it->second.context));
        }
        g_records.erase(it);
      }
    }
    if (!stale_evict_only) {
      if (original) {
        __atomic_store_n(original, unhook_previous, __ATOMIC_RELEASE);
      }
      return true;
    }
    key = hookKey(*target, symbol);
  }

  if (!target_live || caller_path.empty()) {
    return false;
  }

  std::vector<std::pair<std::string, bytehook_stub_t>> stale_unhooks;
  {
    BhLock lk;
    for (const auto& entry : g_records) {
      const Record& rec = entry.second;
      if (rec.path == caller_path && rec.symbol == symbol &&
          g_pending.find(entry.first) == g_pending.end()) {
        stale_unhooks.emplace_back(entry.first, rec.stub);
      }
    }
  }
  for (const auto& item : stale_unhooks) {
    uintptr_t rec_base = 0;
    uintptr_t rec_bias = 0;
    dev_t rec_dev = 0;
    uint64_t rec_ino = 0;
    uint64_t rec_off = 0;
    {
      BhLock lk;
      auto it = g_records.find(item.first);
      if (it == g_records.end() ||
          g_pending.find(item.first) != g_pending.end()) {
        continue;
      }
      rec_base = it->second.base;
      rec_bias = it->second.load_bias;
      rec_dev = it->second.dev;
      rec_ino = it->second.inode;
      rec_off = it->second.file_offset;
    }
    const bool rec_live = elfscan::isImageStillLive(rec_base, rec_bias, rec_dev,
                                                    rec_ino, rec_off);
    if (rec_live) {
      continue;
    }
    bytehook_stub_t dead_stub = nullptr;
    bool has_other_live_on_bias = false;
    {
      BhLock lk;
      auto it = g_records.find(item.first);
      if (it == g_records.end() ||
          g_pending.find(item.first) != g_pending.end()) {
        continue;
      }
      g_pending.insert(item.first);
      dead_stub = it->second.stub;
      has_other_live_on_bias =
          !it->second.direct_patch &&
          hasOtherLiveRecordOnBiasLocked(rec_bias, item.first);
    }
    if (!safe_mode && dead_stub != nullptr) {
      BhOpLock op_lk;
      (void)pruneStaleBytehookElfsOpLocked(
          0, nullptr, has_other_live_on_bias ? 0 : rec_bias);
      if (has_other_live_on_bias) {
        retireTaskOpLocked(dead_stub);
      } else {
        (void)bytehook_unhook(dead_stub);
      }
      BhLock lk;
      g_pending.erase(item.first);
      auto it = g_records.find(item.first);
      if (it != g_records.end()) {
        it->second.stub = nullptr;
        if (it->second.context) {
          g_retired_contexts.push_back(std::move(it->second.context));
        }
        g_records.erase(it);
      }
    } else {
      BhLock lk;
      g_pending.erase(item.first);
      auto it = g_records.find(item.first);
      if (it != g_records.end()) {
        if (it->second.context) {
          g_retired_contexts.push_back(std::move(it->second.context));
        }
        g_records.erase(it);
      }
    }
  }

  const char* const bh_caller = isMainExecutableTarget(*target)
                                    ? BH_CONST_PATHNAME_APP_PROCESS
                                    : caller_path.c_str();

  if (process::pathHasDuplicateHeaderMapping(
          target->maps_path, target->base, target->file_offset,
          target->vma_start, target->vma_end, target->file_size) ||
      process::hasDuplicateBasenameHeaderMapping(
          target->linker_path, target->base, target->file_offset,
          target->vma_start, target->vma_end, target->file_size)) {
    LOGE("bytehook: pltHook %s refused because %s is loaded multiple times",
         symbol, target->maps_path ? target->maps_path : caller_path.c_str());
    return false;
  }

  const auto scan =
      elfscan::inspectSymbolSlots(target->base, target->load_bias, symbol);
  if (!scan.valid_elf || scan.has_invalid_relent || scan.android_packed_error ||
      scan.has_unresolved_plt_slots || !scan.nonzero_addend_slots.empty() ||
      scan.slots.empty() || scan.values.empty() ||
      scan.values.front() == nullptr) {
    LOGE("bytehook: pltHook %s has no valid resolved relocation slot in %s",
         symbol, caller_path.c_str());
    return false;
  }
  void* const pre_resolved = scan.values.front();
  for (void* v : scan.values) {
    if (v != pre_resolved) {
      LOGE("bytehook: slots for %s in %s have mismatched originals", symbol,
           caller_path.c_str());
      return false;
    }
  }

  {
    BhLock lk;
    if (g_records.find(key) != g_records.end()) {
      LOGE("bytehook: pltHook %s on %s is already hooked, unhook first", symbol,
           caller_path.c_str());
      return false;
    }
    if (g_pending.find(key) != g_pending.end()) {
      LOGE("bytehook: pltHook %s on %s is being installed", symbol,
           caller_path.c_str());
      return false;
    }
    g_pending.insert(key);
  }

  void* const prior_caller_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  const bool use_direct_patch =
      safe_mode || target->inode == 0 || scan.has_anon_slot_vma ||
      scan.has_compat_exec_slots || std::strchr(symbol, '@') != nullptr ||
      isLinkerTargetUnmatchedByBytehook(*target, caller_path);
  if (use_direct_patch) {
    void* direct_orig = pre_resolved;
    if (original) __atomic_store_n(original, direct_orig, __ATOMIC_RELEASE);
    if (plt_direct::patchScannedSlots(scan, replacement, true, &direct_orig)) {
      if (original && direct_orig != pre_resolved) {
        __atomic_store_n(original, direct_orig, __ATOMIC_RELEASE);
      }
      BhLock lk;
      g_pending.erase(key);
      g_records.emplace(
          key, Record{target->caller_base, target->base, target->load_bias,
                      target->dev, target->inode, target->file_offset,
                      caller_path, symbol, nullptr, direct_orig, replacement,
                      scan.slots, nullptr, true});
      return true;
    }
    if (original) {
      __atomic_store_n(original, prior_caller_orig, __ATOMIC_RELEASE);
    }
    BhLock lk;
    g_pending.erase(key);
    LOGE("bytehook: direct compat patch failed for %s in %s", symbol,
         caller_path.c_str());
    return false;
  }

  auto context = std::make_unique<HookContext>();
  context->caller_output.store(original, std::memory_order_release);

  bytehook_stub_t stub = nullptr;
  {
    BhOpLock op_lk;
    g_monitor_active.store(true, std::memory_order_release);
    refreshBytehookElfsOpLocked(target->load_bias, bh_caller);
    stub = bytehook_hook_single(bh_caller, nullptr, symbol, replacement,
                                bytehookHooked, context.get());
  }
  context->caller_output.store(nullptr, std::memory_order_release);
  if (!stub) {
    if (original) {
      __atomic_store_n(original, prior_caller_orig, __ATOMIC_RELEASE);
    }
    {
      BhLock lk;
      g_pending.erase(key);
      g_retired_contexts.push_back(std::move(context));
    }
    LOGE("bytehook: bytehook_hook_single failed for %s in %s", symbol,
         caller_path.c_str());
    return false;
  }

  void* resolved = context->latest_original.load(std::memory_order_acquire);
  const int status = context->status.load(std::memory_order_acquire);
  if (status != BYTEHOOK_STATUS_CODE_OK || !resolved) {
    LOGE("bytehook: pltHook %s has no matching relocation in %s (status=%d)",
         symbol, caller_path.c_str(), status);
    {
      BhOpLock op_lk;
      bytehook_unhook(stub);
    }
    if (original && !anySlotStillHooked(scan.slots, replacement)) {
      __atomic_store_n(original, prior_caller_orig, __ATOMIC_RELEASE);
    }
    {
      BhLock lk;
      g_pending.erase(key);
      g_retired_contexts.push_back(std::move(context));
    }
    return false;
  }

  if (original) __atomic_store_n(original, resolved, __ATOMIC_RELEASE);
  {
    BhLock lk;
    g_pending.erase(key);
    g_records.emplace(
        key, Record{target->caller_base, target->base, target->load_bias,
                    target->dev, target->inode, target->file_offset,
                    caller_path, symbol, stub, resolved, replacement,
                    scan.slots, std::move(context), false});
  }
  return true;
}

const PltBackendVtable kByteHookVtable = {
    kBackendAbiVersion, kCapSupportsUnhook, "bytehook",
    bytehookInit,       bytehookHook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::PltBackendVtable*
znn_plt_backend_query() {
  return &znn::hook::backend::kByteHookVtable;
}
