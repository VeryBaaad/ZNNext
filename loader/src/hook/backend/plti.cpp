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

#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <utility>

#include "hook/backend.h"
#include "hook/plt_direct_patch.h"
#include "hook/plt_elf_scan.h"
#include "log.h"
#include "process/self.h"

extern "C" {
#include <elf_util.h>
#include <plti.h>
bool __real_elfutil_get_vma_boundaries(const struct elf_image* elf,
                                       uintptr_t addr, uintptr_t* vma_start,
                                       size_t* vma_len);
bool __real_elfutil_get_addr_protection(const struct elf_image* elf,
                                        uintptr_t addr, int* out_prot);
}

namespace znn::hook::backend {
namespace {

struct PltiStashedVma {
  uintptr_t original_addr;
  uintptr_t backup_addr;
  size_t len;
  int original_prot;
};

struct PltiElfInfo {
  struct elf_image elf;
  const char* path;
  PltiStashedVma* stashed_vmas;
  size_t stashed_vma_count;
};

struct Record {
  uintptr_t caller_base = 0;
  uintptr_t base = 0;
  uintptr_t load_bias = 0;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t file_offset = 0;
  std::string path;
  std::string token;
  std::string symbol;
  void* replacement = nullptr;
  void* original = nullptr;
  std::vector<uintptr_t> slots;
  bool direct_patch = false;
};

pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
std::once_flag g_atfork_once;
bool g_atfork_ok = false;
bool g_initialized = false;
struct plti g_context;
std::map<std::string, Record> g_records;
std::set<uintptr_t> g_dead_bases;
std::map<std::pair<uintptr_t, uintptr_t>, size_t> g_active_vma_spans;

struct PltiLock {
  PltiLock() { pthread_mutex_lock(&g_mutex); }
  ~PltiLock() { pthread_mutex_unlock(&g_mutex); }
  PltiLock(const PltiLock&) = delete;
  PltiLock& operator=(const PltiLock&) = delete;
};

void pltiAtforkPrepare() { pthread_mutex_lock(&g_mutex); }
void pltiAtforkParent() { pthread_mutex_unlock(&g_mutex); }
void pltiAtforkChild() { pthread_mutex_unlock(&g_mutex); }

bool ensureAtforkRegistered() {
  std::call_once(g_atfork_once, [] {
    g_atfork_ok = (pthread_atfork(pltiAtforkPrepare, pltiAtforkParent,
                                  pltiAtforkChild) == 0);
    if (!g_atfork_ok) {
      LOGE("plti: pthread_atfork registration failed");
    }
  });
  return g_atfork_ok;
}

uintptr_t pageSize() {
  const long raw_ps = sysconf(_SC_PAGESIZE);
  return (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
             ? static_cast<uintptr_t>(raw_ps)
             : static_cast<uintptr_t>(4096);
}

uintptr_t pageOf(uintptr_t addr) { return addr & ~(pageSize() - 1); }

bool matchesTargetBase(const Record& rec, const PltTarget& target) {
  return rec.base == target.base ||
         (target.caller_base != 0 && (rec.caller_base == target.caller_base ||
                                      rec.base == target.caller_base));
}

bool isAddrInActivePltiStashedVmaLocked(uintptr_t base, uintptr_t addr) {
  if (addr == 0) return false;
  auto* infos = reinterpret_cast<PltiElfInfo*>(g_context.elf_infos);
  for (size_t i = 0; infos && i < g_context.elf_image_count; ++i) {
    if (infos[i].elf.base_addr_ != base || !infos[i].stashed_vmas) continue;
    for (size_t k = 0; k < infos[i].stashed_vma_count; ++k) {
      const uintptr_t sv_start = infos[i].stashed_vmas[k].original_addr;
      const uintptr_t sv_end = sv_start + infos[i].stashed_vmas[k].len;
      if (addr >= sv_start && addr < sv_end) return true;
    }
  }
  for (const auto& entry : g_active_vma_spans) {
    if (entry.first.first != base) continue;
    const uintptr_t span_start = entry.first.second;
    const uintptr_t span_end = span_start + entry.second;
    if (addr >= span_start && addr < span_end) return true;
  }
  return false;
}

bool hasActiveDirectPatchOnImageOrPagesLocked(
    uintptr_t base, const std::vector<uintptr_t>& slots) {
  for (const auto& entry : g_records) {
    const Record& rec = entry.second;
    if (!rec.direct_patch) continue;
    if (rec.base == base) return true;
    for (uintptr_t a : slots) {
      const uintptr_t pa = pageOf(a);
      for (uintptr_t b : rec.slots) {
        if (pageOf(b) == pa) return true;
      }
    }
  }
  return false;
}

bool hasOtherDirectRecordOnStashedVmaLocked(uintptr_t base,
                                            const std::string& exclude_key) {
  auto* infos = reinterpret_cast<PltiElfInfo*>(g_context.elf_infos);
  if (!infos) return false;
  for (size_t i = 0; i < g_context.elf_image_count; ++i) {
    if (infos[i].elf.base_addr_ != base || !infos[i].stashed_vmas) continue;
    for (size_t k = 0; k < infos[i].stashed_vma_count; ++k) {
      const uintptr_t sv_start = infos[i].stashed_vmas[k].original_addr;
      const uintptr_t sv_end = sv_start + infos[i].stashed_vmas[k].len;
      for (const auto& entry : g_records) {
        if (entry.first == exclude_key || !entry.second.direct_patch) continue;
        for (uintptr_t s : entry.second.slots) {
          if (s >= sv_start && s < sv_end) return true;
        }
      }
    }
  }
  return false;
}

bool restoreUnusedStashedVmasLocked(uintptr_t base) {
  auto* infos = reinterpret_cast<PltiElfInfo*>(g_context.elf_infos);
  if (!infos) return true;
  bool all_ok = true;
  for (size_t i = 0; i < g_context.elf_image_count; ++i) {
    PltiElfInfo& info = infos[i];
    if (info.elf.base_addr_ != base || !info.stashed_vmas) continue;
    for (size_t k = 0; k < info.stashed_vma_count;) {
      PltiStashedVma& sv = info.stashed_vmas[k];
      const uintptr_t sv_end = sv.original_addr + sv.len;
      bool in_use = false;
      for (size_t h = 0; h < g_context.hook_count; ++h) {
        const uintptr_t addr =
            reinterpret_cast<uintptr_t>(g_context.hooks[h].address);
        if (addr >= sv.original_addr && addr < sv_end) {
          in_use = true;
          break;
        }
      }
      if (!in_use) {
        for (const auto& entry : g_records) {
          for (uintptr_t s : entry.second.slots) {
            if (s >= sv.original_addr && s < sv_end) {
              in_use = true;
              break;
            }
          }
          if (in_use) break;
        }
      }
      if (in_use) {
        ++k;
        continue;
      }
      if (mremap(reinterpret_cast<void*>(sv.backup_addr), sv.len, sv.len,
                 MREMAP_FIXED | MREMAP_MAYMOVE,
                 reinterpret_cast<void*>(sv.original_addr)) == MAP_FAILED) {
        all_ok = false;
        ++k;
        continue;
      }
      if (k + 1 < info.stashed_vma_count) {
        memmove(&info.stashed_vmas[k], &info.stashed_vmas[k + 1],
                (info.stashed_vma_count - k - 1) * sizeof(PltiStashedVma));
      }
      --info.stashed_vma_count;
      if (info.stashed_vma_count == 0) {
        free(info.stashed_vmas);
        info.stashed_vmas = nullptr;
      }
    }
  }
  return all_ok;
}

bool tokenHasActiveHooksLocked(const char* token) {
  if (!token) return false;
  for (size_t i = 0; i < g_context.hook_count; ++i) {
    if (g_context.hooks[i].lib_name &&
        strcmp(g_context.hooks[i].lib_name, token) == 0) {
      return true;
    }
  }
  return false;
}

void releaseElfInfoLocked(uintptr_t base, bool unmap_backups) {
  auto* infos = reinterpret_cast<PltiElfInfo*>(g_context.elf_infos);
  if (!infos) return;
  for (size_t i = 0; i < g_context.elf_image_count;) {
    PltiElfInfo& info = infos[i];
    if (info.elf.base_addr_ != base || tokenHasActiveHooksLocked(info.path)) {
      ++i;
      continue;
    }
    if (!unmap_backups && info.stashed_vma_count != 0) {
      ++i;
      continue;
    }
    if (unmap_backups && info.stashed_vmas) {
      for (size_t k = 0; k < info.stashed_vma_count; ++k) {
        if (info.stashed_vmas[k].backup_addr != 0 &&
            info.stashed_vmas[k].len != 0) {
          (void)munmap(
              reinterpret_cast<void*>(info.stashed_vmas[k].backup_addr),
              info.stashed_vmas[k].len);
        }
      }
    }
    free(info.stashed_vmas);
    free(const_cast<char*>(info.path));
    if (i + 1 < g_context.elf_image_count) {
      memmove(&infos[i], &infos[i + 1],
              (g_context.elf_image_count - i - 1) * sizeof(PltiElfInfo));
    }
    --g_context.elf_image_count;
  }
  if (g_context.elf_image_count == 0) {
    free(g_context.elf_infos);
    g_context.elf_infos = nullptr;
  }
}

void unmapAllStashedBackupsLocked() {
  auto* infos = reinterpret_cast<PltiElfInfo*>(g_context.elf_infos);
  if (!infos) return;
  for (size_t i = 0; i < g_context.elf_image_count; ++i) {
    if (!infos[i].stashed_vmas) continue;
    for (size_t k = 0; k < infos[i].stashed_vma_count; ++k) {
      if (infos[i].stashed_vmas[k].backup_addr != 0 &&
          infos[i].stashed_vmas[k].len != 0) {
        (void)munmap(
            reinterpret_cast<void*>(infos[i].stashed_vmas[k].backup_addr),
            infos[i].stashed_vmas[k].len);
      }
    }
  }
}

void pruneRecordedVmaSpans(uintptr_t base) {
  for (auto it = g_active_vma_spans.begin(); it != g_active_vma_spans.end();) {
    if (it->first.first != base) {
      ++it;
      continue;
    }
    const uintptr_t span_start = it->first.second;
    const uintptr_t span_end = span_start + it->second;
    bool in_use = false;
    for (size_t i = 0; i < g_context.hook_count; ++i) {
      const uintptr_t slot =
          reinterpret_cast<uintptr_t>(g_context.hooks[i].address);
      if (slot >= span_start && slot < span_end) {
        in_use = true;
        break;
      }
    }
    if (!in_use) {
      auto* infos = reinterpret_cast<PltiElfInfo*>(g_context.elf_infos);
      for (size_t i = 0; infos && i < g_context.elf_image_count; ++i) {
        if (infos[i].elf.base_addr_ != base || !infos[i].stashed_vmas) continue;
        for (size_t k = 0; k < infos[i].stashed_vma_count; ++k) {
          const uintptr_t sv_start = infos[i].stashed_vmas[k].original_addr;
          const uintptr_t sv_end = sv_start + infos[i].stashed_vmas[k].len;
          if (sv_start < span_end && sv_end > span_start) {
            in_use = true;
            break;
          }
        }
        if (in_use) break;
      }
    }
    if (!in_use) {
      it = g_active_vma_spans.erase(it);
    } else {
      ++it;
    }
  }
}

void maybeResetContextIfEmptyLocked(bool only_if_dead_bases = false) {
  if (!g_records.empty() || g_context.hook_count != 0) return;
  if (only_if_dead_bases && g_dead_bases.empty()) return;
  unmapAllStashedBackupsLocked();
  (void)plti_deinit(&g_context);
  memset(&g_context, 0, sizeof(g_context));
  g_initialized = false;
  g_active_vma_spans.clear();
  g_dead_bases.clear();
}

void purgeDeadHooksLocked(const std::string& token, const char* symbol,
                          uintptr_t base) {
  size_t write_idx = 0;
  for (size_t i = 0; i < g_context.hook_count; ++i) {
    struct plti_hook& h = g_context.hooks[i];
    if (h.lib_name && h.name && strcmp(h.lib_name, token.c_str()) == 0 &&
        strcmp(h.name, symbol) == 0) {
      free(const_cast<char*>(h.lib_name));
      free(const_cast<char*>(h.name));
      continue;
    }
    if (write_idx != i) {
      g_context.hooks[write_idx] = h;
    }
    ++write_idx;
  }
  g_context.hook_count = write_idx;
  releaseElfInfoLocked(base, true);
  pruneRecordedVmaSpans(base);

  if (g_records.empty() && g_context.hook_count == 0) {
    maybeResetContextIfEmptyLocked(false);
  } else if (tokenHasActiveHooksLocked(token.c_str())) {
    g_dead_bases.insert(base);
  } else {
    g_dead_bases.erase(base);
  }
}

const char* baseName(const char* path) {
  if (!path) return "";
  const char* slash = strrchr(path, '/');
  return slash ? slash + 1 : path;
}

bool isCriticalRuntimeImage(const PltTarget& target) {
  const char* candidates[2] = {baseName(target.linker_path),
                               baseName(target.maps_path)};
  for (const char* name : candidates) {
    if (!name || !name[0]) continue;
    if (strcmp(name, "libc.so") == 0 || strcmp(name, "libdl.so") == 0 ||
        strcmp(name, "ld-android.so") == 0 || strcmp(name, "linker") == 0 ||
        strcmp(name, "linker64") == 0 || strcmp(name, "libzn_loader.so") == 0 ||
        strcmp(name, "libzn_plt_plti.so") == 0) {
      return true;
    }
  }
  return false;
}

std::string uniqueLibToken(uintptr_t base) {
  char buf[64];
  snprintf(buf, sizeof(buf), "znn_plti_0x%" PRIxPTR "_", base);
  return buf;
}

std::string recordKey(const PltTarget& target, const char* symbol) {
  std::string key = std::to_string(target.base);
  key += '\x01';
  key += symbol;
  return key;
}

bool ensureContextLocked() {
  if (g_initialized) return true;
  if (!plti_init(&g_context)) {
    LOGE("plti: plti_init failed");
    return false;
  }
  g_initialized = true;
  return true;
}

bool pltiInit() {
  ensureAtforkRegistered();
  PltiLock lk;
  return ensureContextLocked();
}

bool hasNegativeLoadBias(uintptr_t base) {
  int prot = 0;
  if (!process::findMemoryProtection(base, sizeof(ElfW(Ehdr)), &prot, nullptr,
                                     false) ||
      (prot & PROT_READ) == 0) {
    return false;
  }
  const auto* eh = reinterpret_cast<const ElfW(Ehdr)*>(base);
  if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
      eh->e_phentsize != sizeof(ElfW(Phdr)) || eh->e_phnum == 0) {
    return false;
  }
  size_t ph_bytes = 0;
  uintptr_t ph_addr = 0;
  if (__builtin_mul_overflow(static_cast<size_t>(eh->e_phnum),
                             sizeof(ElfW(Phdr)), &ph_bytes) ||
      __builtin_add_overflow(base, static_cast<uintptr_t>(eh->e_phoff),
                             &ph_addr) ||
      !process::findMemoryProtection(ph_addr, ph_bytes, &prot, nullptr,
                                     false) ||
      (prot & PROT_READ) == 0) {
    return false;
  }
  const auto* ph = reinterpret_cast<const ElfW(Phdr)*>(ph_addr);
  for (ElfW(Half) i = 0; i < eh->e_phnum; ++i) {
    if (ph[i].p_type == PT_LOAD && ph[i].p_offset == 0) {
      return base < static_cast<uintptr_t>(ph[i].p_vaddr);
    }
  }
  return false;
}

void restoreRelroSiblingPagesLocked(uintptr_t base) {
  auto* infos = reinterpret_cast<PltiElfInfo*>(g_context.elf_infos);
  if (!infos) return;
  for (size_t i = 0; i < g_context.elf_image_count; ++i) {
    if (infos[i].elf.base_addr_ != base || !infos[i].stashed_vmas) continue;
    for (size_t k = 0; k < infos[i].stashed_vma_count; ++k) {
      const PltiStashedVma& sv = infos[i].stashed_vmas[k];
      if (sv.original_addr != 0 && sv.len != 0 &&
          (sv.original_prot & PROT_WRITE) == 0) {
        (void)mprotect(reinterpret_cast<void*>(sv.original_addr), sv.len,
                       sv.original_prot);
      }
    }
  }
}

bool samePltiInstance(const Record& rec, const PltTarget& target,
                      const std::string& caller_path, bool image_live) {
  if (!image_live || rec.base != target.base ||
      rec.load_bias != target.load_bias) {
    return false;
  }
  if (rec.inode == 0 && target.inode == 0) {
    return rec.path == caller_path;
  }
  if (rec.inode == 0 || target.inode == 0) return false;
  return rec.dev == target.dev && rec.inode == target.inode &&
         rec.file_offset == target.file_offset;
}

void pruneDeadRecordsForBaseLocked(const PltTarget& target,
                                   const std::string& caller_path,
                                   bool image_live, const char* keep_symbol) {
  std::vector<std::string> dead_keys;
  for (const auto& entry : g_records) {
    const Record& rec = entry.second;
    if (rec.base != target.base) continue;
    if (keep_symbol && rec.symbol == keep_symbol) continue;
    if (!samePltiInstance(rec, target, caller_path, image_live)) {
      dead_keys.push_back(entry.first);
    }
  }
  for (const std::string& dk : dead_keys) {
    auto it = g_records.find(dk);
    if (it == g_records.end()) continue;
    const std::string dead_token = it->second.token;
    const std::string dead_sym = it->second.symbol;
    const uintptr_t dead_base = it->second.base;
    g_records.erase(it);
    purgeDeadHooksLocked(dead_token, dead_sym.c_str(), dead_base);
  }
}

void removeMatchingPltiHookEntriesLocked(const std::string& token,
                                         const char* symbol) {
  if (!g_context.hooks) return;
  size_t write_idx = 0;
  for (size_t i = 0; i < g_context.hook_count; ++i) {
    struct plti_hook& h = g_context.hooks[i];
    if (h.lib_name && h.name && strcmp(h.lib_name, token.c_str()) == 0 &&
        strcmp(h.name, symbol) == 0) {
      free(const_cast<char*>(h.lib_name));
      free(const_cast<char*>(h.name));
      continue;
    }
    if (write_idx != i) {
      g_context.hooks[write_idx] = h;
    }
    ++write_idx;
  }
  if (write_idx < g_context.hook_count) {
    memset(&g_context.hooks[write_idx], 0,
           (g_context.hook_count - write_idx) * sizeof(struct plti_hook));
  }
  g_context.hook_count = write_idx;
}

void rollbackFailedAddHookLocked(const std::string& token, const char* symbol,
                                 uintptr_t base) {
  removeMatchingPltiHookEntriesLocked(token, symbol);
  restoreRelroSiblingPagesLocked(base);
  (void)restoreUnusedStashedVmasLocked(base);
  pruneRecordedVmaSpans(base);
  releaseElfInfoLocked(base, false);
}

bool pltiHook(const PltTarget* target, const char* symbol, void* replacement,
              void** original) {
  if (!target || target->base == 0 || !symbol || !symbol[0] || !replacement) {
    return false;
  }
  if (!ensureAtforkRegistered()) {
    return false;
  }
  if (!process::isSingleThreadedSelf()) {
    LOGE("plti: pltHook %s refused in multi-threaded process", symbol);
    return false;
  }
  if (isCriticalRuntimeImage(*target)) {
    LOGE("plti: pltHook %s refused on critical runtime library %s", symbol,
         target->linker_path ? target->linker_path : "(unknown)");
    return false;
  }

  const std::string caller_path =
      (target->linker_path && target->linker_path[0])
          ? target->linker_path
          : ((target->maps_path && target->maps_path[0]) ? target->maps_path
                                                         : "");
  const bool has_target_identity =
      (target->maps_path && target->maps_path[0]) ||
      (target->linker_path && target->linker_path[0]);
  std::string key = recordKey(*target, symbol);
  const bool image_live =
      has_target_identity &&
      elfscan::isImageStillLive(target->base, target->load_bias, target->dev,
                                target->inode, target->file_offset);
  PltiLock lk;
  if (!ensureContextLocked()) return false;

  pruneDeadRecordsForBaseLocked(*target, caller_path, image_live, symbol);

  if (target->caller_base != 0 && target->caller_base != target->base) {
    for (auto scan_it = g_records.begin(); scan_it != g_records.end();
         ++scan_it) {
      const Record& scan_rec = scan_it->second;
      if (scan_rec.symbol != symbol) continue;
      if (scan_rec.base != target->caller_base &&
          scan_rec.caller_base != target->caller_base) {
        continue;
      }
      if (samePltiInstance(scan_rec, *target, caller_path, image_live)) {
        continue;
      }
      const std::string dead_token = scan_rec.token;
      const uintptr_t dead_base = scan_rec.base;
      void* const previous = scan_rec.replacement;
      void* const rec_orig = scan_rec.original;
      g_records.erase(scan_it);
      purgeDeadHooksLocked(dead_token, symbol, dead_base);
      if (replacement == rec_orig) {
        if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
        return true;
      }
      break;
    }
  }

  auto it = g_records.find(key);
  if (it == g_records.end()) {
    for (auto scan_it = g_records.begin(); scan_it != g_records.end();
         ++scan_it) {
      if (scan_it->second.symbol == symbol &&
          matchesTargetBase(scan_it->second, *target) &&
          !samePltiInstance(scan_it->second, *target, caller_path,
                            image_live)) {
        it = scan_it;
        key = scan_it->first;
        break;
      }
    }
  }
  if (it != g_records.end()) {
    Record& rec = it->second;
    const bool same_instance =
        samePltiInstance(rec, *target, caller_path, image_live);
    if (!same_instance) {
      const std::string dead_token = rec.token;
      const uintptr_t dead_base = rec.base;
      void* const previous = rec.replacement;
      void* const rec_orig = rec.original;
      g_records.erase(it);
      purgeDeadHooksLocked(dead_token, symbol, dead_base);
      if (replacement == rec_orig) {
        if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
        return true;
      }
      if (!image_live) return false;
      key = recordKey(*target, symbol);
    } else {
      if (replacement != rec.original) {
        LOGE("plti: pltHook %s on base %p is already hooked, unhook first",
             symbol, reinterpret_cast<void*>(target->base));
        return false;
      }
      if (target->caller_base != 0 && target->caller_base != rec.caller_base &&
          target->caller_base != rec.base) {
        LOGE("plti: refusing unhook of %s on %p via interior caller base %p",
             symbol, reinterpret_cast<void*>(rec.base),
             reinterpret_cast<void*>(target->caller_base));
        return false;
      }
      if (rec.direct_patch) {
        if (!rec.slots.empty() &&
            !plt_direct::allSlotsEqual(rec.slots, rec.replacement)) {
          if (plt_direct::anySlotEquals(rec.slots, rec.replacement)) {
            LOGW(
                "plti: %s slot modified by another hooker, refusing unhook "
                "overwrite",
                symbol);
            return false;
          }
        } else if (!plt_direct::restoreSlots(rec.slots, rec.original,
                                             rec.replacement, true)) {
          LOGE("plti: direct unhook restore failed for %s", symbol);
          return false;
        }
        const uintptr_t rec_base = rec.base;
        void* const previous = rec.replacement;
        g_records.erase(it);
        if (!restoreUnusedStashedVmasLocked(rec_base)) {
          g_dead_bases.insert(rec_base);
        }
        pruneRecordedVmaSpans(rec_base);
        releaseElfInfoLocked(rec_base, false);
        maybeResetContextIfEmptyLocked(true);
        if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
        return true;
      }
      if (rec.slots.empty() ||
          !plt_direct::allSlotsEqual(rec.slots, rec.replacement)) {
        LOGW(
            "plti: %s slot modified by another hooker, refusing unhook "
            "overwrite",
            symbol);
        return false;
      }

      // If another direct_patch hook still lives on a stashed VMA of this
      // image, restore our slot in-place and keep the stashed VMA until all
      // direct_patch hooks on it are also removed.
      if (hasOtherDirectRecordOnStashedVmaLocked(rec.base, key)) {
        if (!plt_direct::restoreSlots(rec.slots, rec.original, rec.replacement,
                                      true)) {
          LOGE("plti: shared-VMA unhook restore failed for %s", symbol);
          return false;
        }
        const uintptr_t rec_base = rec.base;
        const std::string rec_token = rec.token;
        void* const previous = rec.replacement;
        removeMatchingPltiHookEntriesLocked(rec_token, symbol);
        g_records.erase(it);
        if (!restoreUnusedStashedVmasLocked(rec_base)) {
          g_dead_bases.insert(rec_base);
        }
        pruneRecordedVmaSpans(rec_base);
        releaseElfInfoLocked(rec_base, false);
        if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
        return true;
      }

      std::vector<size_t> matching_indices;
      if (g_context.hooks) {
        for (size_t i = 0; i < g_context.hook_count; ++i) {
          if (g_context.hooks[i].lib_name && g_context.hooks[i].name &&
              strcmp(g_context.hooks[i].lib_name, rec.token.c_str()) == 0 &&
              strcmp(g_context.hooks[i].name, symbol) == 0) {
            matching_indices.push_back(i);
          }
        }
      }
      void* restore = rec.original;
      struct plti_hook* const prev_hooks = g_context.hooks;
      const size_t prev_count = g_context.hook_count;
      if (!plti_remove_hook(&g_context, rec.token.c_str(), symbol, &restore)) {
        const uintptr_t rec_base = rec.base;
        void* const previous = rec.replacement;
        if (g_context.hooks != prev_hooks ||
            g_context.hook_count != prev_count) {
          g_dead_bases.insert(rec_base);
          g_records.erase(it);
          pruneRecordedVmaSpans(rec_base);
          releaseElfInfoLocked(rec_base, false);
          maybeResetContextIfEmptyLocked(true);
          LOGW(
              "plti: plti_remove_hook VMA restore failed for %s; slots "
              "already restored, dropping record",
              symbol);
          if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
          return true;
        }
        if (g_context.hooks && !matching_indices.empty()) {
          const auto maps = process::parseMaps("self");
          size_t first_still_hooked = matching_indices.back();
          for (size_t idx : matching_indices) {
            const uintptr_t hook_addr =
                reinterpret_cast<uintptr_t>(g_context.hooks[idx].address);
            if (elfscan::isReadableDataSlotInMaps(maps, hook_addr, nullptr,
                                                  true) &&
                __atomic_load_n(reinterpret_cast<void**>(hook_addr),
                                __ATOMIC_ACQUIRE) == rec.replacement) {
              first_still_hooked = idx;
              break;
            }
          }
          size_t write_idx = 0;
          size_t match_pos = 0;
          for (size_t i = 0; i < g_context.hook_count; ++i) {
            if (match_pos < matching_indices.size() &&
                matching_indices[match_pos] == i) {
              ++match_pos;
              if (i >= first_still_hooked) {
                free(const_cast<char*>(g_context.hooks[i].lib_name));
                free(const_cast<char*>(g_context.hooks[i].name));
              }
              continue;
            }
            if (write_idx != i) {
              g_context.hooks[write_idx] = g_context.hooks[i];
            }
            ++write_idx;
          }
          if (write_idx < g_context.hook_count) {
            memset(
                &g_context.hooks[write_idx], 0,
                (g_context.hook_count - write_idx) * sizeof(struct plti_hook));
          }
          g_context.hook_count = write_idx;
        }
        std::vector<uintptr_t> remaining_slots =
            plt_direct::filterSlotsEqual(rec.slots, rec.replacement);
        g_dead_bases.insert(rec_base);
        if (remaining_slots.empty() ||
            plt_direct::restoreSlots(remaining_slots, rec.original,
                                     rec.replacement, true)) {
          g_records.erase(it);
          pruneRecordedVmaSpans(rec_base);
          releaseElfInfoLocked(rec_base, false);
          maybeResetContextIfEmptyLocked(true);
          if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
          return true;
        }
        rec.slots = std::move(remaining_slots);
        rec.direct_patch = true;
        pruneRecordedVmaSpans(rec_base);
        releaseElfInfoLocked(rec_base, false);
        LOGE("plti: plti_remove_hook failed for %s", symbol);
        return false;
      }
      void* const previous = rec.replacement;
      const uintptr_t rec_base = rec.base;
      g_records.erase(it);
      pruneRecordedVmaSpans(rec_base);
      releaseElfInfoLocked(rec_base, false);
      maybeResetContextIfEmptyLocked(true);
      if (original) __atomic_store_n(original, previous, __ATOMIC_RELEASE);
      return true;
    }
  }

  if (!image_live) return false;

  if (g_dead_bases.find(target->base) != g_dead_bases.end()) {
    LOGE("plti: base %p has stale unloaded image metadata, refusing re-hook",
         reinterpret_cast<void*>(target->base));
    return false;
  }
  if (hasNegativeLoadBias(target->base)) {
    LOGE("plti: base %p has negative load_bias, unsupported by plti",
         reinterpret_cast<void*>(target->base));
    return false;
  }

  const auto scan =
      elfscan::inspectSymbolSlots(target->base, target->load_bias, symbol);
  if (scan.has_android_packed_relocs || scan.android_packed_error) {
    LOGE(
        "plti: pltHook %s refused because target image uses APS2 packed "
        "relocations",
        symbol);
    return false;
  }
  if (!scan.valid_elf || scan.has_invalid_relent ||
      scan.has_unresolved_plt_slots || !scan.nonzero_addend_slots.empty() ||
      scan.slots.empty() || scan.values.empty() ||
      scan.values.front() == nullptr) {
    LOGE("plti: no valid resolved relocation slot for %s at base %p", symbol,
         reinterpret_cast<void*>(target->base));
    return false;
  }
  void* const pre_resolved = scan.values.front();
  for (void* v : scan.values) {
    if (v != pre_resolved) {
      LOGE("plti: conflicting relocation slots for %s at base %p", symbol,
           reinterpret_cast<void*>(target->base));
      return false;
    }
  }

  bool has_external_anon_vma = false;
  if (scan.has_anon_slot_vma) {
    const auto maps = process::parseMaps("self");
    for (uintptr_t s : scan.slots) {
      if (isAddrInActivePltiStashedVmaLocked(target->base, s)) continue;
      for (const auto& m : maps) {
        if (s < m.start || s >= m.end) continue;
        if (m.inode == 0 || m.path.empty() || m.path[0] == '[') {
          has_external_anon_vma = true;
        }
        break;
      }
    }
  }

  void* const prior_orig =
      original ? __atomic_load_n(original, __ATOMIC_ACQUIRE) : nullptr;
  if (original) __atomic_store_n(original, pre_resolved, __ATOMIC_RELEASE);

  const bool use_direct_patch =
      target->inode == 0 || has_external_anon_vma ||
      scan.has_compat_exec_slots || scan.slots.size() > 1 ||
      scan.has_non_jmprel_slots || strchr(symbol, '@') != nullptr ||
      hasActiveDirectPatchOnImageOrPagesLocked(target->base, scan.slots) ||
      (sizeof(void*) == 8 && scan.valid_elf && !scan.has_pltrel &&
       (scan.has_rela || !scan.uncompressed_slots.empty()));

  if (use_direct_patch) {
    if (!plt_direct::patchScannedSlots(scan, replacement, true)) {
      if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
      LOGE("plti: direct patch failed for %s", symbol);
      return false;
    }
    g_records[key] = Record{target->caller_base,
                            target->base,
                            target->load_bias,
                            target->dev,
                            target->inode,
                            target->file_offset,
                            caller_path,
                            "",
                            symbol,
                            replacement,
                            pre_resolved,
                            scan.slots,
                            true};
    return true;
  }

  const std::string token = uniqueLibToken(target->base);
  if (!plti_add_manual_lib(&g_context, token.c_str(), target->base)) {
    if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    LOGE("plti: no ELF image at base %p",
         reinterpret_cast<void*>(target->base));
    return false;
  }

  void* backup = nullptr;
  if (!plti_add_hook(&g_context, token.c_str(), symbol, replacement, &backup)) {
    auto still_hooked_slots =
        plt_direct::filterSlotsEqual(scan.slots, replacement);
    if (!still_hooked_slots.empty() &&
        plt_direct::restoreSlots(still_hooked_slots, pre_resolved, replacement,
                                 true)) {
      still_hooked_slots.clear();
    }
    if (original && still_hooked_slots.empty()) {
      __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    }
    rollbackFailedAddHookLocked(token, symbol, target->base);
    LOGE("plti: plti_add_hook failed for %s", symbol);
    return false;
  }
  if (!backup) {
    if (original) __atomic_store_n(original, prior_orig, __ATOMIC_RELEASE);
    rollbackFailedAddHookLocked(token, symbol, target->base);
    LOGE("plti: no matching relocation for %s at base %p", symbol,
         reinterpret_cast<void*>(target->base));
    return false;
  }

  restoreRelroSiblingPagesLocked(target->base);
  Record rec;
  rec.caller_base = target->caller_base;
  rec.base = target->base;
  rec.load_bias = target->load_bias;
  rec.dev = target->dev;
  rec.inode = target->inode;
  rec.file_offset = target->file_offset;
  rec.path = caller_path;
  rec.token = token;
  rec.symbol = symbol;
  rec.replacement = replacement;
  rec.original = pre_resolved;
  rec.slots = scan.slots;
  g_records.emplace(key, std::move(rec));
  if (original) __atomic_store_n(original, pre_resolved, __ATOMIC_RELEASE);
  return true;
}

const PltBackendVtable kPltiVtable = {
    kBackendAbiVersion,
    kCapSupportsUnhook | kCapRequiresSingleThread,
    "plti",
    pltiInit,
    pltiHook,
};

}  // namespace
}  // namespace znn::hook::backend

extern "C" bool __wrap_elfutil_get_addr_protection(const struct elf_image* elf,
                                                   uintptr_t addr,
                                                   int* out_prot) {
  if (!out_prot) return false;
  int live_prot = 0;
  if (znn::process::findMemoryProtection(addr, sizeof(void*), &live_prot,
                                         nullptr, true)) {
    *out_prot = live_prot;
    return true;
  }
  return __real_elfutil_get_addr_protection(elf, addr, out_prot);
}

extern "C" bool __wrap_elfutil_get_vma_boundaries(const struct elf_image* elf,
                                                  uintptr_t addr,
                                                  uintptr_t* vma_start,
                                                  size_t* vma_len) {
  using znn::hook::backend::g_active_vma_spans;
  if (!elf || !vma_start || !vma_len || !elf->header_ ||
      !elf->program_header_ || elf->header_->e_phnum == 0) {
    return false;
  }

  const uintptr_t base = elf->base_addr_;
  for (const auto& entry : g_active_vma_spans) {
    if (entry.first.first != base) continue;
    const uintptr_t span_start = entry.first.second;
    const uintptr_t span_end = span_start + entry.second;
    if (addr >= span_start && addr < span_end) {
      *vma_start = span_start;
      *vma_len = entry.second;
      return true;
    }
  }

  const auto maps = znn::process::parseMaps("self");
  for (const auto& m : maps) {
    if (addr < m.start || addr >= m.end) continue;
    if (!m.is_private || (m.perms & PROT_READ) == 0 ||
        (m.perms & PROT_WRITE) != 0 || m.end <= m.start) {
      return false;
    }
    const size_t len = static_cast<size_t>(m.end - m.start);
    g_active_vma_spans[std::make_pair(base, m.start)] = len;
    *vma_start = m.start;
    *vma_len = len;
    return true;
  }

  return __real_elfutil_get_vma_boundaries(elf, addr, vma_start, vma_len);
}

extern "C" __attribute__((visibility("default")))
const znn::hook::backend::PltBackendVtable*
znn_plt_backend_query() {
  return &znn::hook::backend::kPltiVtable;
}
