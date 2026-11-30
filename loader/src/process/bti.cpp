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

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <sys/auxv.h>
#endif

#include <atomic>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "hook/prologue_checks.h"
#include "process/internal.h"
#include "process/self.h"
#include "process/syscall.h"

namespace znn::process {

namespace detail {

std::mutex g_bti_mutex;
std::map<uintptr_t, CodePageState> g_bti_pages;
std::atomic<uint64_t> g_prot_epoch{0};

#if defined(__aarch64__)
namespace {

std::atomic<int> g_cpu_bti_cached{-1};

int initCpuBtiCache() {
  const int val = (getauxval(AT_HWCAP2) & HWCAP2_BTI) != 0 ? 1 : 0;
  g_cpu_bti_cached.store(val, std::memory_order_release);
  return val;
}

const int g_cpu_bti_eager_init = initCpuBtiCache();

CodePageState& cacheProbedBtiLocked(uintptr_t page, dev_t dev, uint64_t inode,
                                    uint64_t poff, bool has_bti) {
  CodePageState& st = g_bti_pages[page];
  if (st.active_writers == 0) {
    if (btiIdentityChanged(st, dev, inode, poff)) st = CodePageState{};
    st.dev = dev;
    st.inode = inode;
    st.offset = poff;
    st.has_identity = (inode != 0);
    st.bti_probed = true;
    if (has_bti) st.had_bti = true;
  } else if (has_bti && !btiIdentityChanged(st, dev, inode, poff)) {
    st.bti_probed = true;
    st.had_bti = true;
  }
  return st;
}

}  // namespace

bool cpuSupportsArm64Bti() {
  (void)g_cpu_bti_eager_init;
  const int cached = g_cpu_bti_cached.load(std::memory_order_acquire);
  if (cached >= 0) return cached != 0;
  return initCpuBtiCache() != 0;
}

EntryBtiKind classifyArm64BtiLandingPad(uint32_t insn) {
  if (insn == 0xd50324dfu) return EntryBtiKind::kBtiJC;
  if (insn == 0xd503249fu) return EntryBtiKind::kBtiJ;
  if (insn == 0xd503245fu || insn == 0xd503233fu || insn == 0xd503237fu) {
    return EntryBtiKind::kBtiC;
  }
  return EntryBtiKind::kNone;
}

bool satisfiesEntryBtiKind(EntryBtiKind orig_kind, EntryBtiKind new_kind) {
  if (new_kind == EntryBtiKind::kNone) return false;
  if (new_kind == EntryBtiKind::kBtiJC) return true;
  if (orig_kind == EntryBtiKind::kBtiJC) return false;
  if (orig_kind == EntryBtiKind::kBtiJ) return new_kind == EntryBtiKind::kBtiJ;
  return new_kind == EntryBtiKind::kBtiC;
}

bool isArm64BtiJumpLandingPad(uint32_t insn) {
  return insn == 0xD503249Fu || insn == 0xD50324DFu;
}

bool mappingHasArm64Bti(uintptr_t addr) {
  if (!cpuSupportsArm64Bti()) return false;
  const int fd = open("/proc/self/smaps", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;

  bool in_target = false;
  bool has_bti = false;
  bool done = false;
  std::string carry;
  std::string line_buf;
  char chunk[8192];

  auto process_line = [&](const char* line_ptr, size_t line_len) -> bool {
    line_buf.assign(line_ptr, line_len);
    uintptr_t start = 0;
    uintptr_t end = 0;
    char perms[8] = {0};
    if (sscanf(line_buf.c_str(), "%" SCNxPTR "-%" SCNxPTR " %7s", &start, &end,
               perms) == 3 &&
        (perms[0] == 'r' || perms[0] == '-') &&
        (perms[3] == 'p' || perms[3] == 's')) {
      if (in_target || start > addr) return true;
      in_target = (addr >= start && addr < end);
      return false;
    }
    if (in_target && strncmp(line_buf.c_str(), "VmFlags:", 8) == 0) {
      const char* p = line_buf.c_str() + 8;
      while (*p) {
        while (*p == ' ' || *p == '\t') ++p;
        const char* tok = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') ++p;
        if (p - tok == 2 && tok[0] == 'b' && tok[1] == 't') {
          has_bti = true;
          break;
        }
        if (*p == '\n' || *p == '\r') break;
      }
      return true;
    }
    return false;
  };

  while (!done) {
    const ssize_t n = read(fd, chunk, sizeof(chunk));
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (n == 0) {
      if (!carry.empty()) (void)process_line(carry.data(), carry.size());
      break;
    }
    size_t offset = 0;
    const size_t total = static_cast<size_t>(n);
    while (offset < total) {
      const void* nl_ptr = memchr(chunk + offset, '\n', total - offset);
      if (!nl_ptr) {
        carry.append(chunk + offset, total - offset);
        break;
      }
      const size_t seg_len =
          static_cast<const char*>(nl_ptr) - (chunk + offset);
      if (carry.empty()) {
        done = process_line(chunk + offset, seg_len);
      } else {
        carry.append(chunk + offset, seg_len);
        done = process_line(carry.data(), carry.size());
        carry.clear();
      }
      offset += seg_len + 1;
      if (done) break;
    }
  }
  close(fd);
  return has_bti;
}

bool pageShouldPreserveBti(uintptr_t addr, dev_t dev, uint64_t inode,
                           uint64_t page_offset) {
  if (!cpuSupportsArm64Bti()) return false;
  const uintptr_t ps = validPageSize();
  const uintptr_t page = ps > 0 ? (addr & ~(ps - 1)) : 0;
  if (ps > 0) {
    std::lock_guard<std::mutex> lk(g_bti_mutex);
    const auto it = g_bti_pages.find(page);
    if (it != g_bti_pages.end()) {
      const CodePageState& st = it->second;
      if (st.active_writers > 0) {
        return st.had_bti && st.non_bti_targets.empty();
      }
      const bool stale = btiIdentityChanged(st, dev, inode, page_offset) ||
                         (!st.has_identity && st.orig_entry_kinds.empty() &&
                          st.non_bti_targets.empty());
      if (stale) {
        g_bti_pages.erase(it);
      } else if (st.bti_probed) {
        return st.had_bti && st.non_bti_targets.empty();
      }
    }
  }
  const bool has_bti = mappingHasArm64Bti(addr);
  if (ps > 0) {
    std::lock_guard<std::mutex> lk(g_bti_mutex);
    const CodePageState& st =
        cacheProbedBtiLocked(page, dev, inode, page_offset, has_bti);
    return st.had_bti && st.non_bti_targets.empty();
  }
  return has_bti;
}

bool spanShouldPreserveBti(const std::vector<MapEntry>& maps, uintptr_t addr,
                           size_t len, dev_t fallback_dev,
                           uint64_t fallback_inode, uint64_t fallback_offset) {
  if (!cpuSupportsArm64Bti()) return false;
  uintptr_t begin = 0;
  size_t span = 0;
  const uintptr_t ps = validPageSize();
  if (ps == 0 || !computePageRange(addr, len, &begin, &span)) {
    return pageShouldPreserveBti(addr, fallback_dev, fallback_inode,
                                 fallback_offset);
  }
  bool all_preserve = true;
  for (uintptr_t page = begin; page < begin + span; page += ps) {
    const MapEntry* page_map =
        findMapCovering(maps, page, static_cast<size_t>(ps));
    const dev_t page_dev = page_map ? page_map->dev : fallback_dev;
    const uint64_t page_inode = page_map ? page_map->inode : fallback_inode;
    const uint64_t page_off =
        page_map ? pageBaseOffset(*page_map, page) : fallback_offset;
    if (!pageShouldPreserveBti(page, page_dev, page_inode, page_off)) {
      all_preserve = false;
    }
  }
  return all_preserve;
}

bool promoteXomPageReadable(const std::vector<MapEntry>& maps,
                            const MapEntry& m, uintptr_t addr, size_t len) {
  uintptr_t begin = 0;
  size_t span = 0;
  if (!computePageRange(addr, len, &begin, &span)) return false;
  if (begin < m.start || begin + span > m.end) return false;
  const uintptr_t ps = validPageSize();
  if (ps == 0) return false;

  const bool initial_preserve_bti =
      spanShouldPreserveBti(maps, begin, span, m.dev, m.inode, m.offset);
  std::lock_guard<std::mutex> lk(g_bti_mutex);
  for (uintptr_t page = begin; page < begin + span; page += ps) {
    const auto it = g_bti_pages.find(page);
    if (it != g_bti_pages.end() && it->second.active_writers > 0) {
      return false;
    }
  }
  const int base_prot = (static_cast<int>(m.perms) & ~(PROT_WRITE | PROT_BTI)) |
                        PROT_READ | PROT_EXEC;
  ProtEpochWriterGuard epoch_guard;
  for (uintptr_t page = begin; page < begin + span; page += ps) {
    bool preserve_bti = initial_preserve_bti;
    const auto it = g_bti_pages.find(page);
    if (it != g_bti_pages.end()) {
      preserve_bti = cpuSupportsArm64Bti() && it->second.had_bti &&
                     it->second.non_bti_targets.empty();
    }
    int prot = base_prot;
    if (preserve_bti) prot |= PROT_BTI;
    if (mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(ps),
                 prot) != 0) {
      return false;
    }
  }
  return true;
}
#endif

}  // namespace detail

bool recordCodeEntryBti(uintptr_t code_addr) {
  if (const auto* host = detail::activeHostServices()) {
    return host->record_code_entry_bti(code_addr);
  }
#if defined(__aarch64__)
  const uintptr_t ps = detail::validPageSize();
  if (ps == 0 || (code_addr & 3u) != 0) return false;
  const uintptr_t entry_page = code_addr & ~(ps - 1);

  std::vector<MapEntry> maps;
  std::unique_lock<std::mutex> lk(detail::g_bti_mutex, std::defer_lock);
  if (!detail::syncMapsWithEpoch(lk, &maps)) return false;

  const MapEntry* entry_map =
      detail::findMapCovering(maps, code_addr, sizeof(uint32_t));
  if (!entry_map || (entry_map->perms & PROT_READ) == 0) return false;
  const MapEntry* page_map =
      detail::findMapCovering(maps, entry_page, static_cast<size_t>(ps));
  uint32_t w0 = 0;
  memcpy(&w0, reinterpret_cast<const void*>(code_addr), sizeof(w0));

  detail::CodePageState& st = detail::g_bti_pages[entry_page];
  if (page_map) {
    const uint64_t page_offset = detail::pageBaseOffset(*page_map, entry_page);
    if (st.active_writers == 0 &&
        detail::btiIdentityChanged(st, page_map->dev, page_map->inode,
                                   page_offset)) {
      st = detail::CodePageState{};
    }
    if (st.active_writers == 0) {
      st.dev = page_map->dev;
      st.inode = page_map->inode;
      st.offset = page_offset;
      st.has_identity = (page_map->inode != 0);
    }
  }
  if (st.orig_entry_kinds.find(code_addr) == st.orig_entry_kinds.end()) {
    st.orig_entry_kinds[code_addr] = detail::classifyArm64BtiLandingPad(w0);
    st.orig_entry_words[code_addr] = w0;
  }
  return true;
#else
  (void)code_addr;
  return true;
#endif
}

bool checkArm64RelocatedBtiSafety(uintptr_t code_addr, size_t patch_bytes) {
  if (const auto* host = detail::activeHostServices()) {
    return host->check_arm64_relocated_bti_safety(code_addr, patch_bytes);
  }
#if defined(__aarch64__)
  if (!detail::cpuSupportsArm64Bti()) return true;
  if ((code_addr & 3u) != 0 || patch_bytes < sizeof(uint32_t) ||
      (patch_bytes & 3u) != 0) {
    return false;
  }
  uintptr_t end_addr = 0;
  if (__builtin_add_overflow(code_addr, patch_bytes, &end_addr)) return false;

  const uintptr_t ps = detail::validPageSize();
  const uintptr_t page_size = ps > 0 ? ps : 4096u;
  const uintptr_t page_mask = ~(page_size - 1);

  std::vector<MapEntry> maps;
  std::unique_lock<std::mutex> lk(detail::g_bti_mutex, std::defer_lock);
  if (!detail::syncMapsWithEpoch(lk, &maps)) return false;
  if (!detail::findMapCovering(maps, code_addr, patch_bytes)) return false;

  auto readWordChecked = [&](uintptr_t addr, uint32_t* out_w) -> bool {
    if ((addr & 3u) != 0) return false;
    const MapEntry* m = detail::findMapCovering(maps, addr, sizeof(uint32_t));
    if (!m || (m->perms & PROT_READ) == 0) return false;
    memcpy(out_w, reinterpret_cast<const void*>(addr), sizeof(uint32_t));
    return true;
  };

  struct BranchCheck {
    uintptr_t dst = 0;
    bool is_bl = false;
    bool dst_readable = false;
    uint32_t dst_w = 0;
  };
  std::vector<BranchCheck> branches;
  std::set<uintptr_t> pages_to_check;

  uint32_t last_w = 0;
  for (size_t off = 0; off < patch_bytes; off += sizeof(uint32_t)) {
    const uintptr_t pc = code_addr + off;
    uint32_t w = 0;
    if (!readWordChecked(pc, &w)) return false;
    last_w = w;
    uintptr_t dst = 0;
    if (!hook::prologue::decodeArm64PcBranchTarget(pc, w, &dst)) continue;
    if (dst >= code_addr && dst < end_addr) continue;
    BranchCheck bc{};
    bc.dst = dst;
    bc.is_bl = (w & 0xFC000000u) == 0x94000000u;
    bc.dst_readable = readWordChecked(dst, &bc.dst_w);
    branches.push_back(bc);
    pages_to_check.insert(dst & page_mask);
  }

  const bool need_cont_check =
      !hook::prologue::isArm64EarlyTerminatorOrTrap(last_w) &&
      (end_addr & page_mask) != (code_addr & page_mask);
  bool cont_readable = false;
  uint32_t cont_w = 0;
  if (need_cont_check) {
    cont_readable = readWordChecked(end_addr, &cont_w);
    pages_to_check.insert(end_addr & page_mask);
  }

  std::map<uintptr_t, bool> page_has_bti;
  std::vector<uintptr_t> unprobed_pages;
  for (uintptr_t page : pages_to_check) {
    const MapEntry* pm = detail::findMapCovering(maps, page, page_size);
    const auto it = detail::g_bti_pages.find(page);
    if (it != detail::g_bti_pages.end() && pm &&
        !detail::btiIdentityChanged(it->second, pm->dev, pm->inode,
                                    detail::pageBaseOffset(*pm, page))) {
      if (it->second.had_bti) {
        page_has_bti[page] = true;
        continue;
      }
      if (it->second.bti_probed) {
        page_has_bti[page] = false;
        continue;
      }
    }
    unprobed_pages.push_back(page);
  }
  lk.unlock();

  for (uintptr_t page : unprobed_pages) {
    const bool smaps_bti = detail::mappingHasArm64Bti(page);
    page_has_bti[page] = smaps_bti;
    if (ps > 0) {
      if (const MapEntry* pm = detail::findMapCovering(maps, page, page_size)) {
        std::lock_guard<std::mutex> cache_lk(detail::g_bti_mutex);
        const detail::CodePageState& st = detail::cacheProbedBtiLocked(
            page, pm->dev, pm->inode, detail::pageBaseOffset(*pm, page),
            smaps_bti);
        if (st.had_bti) page_has_bti[page] = true;
      }
    }
  }

  for (const auto& bc : branches) {
    if (!page_has_bti[bc.dst & page_mask]) continue;
    if (!bc.dst_readable) return false;
    const bool ok = bc.is_bl
                        ? hook::prologue::isArm64BtiCallLandingPad(bc.dst_w)
                        : detail::isArm64BtiJumpLandingPad(bc.dst_w);
    if (!ok) return false;
  }

  if (need_cont_check && page_has_bti[end_addr & page_mask] &&
      (!cont_readable || !detail::isArm64BtiJumpLandingPad(cont_w))) {
    return false;
  }
  return true;
#else
  (void)code_addr;
  (void)patch_bytes;
  return true;
#endif
}

void btiAtforkPrepare() { detail::g_bti_mutex.lock(); }

void btiAtforkParent() { detail::g_bti_mutex.unlock(); }

void btiAtforkChild() {
  const size_t ps = detail::validPageSize();
  for (auto it = detail::g_bti_pages.begin();
       it != detail::g_bti_pages.end();) {
    if (it->second.active_writers > 0) {
      if (ps > 0 && it->second.has_base_prot) {
#if defined(__aarch64__)
        const int restore_prot = it->second.base_prot & ~PROT_BTI;
#else
        const int restore_prot = it->second.base_prot;
#endif
        (void)detail::sysMprotect(reinterpret_cast<void*>(it->first), ps,
                                  restore_prot);
      }
      it->second.has_base_prot = false;
      it->second.base_prot = 0;
      it->second.active_writers = 0;
#if defined(__aarch64__)
      if (it->second.non_bti_targets.empty() &&
          it->second.orig_entry_kinds.empty() && !it->second.has_identity &&
          !it->second.had_bti) {
        it = detail::g_bti_pages.erase(it);
        continue;
      }
#else
      it = detail::g_bti_pages.erase(it);
      continue;
#endif
    }
    ++it;
  }
  detail::g_prot_epoch.fetch_add(2, std::memory_order_release);
  detail::g_bti_mutex.unlock();
}

}  // namespace znn::process
