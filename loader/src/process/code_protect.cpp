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

#include <string.h>
#include <sys/mman.h>

#include <mutex>
#include <vector>

#include "process/internal.h"
#include "process/self.h"

namespace znn::process {
namespace {

void releaseRangeWritersOnSyncFailure(uintptr_t code_addr, uintptr_t begin,
                                      size_t len, int orig_prot,
                                      bool is_unhook) {
  const uintptr_t ps = detail::validPageSize();
  if (ps == 0) return;
#if defined(__aarch64__)
  const uintptr_t entry_page = code_addr & ~(ps - 1);
#else
  (void)code_addr;
  (void)orig_prot;
  (void)is_unhook;
#endif
  std::lock_guard<std::mutex> lk(detail::g_bti_mutex);
#if defined(__aarch64__)
  bool entry_clears_bti = false;
  if (is_unhook) {
    const auto entry_it = detail::g_bti_pages.find(entry_page);
    if (entry_it != detail::g_bti_pages.end()) {
      const detail::CodePageState& est = entry_it->second;
      const bool can_read =
          (code_addr & 3u) == 0 &&
          ((est.has_base_prot && (est.base_prot & PROT_READ) != 0) ||
           (orig_prot & PROT_READ) != 0);
      uint32_t cur_w0 = 0;
      detail::EntryBtiKind cur_kind = detail::EntryBtiKind::kNone;
      if (can_read) {
        memcpy(&cur_w0, reinterpret_cast<const void*>(code_addr),
               sizeof(cur_w0));
        cur_kind = detail::classifyArm64BtiLandingPad(cur_w0);
      }
      const auto kind_it = est.orig_entry_kinds.find(code_addr);
      const auto word_it = est.orig_entry_words.find(code_addr);
      const bool have_kind = (kind_it != est.orig_entry_kinds.end());
      const bool have_word = (word_it != est.orig_entry_words.end());
      const detail::EntryBtiKind orig_kind =
          have_kind ? kind_it->second : detail::EntryBtiKind::kBtiJC;
      const bool compat_bti =
          can_read && detail::satisfiesEntryBtiKind(orig_kind, cur_kind);
      const bool restored_word =
          can_read && have_word && (cur_w0 == word_it->second);
      if (have_kind) {
        entry_clears_bti = !can_read || compat_bti ||
                           (orig_kind == detail::EntryBtiKind::kNone &&
                            (!have_word || restored_word));
      } else {
        entry_clears_bti = !can_read || !have_word || restored_word ||
                           cur_kind != detail::EntryBtiKind::kNone;
      }
    } else {
      entry_clears_bti = true;
    }
  }
#endif
  for (uintptr_t page = begin; page < begin + len; page += ps) {
    auto it = detail::g_bti_pages.find(page);
    if (it == detail::g_bti_pages.end()) continue;
    detail::CodePageState& st = it->second;
    if (st.active_writers > 0) --st.active_writers;
#if defined(__aarch64__)
    const int base_prot =
        st.has_base_prot ? st.base_prot : (orig_prot & ~PROT_WRITE);
    if ((orig_prot & PROT_BTI) != 0 && st.has_identity) {
      st.had_bti = true;
      st.bti_probed = true;
    }
    if (is_unhook && entry_clears_bti) {
      st.non_bti_targets.erase(code_addr);
      if (page == entry_page) {
        st.orig_entry_kinds.erase(code_addr);
        st.orig_entry_words.erase(code_addr);
      }
    } else if (!is_unhook && (base_prot & PROT_EXEC) != 0) {
      st.non_bti_targets.insert(code_addr);
    }
#endif
    if (st.active_writers != 0) continue;
    bool mprot_ok = true;
    if (st.has_base_prot) {
      int restore = st.base_prot;
#if defined(__aarch64__)
      restore &= ~PROT_BTI;
      const bool allow_bti = (restore & PROT_EXEC) != 0 &&
                             (st.has_identity || ((orig_prot & PROT_BTI) != 0));
      if (detail::cpuSupportsArm64Bti() && st.had_bti && allow_bti &&
          st.non_bti_targets.empty()) {
        restore |= PROT_BTI;
      }
#endif
      {
        detail::ProtEpochWriterGuard epoch_guard;
        mprot_ok = mprotect(reinterpret_cast<void*>(page),
                            static_cast<size_t>(ps), restore) == 0;
      }
#if defined(__aarch64__)
      if (!mprot_ok && (restore & PROT_BTI) != 0) {
        detail::ProtEpochWriterGuard epoch_guard;
        if (mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(ps),
                     restore & ~PROT_BTI) == 0) {
          mprot_ok = true;
          st.had_bti = false;
          st.bti_probed = true;
        }
      }
#endif
      if (mprot_ok) {
        st.has_base_prot = false;
        st.base_prot = 0;
      }
    }
    if (!mprot_ok) continue;
#if defined(__aarch64__)
    if (st.non_bti_targets.empty() && st.orig_entry_kinds.empty() &&
        !st.has_identity && !st.had_bti) {
      detail::g_bti_pages.erase(it);
    }
#else
    detail::g_bti_pages.erase(it);
#endif
  }
}
}  // namespace

bool applyCodePageProtection(uintptr_t code_addr, size_t span, int orig_prot,
                             bool is_unhook, bool release_writer) {
  if (const auto* host = detail::activeHostServices()) {
    return host->apply_code_page_protection(code_addr, span, orig_prot,
                                            is_unhook, release_writer);
  }
  uintptr_t begin = 0;
  size_t len = 0;
  if (!computePageRange(code_addr, span, &begin, &len)) {
    return false;
  }

  const uintptr_t ps = detail::validPageSize();
  if (ps == 0) {
    std::vector<MapEntry> maps;
    std::unique_lock<std::mutex> lk(detail::g_bti_mutex, std::defer_lock);
    if (!detail::syncMapsWithEpoch(lk, &maps)) return false;
    if (!detail::findMapCovering(maps, begin, len)) return false;
    detail::ProtEpochWriterGuard epoch_guard;
#if defined(__aarch64__)
    return mprotect(reinterpret_cast<void*>(begin), len,
                    orig_prot & ~PROT_BTI) == 0;
#else
    return mprotect(reinterpret_cast<void*>(begin), len, orig_prot) == 0;
#endif
  }

  const uintptr_t entry_page = code_addr & ~(ps - 1);
  std::vector<MapEntry> maps;
#if defined(__aarch64__)
  std::vector<bool> probed_bti;
#else
  (void)is_unhook;
#endif
  std::unique_lock<std::mutex> lk(detail::g_bti_mutex, std::defer_lock);
  const bool synced =
      detail::syncMapsWithEpoch(lk, &maps, [&](const std::vector<MapEntry>& m) {
#if defined(__aarch64__)
        probed_bti.clear();
        if (detail::cpuSupportsArm64Bti() && (orig_prot & PROT_BTI) == 0) {
          for (uintptr_t page = begin; page < begin + len; page += ps) {
            const MapEntry* pm =
                detail::findMapCovering(m, page, static_cast<size_t>(ps));
            probed_bti.push_back(pm ? detail::mappingHasArm64Bti(page) : false);
          }
        }
#else
        (void)m;
#endif
        return true;
      });
  if (!synced) {
    if (release_writer) {
      releaseRangeWritersOnSyncFailure(code_addr, begin, len, orig_prot,
                                       is_unhook);
    }
    return false;
  }

#if defined(__aarch64__)
  detail::EntryBtiKind current_kind = detail::EntryBtiKind::kNone;
  uint32_t current_w0 = 0;
  bool can_read_entry = false;
  if ((code_addr & 3u) == 0) {
    const MapEntry* entry_map =
        detail::findMapCovering(maps, code_addr, sizeof(uint32_t));
    if (entry_map && (entry_map->perms & PROT_READ) != 0) {
      memcpy(&current_w0, reinterpret_cast<const void*>(code_addr),
             sizeof(current_w0));
      current_kind = detail::classifyArm64BtiLandingPad(current_w0);
      can_read_entry = true;
    }
  }
  bool same_page_cont_needs_bti_clear = false;
  if (!is_unhook && (code_addr & 3u) == 0 && span >= 2 * sizeof(uint32_t)) {
    uintptr_t cont = 0;
    if (!__builtin_add_overflow(code_addr, span, &cont) &&
        (cont & ~(ps - 1)) == entry_page && (cont & 3u) == 0) {
      const MapEntry* cm =
          detail::findMapCovering(maps, cont, sizeof(uint32_t));
      if (!cm || (cm->perms & PROT_READ) == 0) {
        same_page_cont_needs_bti_clear = true;
      } else {
        uint32_t cont_w = 0;
        memcpy(&cont_w, reinterpret_cast<const void*>(cont), sizeof(cont_w));
        if (!detail::isArm64BtiJumpLandingPad(cont_w)) {
          same_page_cont_needs_bti_clear = true;
        }
      }
    }
  }
#endif

  bool ok = true;
  size_t page_idx = 0;
  for (uintptr_t page = begin; page < begin + len; page += ps, ++page_idx) {
    const MapEntry* page_map =
        detail::findMapCovering(maps, page, static_cast<size_t>(ps));
    auto existing = detail::g_bti_pages.find(page);
    if (!page_map) {
      if (existing != detail::g_bti_pages.end()) {
        if (release_writer && existing->second.active_writers > 0) {
          --existing->second.active_writers;
        }
        if (existing->second.active_writers == 0) {
          detail::g_bti_pages.erase(existing);
        }
      }
      ok = false;
      continue;
    }
    const bool is_entry_page = (page == entry_page);
    const uint64_t page_offset = detail::pageBaseOffset(*page_map, page);
    if (existing != detail::g_bti_pages.end() &&
        existing->second.active_writers == 0 &&
        detail::btiIdentityChanged(existing->second, page_map->dev,
                                   page_map->inode, page_offset)) {
      detail::g_bti_pages.erase(existing);
      existing = detail::g_bti_pages.end();
    }
    const bool tracked_page =
        existing != detail::g_bti_pages.end() &&
        (existing->second.active_writers > 0 || existing->second.has_base_prot);
    if (!is_entry_page && !tracked_page && (page_map->perms & PROT_EXEC) == 0) {
      continue;
    }

    uint32_t remaining_writers = 0;
    bool have_base_prot = false;
    int stored_base_prot = 0;
    if (existing != detail::g_bti_pages.end()) {
      if (release_writer && existing->second.active_writers > 0) {
        --existing->second.active_writers;
      }
      remaining_writers = existing->second.active_writers;
      have_base_prot = existing->second.has_base_prot;
      stored_base_prot = existing->second.base_prot;
    }

#if defined(__aarch64__)
    const bool is_anonymous = (page_map->inode == 0);
    const bool newly_probed_bti =
        !is_anonymous && page_idx < probed_bti.size() && probed_bti[page_idx] &&
        (existing == detail::g_bti_pages.end() || !existing->second.bti_probed);
    const bool had_bti =
        ((orig_prot & PROT_BTI) != 0) ||
        (existing != detail::g_bti_pages.end() && existing->second.had_bti) ||
        newly_probed_bti;

    bool have_orig_kind = false;
    detail::EntryBtiKind orig_kind = detail::EntryBtiKind::kBtiJC;
    bool have_orig_word = false;
    uint32_t orig_w0 = 0;
    const auto entry_it = detail::g_bti_pages.find(entry_page);
    if (entry_it != detail::g_bti_pages.end()) {
      const auto kind_it = entry_it->second.orig_entry_kinds.find(code_addr);
      if (kind_it != entry_it->second.orig_entry_kinds.end()) {
        have_orig_kind = true;
        orig_kind = kind_it->second;
      }
      const auto word_it = entry_it->second.orig_entry_words.find(code_addr);
      if (word_it != entry_it->second.orig_entry_words.end()) {
        have_orig_word = true;
        orig_w0 = word_it->second;
      }
    }
    const bool entry_has_compatible_bti =
        can_read_entry &&
        detail::satisfiesEntryBtiKind(orig_kind, current_kind);
    const bool entry_restored_to_orig =
        can_read_entry && have_orig_word && (current_w0 == orig_w0);

    bool target_clears_bti_blocker = false;
    if (is_entry_page) {
      if (is_unhook) {
        if (have_orig_kind) {
          target_clears_bti_blocker =
              !can_read_entry || entry_has_compatible_bti ||
              (orig_kind == detail::EntryBtiKind::kNone &&
               (!have_orig_word || entry_restored_to_orig));
        } else {
          target_clears_bti_blocker =
              !can_read_entry || !have_orig_word || entry_restored_to_orig ||
              current_kind != detail::EntryBtiKind::kNone;
        }
      } else {
        target_clears_bti_blocker =
            entry_has_compatible_bti && !same_page_cont_needs_bti_clear;
      }
    } else {
      target_clears_bti_blocker =
          is_unhook && (!can_read_entry || !have_orig_word ||
                        entry_restored_to_orig || entry_has_compatible_bti);
    }

    bool will_be_non_bti_empty = true;
    if (existing != detail::g_bti_pages.end()) {
      const auto& targets = existing->second.non_bti_targets;
      if (target_clears_bti_blocker) {
        will_be_non_bti_empty =
            targets.empty() ||
            (targets.size() == 1 && targets.count(code_addr) == 1);
      } else {
        will_be_non_bti_empty = false;
      }
    } else if (!target_clears_bti_blocker) {
      will_be_non_bti_empty = false;
    }

    int page_prot =
        is_entry_page
            ? ((have_base_prot && (stored_base_prot & PROT_WRITE) == 0)
                   ? (orig_prot & ~(PROT_BTI | PROT_WRITE))
                   : (orig_prot & ~PROT_BTI))
            : ((have_base_prot ? stored_base_prot
                               : ((orig_prot & PROT_WRITE) != 0
                                      ? static_cast<int>(page_map->perms)
                                      : (static_cast<int>(page_map->perms) &
                                         ~PROT_WRITE))) &
               ~PROT_BTI);
    if ((page_prot & PROT_EXEC) != 0 && (page_map->perms & PROT_READ) != 0) {
      page_prot |= PROT_READ;
    }
    const bool allow_restore_bti =
        (page_prot & PROT_EXEC) != 0 &&
        (!is_anonymous || ((orig_prot & PROT_BTI) != 0));
    if (detail::cpuSupportsArm64Bti() && had_bti && allow_restore_bti &&
        will_be_non_bti_empty) {
      page_prot |= PROT_BTI;
    }

    bool mprot_ok = true;
    bool bti_fallback_stripped = false;
    if (remaining_writers == 0) {
      {
        detail::ProtEpochWriterGuard epoch_guard;
        mprot_ok = mprotect(reinterpret_cast<void*>(page),
                            static_cast<size_t>(ps), page_prot) == 0;
      }
      if (!mprot_ok && (page_prot & PROT_BTI) != 0) {
        detail::ProtEpochWriterGuard epoch_guard;
        if (mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(ps),
                     page_prot & ~PROT_BTI) == 0) {
          mprot_ok = true;
          bti_fallback_stripped = true;
        }
      }
      if (!mprot_ok) {
        ok = false;
        if (existing != detail::g_bti_pages.end()) {
          existing->second.has_base_prot = false;
          existing->second.base_prot = 0;
          if (!target_clears_bti_blocker && (page_prot & PROT_EXEC) != 0) {
            existing->second.non_bti_targets.insert(code_addr);
          }
        }
        continue;
      }
    }

    if (had_bti || !will_be_non_bti_empty || remaining_writers > 0 ||
        existing != detail::g_bti_pages.end()) {
      detail::CodePageState& st = detail::g_bti_pages[page];
      if (remaining_writers == 0) {
        st.dev = page_map->dev;
        st.inode = page_map->inode;
        st.offset = page_offset;
        st.has_identity = !is_anonymous;
        st.has_base_prot = false;
        st.base_prot = 0;
      }
      if (bti_fallback_stripped) {
        st.had_bti = false;
        st.bti_probed = true;
      } else if (had_bti && !is_anonymous) {
        st.had_bti = true;
        st.bti_probed = true;
      }
      if (target_clears_bti_blocker) {
        st.non_bti_targets.erase(code_addr);
      } else if ((page_prot & PROT_EXEC) != 0) {
        st.non_bti_targets.insert(code_addr);
      }
      if (is_unhook && is_entry_page && target_clears_bti_blocker) {
        st.orig_entry_kinds.erase(code_addr);
        st.orig_entry_words.erase(code_addr);
      }
      if (st.active_writers == 0 && st.non_bti_targets.empty() &&
          st.orig_entry_kinds.empty() &&
          (is_anonymous || (!st.has_identity && !st.had_bti))) {
        detail::g_bti_pages.erase(page);
      }
    }
#else
    if (remaining_writers == 0) {
      const int page_prot =
          is_entry_page
              ? ((have_base_prot && (stored_base_prot & PROT_WRITE) == 0)
                     ? (orig_prot & ~PROT_WRITE)
                     : orig_prot)
              : (have_base_prot ? stored_base_prot
                                : ((orig_prot & PROT_WRITE) != 0
                                       ? static_cast<int>(page_map->perms)
                                       : (static_cast<int>(page_map->perms) &
                                          ~PROT_WRITE)));
      int mprot_rc = 0;
      {
        detail::ProtEpochWriterGuard epoch_guard;
        mprot_rc = mprotect(reinterpret_cast<void*>(page),
                            static_cast<size_t>(ps), page_prot);
      }
      if (existing != detail::g_bti_pages.end()) {
        detail::g_bti_pages.erase(existing);
      }
      if (mprot_rc != 0) {
        ok = false;
      }
    }
#endif
  }
  return ok;
}

}  // namespace znn::process
