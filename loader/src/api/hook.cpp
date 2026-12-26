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
 * Copyright (C) 2026 Rouyashiki Developers
 */

#include <dlfcn.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <iterator>
#include <map>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "api/api.h"
#include "hook/engine.h"
#include "hook/inline.h"
#include "hook/plt.h"
#include "log.h"
#include "process/self.h"

namespace znn::api {
namespace {

struct CodeIdentity {
  bool mapped = false;
  dev_t dev = 0;
  uint64_t inode = 0;
  uint64_t map_offset = 0;
  uintptr_t vma_start = 0;
  uintptr_t dli_fbase = 0;
  std::string path;
};

struct HookSlotInfo {
  CodeIdentity identity;
  uint32_t active_count = 0;
  uint32_t installing_count = 0;
  uint32_t unhooking_count = 0;
  bool unloaded_claimed = false;
  std::vector<const void*> active_owners;
  std::vector<pid_t> installing_tids;
  std::vector<const void*> deferred_unhooks;
};

struct HookRegistry {
  std::mutex mutex;
  std::condition_variable cv;
  std::map<uintptr_t, HookSlotInfo> states;
  std::atomic<bool> need_child_reset{false};
};

HookRegistry& hookRegistry() {
  static auto* reg = new HookRegistry();
  return *reg;
}

void resetHookStatesForChildLocked(HookRegistry& reg) {
  if (!reg.need_child_reset.exchange(false, std::memory_order_acq_rel)) {
    return;
  }
  for (auto it = reg.states.begin(); it != reg.states.end();) {
    it->second.installing_count = 0;
    it->second.unhooking_count = 0;
    it->second.unloaded_claimed = false;
    it->second.installing_tids.clear();
    it->second.deferred_unhooks.clear();
    if (it->second.active_count == 0) {
      it = reg.states.erase(it);
    } else {
      ++it;
    }
  }
}

void removeInstallingTid(std::vector<pid_t>& tids, pid_t tid) {
  auto it = std::find(tids.begin(), tids.end(), tid);
  if (it != tids.end()) tids.erase(it);
}

size_t countInstallingTid(const std::vector<pid_t>& tids, pid_t tid) {
  return static_cast<size_t>(std::count(tids.begin(), tids.end(), tid));
}

void removeActiveOwner(std::vector<const void*>& owners, const void* owner) {
  for (auto it = owners.rbegin(); it != owners.rend(); ++it) {
    if (*it == owner) {
      owners.erase(std::next(it).base());
      return;
    }
  }
}

void takeDeferredUnhooksNoThrow(HookSlotInfo& slot,
                                std::vector<const void*>& out) noexcept {
  if (slot.installing_count != 0 || slot.unhooking_count != 0 ||
      slot.deferred_unhooks.empty()) {
    return;
  }
  if (slot.active_count == 0) {
    slot.deferred_unhooks.clear();
    return;
  }
  const size_t take =
      std::min<size_t>(slot.deferred_unhooks.size(), slot.active_count);
  out = std::move(slot.deferred_unhooks);
  slot.deferred_unhooks.clear();
  if (out.size() > take) {
    out.resize(take);
  }
  slot.unhooking_count += static_cast<uint32_t>(out.size());
}

uintptr_t canonicalCodeAddr(void* addr) {
  uintptr_t value = reinterpret_cast<uintptr_t>(addr);
#if defined(__arm__)
  value &= ~static_cast<uintptr_t>(1);
#endif
  return value;
}

CodeIdentity queryCodeIdentity(uintptr_t code_addr, std::string* out_path,
                               uintptr_t* out_vma_start) {
  CodeIdentity id{};
  Dl_info dl_info{};
  if (dladdr(reinterpret_cast<void*>(code_addr), &dl_info) != 0 &&
      dl_info.dli_fbase != nullptr) {
    id.dli_fbase = reinterpret_cast<uintptr_t>(dl_info.dli_fbase);
  }
  const auto maps = process::parseMaps("self");
  for (const auto& m : maps) {
    if (code_addr >= m.start && code_addr < m.end) {
      id.mapped = true;
      id.dev = m.dev;
      id.inode = m.inode;
      id.map_offset = m.offset + (code_addr - m.start);
      id.vma_start = m.start;
      id.path = m.path;
      if (out_path) *out_path = m.path;
      if (out_vma_start) *out_vma_start = m.start;
      return id;
    }
  }
  return id;
}

bool sameCodeIdentity(const CodeIdentity& saved, const CodeIdentity& live) {
  if (!saved.mapped || !live.mapped) return false;
  if (saved.inode != 0 && live.inode != 0) {
    return saved.dev == live.dev && saved.inode == live.inode &&
           saved.map_offset == live.map_offset;
  }
  if (saved.inode != 0 && live.inode == 0) {
    return saved.dli_fbase != 0 && live.dli_fbase == saved.dli_fbase;
  }
  if (saved.inode == 0 && live.inode != 0) {
    return false;
  }
  return saved.path == live.path && saved.dli_fbase == live.dli_fbase;
}

const void* resolveCallerOwner(const void* ret_addr) {
  if (!ret_addr) return nullptr;
  Dl_info info{};
  if (dladdr(ret_addr, &info) != 0 && info.dli_fbase != nullptr) {
    return info.dli_fbase;
  }
  const uintptr_t addr = reinterpret_cast<uintptr_t>(ret_addr);
  const auto maps = process::parseMaps("self");
  for (const auto& m : maps) {
    if (addr >= m.start && addr < m.end) {
      return reinterpret_cast<const void*>(m.start);
    }
  }
  return ret_addr;
}

struct CallerOwnerScope {
  const void* prev;
  explicit CallerOwnerScope(const void* owner)
      : prev(process::currentHookCallerOwner()) {
    process::setCurrentHookCallerOwner(owner);
  }
  ~CallerOwnerScope() { process::setCurrentHookCallerOwner(prev); }
};

void logTargetLocation(void* target, uintptr_t code_addr,
                       const CodeIdentity& id, const std::string& map_path,
                       uintptr_t vma_start) {
  Dl_info info{};
  if (dladdr(reinterpret_cast<void*>(code_addr), &info) != 0 &&
      info.dli_fname) {
    const uintptr_t base = reinterpret_cast<uintptr_t>(info.dli_fbase);
    LOGI("inlineHook target %p -> %s+0x%lx", target, info.dli_fname,
         static_cast<unsigned long>(code_addr - base));
    return;
  }

  if (id.mapped) {
    LOGI("inlineHook target %p -> %s+0x%lx", target, map_path.c_str(),
         static_cast<unsigned long>(code_addr - vma_start));
  } else {
    LOGW("inlineHook target %p is not mapped", target);
  }
}

void drainDeferredUnhooks(uintptr_t key, void* target,
                          std::vector<const void*>& deferred_unhooks) {
  if (deferred_unhooks.empty()) return;

  HookRegistry& reg = hookRegistry();
  size_t remaining = deferred_unhooks.size();
  struct DeferredGuard {
    HookRegistry* reg;
    uintptr_t slot_key;
    size_t* left;
    ~DeferredGuard() {
      if (*left == 0) return;
      {
        std::lock_guard<std::mutex> lk(reg->mutex);
        auto it = reg->states.find(slot_key);
        if (it != reg->states.end()) {
          const uint32_t dec = static_cast<uint32_t>(
              std::min<size_t>(*left, it->second.unhooking_count));
          it->second.unhooking_count -= dec;
          if (it->second.active_count == 0 &&
              it->second.installing_count == 0 &&
              it->second.unhooking_count == 0) {
            reg->states.erase(it);
          }
        }
      }
      reg->cv.notify_all();
    }
  } guard{&reg, key, &remaining};

  for (const void* deferred_owner : deferred_unhooks) {
    bool target_unloaded = false;
    bool ok = false;
#if defined(__cpp_exceptions)
    try {
#endif
      CallerOwnerScope def_scope(deferred_owner);
      const CodeIdentity live_id = queryCodeIdentity(key, nullptr, nullptr);
      {
        std::lock_guard<std::mutex> lk(reg.mutex);
        auto it = reg.states.find(key);
        if (it != reg.states.end()) {
          target_unloaded = !sameCodeIdentity(it->second.identity, live_id);
        }
      }
      ok = znn::hook::inlineUnhook(target, target_unloaded);
      if (!ok) {
        LOGW("inlineUnhook %p (deferred) failed (unloaded=%s)", target,
             target_unloaded ? "yes" : "no");
      }
#if defined(__cpp_exceptions)
    } catch (...) {
      LOGE("inlineUnhook %p (deferred) failed with an exception", target);
      ok = false;
    }
#endif
    {
      std::lock_guard<std::mutex> lk(reg.mutex);
      --remaining;
      auto it = reg.states.find(key);
      if (it != reg.states.end()) {
        if (it->second.unhooking_count > 0) --it->second.unhooking_count;
        if (ok && it->second.active_count > 0) {
          --it->second.active_count;
          removeActiveOwner(it->second.active_owners, deferred_owner);
        }
        if (it->second.active_count == 0 && it->second.installing_count == 0 &&
            it->second.unhooking_count == 0) {
          reg.states.erase(it);
        }
      }
    }
    reg.cv.notify_all();
  }
}

}  // namespace

void hookAtforkPrepare() { hookRegistry().mutex.lock(); }

void hookAtforkParent() { hookRegistry().mutex.unlock(); }

void hookAtforkChild() {
  HookRegistry& reg = hookRegistry();
  reg.need_child_reset.store(true, std::memory_order_release);
  reg.mutex.unlock();
}

int pltHook(void* base, const char* symbol, void* hook, void** original) {
  if (!base || !symbol || !hook) return ZN_FAILED;
  if (original && reinterpret_cast<uintptr_t>(original) % alignof(void*) != 0) {
    LOGE("pltHook %s rejected misaligned original pointer %p", symbol,
         reinterpret_cast<void*>(original));
    return ZN_FAILED;
  }
#if defined(__cpp_exceptions)
  try {
#endif
    return znn::hook::pltHook(base, symbol, hook, original) ? ZN_SUCCESS
                                                            : ZN_FAILED;
#if defined(__cpp_exceptions)
  } catch (...) {
    LOGE("pltHook %s failed with an exception", symbol);
    return ZN_FAILED;
  }
#endif
}

__attribute__((noinline)) int inlineHook(void* target, void* addr,
                                         void** original) {
  if (!target || !addr) return ZN_FAILED;
  if (original && reinterpret_cast<uintptr_t>(original) % alignof(void*) != 0) {
    LOGE("inlineHook %p rejected misaligned original pointer %p", target,
         reinterpret_cast<void*>(original));
    return ZN_FAILED;
  }
  const uintptr_t key = canonicalCodeAddr(target);
  if (key == canonicalCodeAddr(addr)) return ZN_FAILED;

  const void* ret_addr =
      __builtin_extract_return_addr(__builtin_return_address(0));

#if defined(__cpp_exceptions)
  try {
#endif
    HookRegistry& reg = hookRegistry();
    const void* caller_owner = resolveCallerOwner(ret_addr);
    CallerOwnerScope owner_scope(caller_owner);
    const pid_t self_tid = gettid();

    bool reserved = false;
    bool flushing_stale = false;
    struct InstallGuard {
      HookRegistry* reg;
      uintptr_t slot_key;
      void* slot_target;
      pid_t tid;
      bool* active;
      bool* stale_active;
      ~InstallGuard() {
        if (!*stale_active && !*active) return;
#if defined(__cpp_exceptions)
        try {
#endif
          std::vector<const void*> pending_deferred;
          {
            std::lock_guard<std::mutex> lk(reg->mutex);
            auto it = reg->states.find(slot_key);
            if (it != reg->states.end()) {
              if (*stale_active && it->second.unhooking_count > 0) {
                --it->second.unhooking_count;
              }
              if (*active) {
                if (it->second.installing_count > 0) {
                  --it->second.installing_count;
                }
                removeInstallingTid(it->second.installing_tids, tid);
                takeDeferredUnhooksNoThrow(it->second, pending_deferred);
              }
              if (it->second.active_count == 0 &&
                  it->second.installing_count == 0 &&
                  it->second.unhooking_count == 0) {
                reg->states.erase(it);
              }
            }
          }
          reg->cv.notify_all();
          if (!pending_deferred.empty()) {
            drainDeferredUnhooks(slot_key, slot_target, pending_deferred);
          }
#if defined(__cpp_exceptions)
        } catch (...) {
          LOGE("inlineHook %p cleanup failed with an exception", slot_target);
        }
#endif
      }
    } guard{&reg, key, target, self_tid, &reserved, &flushing_stale};

    std::string map_path;
    uintptr_t vma_start = 0;
    const CodeIdentity live_id = queryCodeIdentity(key, &map_path, &vma_start);
    logTargetLocation(target, key, live_id, map_path, vma_start);
    if (!live_id.mapped) return ZN_FAILED;

    const bool can_chain = znn::hook::inlineHookChainingEnabled() &&
                           znn::hook::inlineBackendSupportsChaining();
    uint32_t stale_active_count = 0;
    std::vector<const void*> stale_owners;
    {
      std::lock_guard<std::mutex> lk(reg.mutex);
      resetHookStatesForChildLocked(reg);
      auto it = reg.states.find(key);
      if (it != reg.states.end() &&
          !sameCodeIdentity(it->second.identity, live_id) &&
          it->second.installing_count == 0 && it->second.unhooking_count == 0) {
        stale_active_count = std::max<uint32_t>(1, it->second.active_count);
        stale_owners = std::move(it->second.active_owners);
        HookSlotInfo info{};
        info.identity = live_id;
        info.unhooking_count = 1;
        it->second = std::move(info);
        flushing_stale = true;
      } else if (it != reg.states.end()) {
        if (!can_chain || it->second.unhooking_count > 0 ||
            !sameCodeIdentity(it->second.identity, live_id)) {
          return ZN_FAILED;
        }
        ++it->second.installing_count;
        it->second.installing_tids.push_back(self_tid);
        reserved = true;
      } else {
        HookSlotInfo info{};
        info.identity = live_id;
        info.installing_count = 1;
        info.installing_tids.push_back(self_tid);
        reg.states.emplace(key, std::move(info));
        reserved = true;
      }
    }

    if (flushing_stale) {
      if (!znn::hook::inlineBackendSupportsUnhook(true)) {
        LOGW(
            "inlineHook %p: stale mapping replaced, backend does not support "
            "unhook cleanup",
            target);
      } else {
        const size_t total =
            std::max<size_t>(stale_active_count, stale_owners.size());
        for (size_t i = 0; i < total; ++i) {
          const void* old_owner =
              (i < stale_owners.size())
                  ? stale_owners[stale_owners.size() - 1 - i]
                  : nullptr;
          CallerOwnerScope stale_scope(old_owner);
          if (!znn::hook::inlineUnhook(target, true)) {
            LOGW("inlineHook %p: stale mapping cleanup stopped early (%zu/%zu)",
                 target, i, total);
            break;
          }
        }
      }
      {
        std::lock_guard<std::mutex> lk(reg.mutex);
        auto it = reg.states.find(key);
        if (it != reg.states.end()) {
          if (it->second.unhooking_count > 0) --it->second.unhooking_count;
          ++it->second.installing_count;
          it->second.installing_tids.push_back(self_tid);
          flushing_stale = false;
          reserved = true;
        } else {
          flushing_stale = false;
          reg.cv.notify_all();
          return ZN_FAILED;
        }
      }
    }

    if (!znn::hook::inlineHook(target, addr, original)) {
      std::vector<const void*> pending_deferred;
      {
        std::lock_guard<std::mutex> lk(reg.mutex);
        auto it = reg.states.find(key);
        if (it != reg.states.end()) {
          if (it->second.installing_count > 0) --it->second.installing_count;
          removeInstallingTid(it->second.installing_tids, self_tid);
          takeDeferredUnhooksNoThrow(it->second, pending_deferred);
          if (it->second.active_count == 0 &&
              it->second.installing_count == 0 &&
              it->second.unhooking_count == 0) {
            reg.states.erase(it);
          }
        }
        reserved = false;
      }
      reg.cv.notify_all();
      if (!pending_deferred.empty()) {
        drainDeferredUnhooks(key, target, pending_deferred);
      }
      return ZN_FAILED;
    }

    CodeIdentity post_id{};
#if defined(__cpp_exceptions)
    try {
#endif
      post_id = queryCodeIdentity(key, nullptr, nullptr);
#if defined(__cpp_exceptions)
    } catch (...) {
    }
#endif

    std::vector<const void*> deferred_unhooks;
    {
      std::lock_guard<std::mutex> lk(reg.mutex);
      auto it = reg.states.find(key);
      if (it != reg.states.end()) {
        if (post_id.mapped && sameCodeIdentity(it->second.identity, post_id)) {
          it->second.identity = post_id;
        }
        if (it->second.installing_count > 0) --it->second.installing_count;
        removeInstallingTid(it->second.installing_tids, self_tid);
        ++it->second.active_count;
#if defined(__cpp_exceptions)
        try {
          it->second.active_owners.push_back(caller_owner);
        } catch (...) {
        }
#else
      it->second.active_owners.push_back(caller_owner);
#endif
        takeDeferredUnhooksNoThrow(it->second, deferred_unhooks);
      }
      reserved = false;
    }
    reg.cv.notify_all();

    if (!deferred_unhooks.empty()) {
      drainDeferredUnhooks(key, target, deferred_unhooks);
    }

    return ZN_SUCCESS;
#if defined(__cpp_exceptions)
  } catch (...) {
    LOGE("inlineHook %p failed with an exception", target);
    return ZN_FAILED;
  }
#endif
}

__attribute__((noinline)) int inlineUnhook(void* target) {
  if (!target) return ZN_FAILED;
  const uintptr_t key = canonicalCodeAddr(target);
  const void* ret_addr =
      __builtin_extract_return_addr(__builtin_return_address(0));

#if defined(__cpp_exceptions)
  try {
#endif
    HookRegistry& reg = hookRegistry();
    const void* caller_owner = resolveCallerOwner(ret_addr);
    CallerOwnerScope owner_scope(caller_owner);
    const pid_t self_tid = gettid();

    bool unhooking = false;
    bool claimed_unloaded = false;
    struct UnhookGuard {
      HookRegistry* reg;
      uintptr_t slot_key;
      bool* in_flight;
      bool* unloaded_flag;
      ~UnhookGuard() {
        if (*in_flight) {
          {
            std::lock_guard<std::mutex> lk(reg->mutex);
            auto it = reg->states.find(slot_key);
            if (it != reg->states.end()) {
              if (it->second.unhooking_count > 0) --it->second.unhooking_count;
              if (*unloaded_flag) it->second.unloaded_claimed = false;
              if (it->second.active_count == 0 &&
                  it->second.installing_count == 0 &&
                  it->second.unhooking_count == 0) {
                reg->states.erase(it);
              }
            }
          }
          reg->cv.notify_all();
        }
      }
    } guard{&reg, key, &unhooking, &claimed_unloaded};

    const bool can_chain = znn::hook::inlineHookChainingEnabled() &&
                           znn::hook::inlineBackendSupportsChaining();
    CodeIdentity live_id = queryCodeIdentity(key, nullptr, nullptr);
    bool target_unloaded = false;
    {
      std::unique_lock<std::mutex> lk(reg.mutex);
      resetHookStatesForChildLocked(reg);
      for (;;) {
        auto it = reg.states.find(key);
        if (it == reg.states.end()) return ZN_FAILED;
        if (it->second.installing_count > 0) {
          const size_t self_installing =
              countInstallingTid(it->second.installing_tids, self_tid);
          if (self_installing > 0) {
            const bool slot_unloaded =
                !sameCodeIdentity(it->second.identity, live_id);
            if (!znn::hook::inlineBackendSupportsUnhook(slot_unloaded)) {
              return ZN_FAILED;
            }
            const size_t max_deferred =
                static_cast<size_t>(it->second.active_count) +
                static_cast<size_t>(it->second.installing_count);
            if (it->second.deferred_unhooks.size() >= max_deferred) {
              return ZN_FAILED;
            }
            it->second.deferred_unhooks.push_back(caller_owner);
            return ZN_SUCCESS;
          }
          reg.cv.wait(lk);
          lk.unlock();
          live_id = queryCodeIdentity(key, nullptr, nullptr);
          lk.lock();
          resetHookStatesForChildLocked(reg);
          continue;
        }
        if (it->second.active_count == 0) return ZN_FAILED;
        target_unloaded = !sameCodeIdentity(it->second.identity, live_id);
        if (target_unloaded) {
          if (it->second.unloaded_claimed) {
            if (can_chain && it->second.unhooking_count > 0 &&
                it->second.active_count > 1) {
              reg.cv.wait(lk);
              lk.unlock();
              live_id = queryCodeIdentity(key, nullptr, nullptr);
              lk.lock();
              resetHookStatesForChildLocked(reg);
              continue;
            }
            return ZN_FAILED;
          }
          if (it->second.unhooking_count > 0) {
            reg.cv.wait(lk);
            lk.unlock();
            live_id = queryCodeIdentity(key, nullptr, nullptr);
            lk.lock();
            resetHookStatesForChildLocked(reg);
            continue;
          }
          it->second.unloaded_claimed = true;
          claimed_unloaded = true;
        } else if (it->second.unhooking_count > 0) {
          reg.cv.wait(lk);
          lk.unlock();
          live_id = queryCodeIdentity(key, nullptr, nullptr);
          lk.lock();
          resetHookStatesForChildLocked(reg);
          continue;
        }
        ++it->second.unhooking_count;
        unhooking = true;
        break;
      }
    }

    const bool ok = znn::hook::inlineUnhook(target, target_unloaded);
    if (!ok) return ZN_FAILED;

    {
      std::lock_guard<std::mutex> lk(reg.mutex);
      auto it = reg.states.find(key);
      if (it != reg.states.end()) {
        if (it->second.unhooking_count > 0) --it->second.unhooking_count;
        if (target_unloaded) {
          it->second.unloaded_claimed = false;
        }
        if (target_unloaded && !can_chain) {
          it->second.active_count = 0;
          it->second.active_owners.clear();
        } else if (it->second.active_count > 0) {
          --it->second.active_count;
          removeActiveOwner(it->second.active_owners, caller_owner);
        }
        if (it->second.active_count == 0 && it->second.installing_count == 0 &&
            it->second.unhooking_count == 0) {
          reg.states.erase(it);
        }
      }
      unhooking = false;
      claimed_unloaded = false;
    }
    reg.cv.notify_all();
    return ZN_SUCCESS;
#if defined(__cpp_exceptions)
  } catch (...) {
    LOGE("inlineUnhook %p failed with an exception", target);
    return ZN_FAILED;
  }
#endif
}

}  // namespace znn::api
