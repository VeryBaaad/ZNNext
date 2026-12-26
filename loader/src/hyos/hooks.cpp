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

#include "hyos/hooks.h"

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <unistd.h>

#include <atomic>
#include <mutex>
#include <string_view>

#include "api/api.h"
#include "hook/inline.h"
#include "hook/plt.h"
#include "hyos/runtime.h"
#include "hyos/state.h"
#include "log.h"
#include "process/self.h"
#include "utils/elf_util.h"

namespace znn::hyos {
namespace {

std::atomic<pid_t> g_installing_tid{0};

std::mutex& installMutex() {
  static auto* m = new std::mutex();
  return *m;
}

std::string_view stripDeleted(std::string_view p) {
  constexpr const char kDeleted[] = " (deleted)";
  constexpr size_t kDeletedLen = sizeof(kDeleted) - 1;
  if (p.size() > kDeletedLen && p.substr(p.size() - kDeletedLen) ==
                                    std::string_view(kDeleted, kDeletedLen)) {
    return p.substr(0, p.size() - kDeletedLen);
  }
  return p;
}

// spawner image, AT_PHDR or offset-0 mapping
void findSpawnerImage() {
  State& s = state();
  if (s.spawner.inode != 0) return;

  const auto maps = parseMaps("self");
  const uintptr_t at_phdr = static_cast<uintptr_t>(getauxval(AT_PHDR));
  const uintptr_t at_phnum = static_cast<uintptr_t>(getauxval(AT_PHNUM));
  const uintptr_t at_phent = static_cast<uintptr_t>(getauxval(AT_PHENT));
  if (at_phdr != 0 && at_phnum > 0 && at_phent == sizeof(ElfW(Phdr))) {
    size_t ph_bytes = 0;
    uintptr_t ph_end = 0;
    bool phdr_readable = false;
    if (!__builtin_mul_overflow(static_cast<size_t>(at_phnum),
                                sizeof(ElfW(Phdr)), &ph_bytes) &&
        !__builtin_add_overflow(at_phdr, ph_bytes, &ph_end)) {
      uintptr_t cursor = at_phdr;
      for (const auto& m : maps) {
        if (m.end <= cursor) continue;
        if (m.start > cursor) break;
        if ((m.perms & PROT_READ) == 0) break;
        if (m.end >= ph_end) {
          phdr_readable = true;
          break;
        }
        cursor = m.end;
      }
    }
    uintptr_t exe_header = 0;
    if (phdr_readable) {
      const auto* phdrs = reinterpret_cast<const ElfW(Phdr)*>(at_phdr);
      uintptr_t bias = 0;
      bool have_bias = false;
      for (size_t i = 0; i < at_phnum; ++i) {
        if (phdrs[i].p_type == PT_PHDR) {
          bias = at_phdr - static_cast<uintptr_t>(phdrs[i].p_vaddr);
          have_bias = true;
          break;
        }
      }
      if (have_bias) {
        for (size_t i = 0; i < at_phnum; ++i) {
          if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_offset == 0) {
            exe_header = bias + static_cast<uintptr_t>(phdrs[i].p_vaddr);
            break;
          }
        }
      }
    }
    const uintptr_t probe = exe_header != 0 ? exe_header : at_phdr;
    for (const auto& m : maps) {
      if (probe < m.start || probe >= m.end || m.inode == 0) continue;
      const uintptr_t base = exe_header != 0 ? exe_header : m.start;
      if (exe_header == 0) {
        if (m.offset != 0 || (m.perms & PROT_READ) == 0 ||
            m.end - m.start < sizeof(ElfW(Ehdr)) ||
            memcmp(reinterpret_cast<const void*>(base), ELFMAG, SELFMAG) != 0) {
          continue;
        }
      }
      s.spawner.dev = m.dev;
      s.spawner.inode = m.inode;
      s.spawner.base = base;
      LOGI("HYOS: spawner image dev=%llu inode=%llu base=%p",
           static_cast<unsigned long long>(m.dev),
           static_cast<unsigned long long>(m.inode),
           reinterpret_cast<void*>(base));
      return;
    }
  }

  const std::string exe_raw = process::exePath();
  const std::string_view exe_clean = stripDeleted(exe_raw);
  if (exe_clean.empty()) return;
  for (const auto& m : maps) {
    if (m.offset != 0 || m.inode == 0) continue;
    if ((m.perms & PROT_READ) == 0) continue;
    if (m.end - m.start < sizeof(ElfW(Ehdr))) continue;
    if (stripDeleted(m.path) != exe_clean) continue;
    if (memcmp(reinterpret_cast<const void*>(m.start), ELFMAG, SELFMAG) != 0) {
      continue;
    }
    s.spawner.dev = m.dev;
    s.spawner.inode = m.inode;
    s.spawner.base = m.start;
    LOGI("HYOS: spawner image dev=%llu inode=%llu base=%p",
         static_cast<unsigned long long>(m.dev),
         static_cast<unsigned long long>(m.inode),
         reinterpret_cast<void*>(m.start));
    break;
  }
}

int setcontextHook(uid_t uid, bool is_system_server, const char* se_info,
                   const char* pkg_name) {
  State& s = state();
  SetcontextFn original = reinterpret_cast<SetcontextFn>(
      __atomic_load_n(&s.orig_setcontext, __ATOMIC_ACQUIRE));
  if (!original &&
      g_installing_tid.load(std::memory_order_acquire) != gettid()) {
    original = s.fallback_setcontext.load(std::memory_order_acquire);
  }
  int ret = original ? original(uid, is_system_server, se_info, pkg_name) : -1;
  if (ret == 0) {
    if (!is_system_server) {
      deliverAppSpecialized(pkg_name, se_info);
    } else if (s.in_child.load(std::memory_order_acquire)) {
      s.is_spawner.store(false, std::memory_order_release);
      s.fired.store(true, std::memory_order_release);
      s.in_child.store(false, std::memory_order_release);
    }
  } else if (!s.fired.load(std::memory_order_acquire) &&
             s.in_child.load(std::memory_order_acquire)) {
    LOGW("HYOS: selinux_android_setcontext failed (%d)", ret);
  }
  return ret;
}

int setnameHook(pthread_t thread, const char* name) {
  State& s = state();
  SetnameFn original = reinterpret_cast<SetnameFn>(
      __atomic_load_n(&s.orig_setname, __ATOMIC_ACQUIRE));
  int ret = original ? original(thread, name) : -1;
  if ((ret == 0 || ret == ERANGE) &&
      s.in_child.load(std::memory_order_acquire) &&
      !s.fired.load(std::memory_order_acquire) && gettid() == getpid() &&
      pthread_equal(thread, pthread_self()) != 0 && name && name[0] != '\0') {
    for (int spins = 0; spins < 4096; ++spins) {
      int cur = s.name_state.load(std::memory_order_acquire);
      if (cur == kNameWriting) {
        sched_yield();
        continue;
      }
      if (s.name_state.compare_exchange_weak(cur, kNameWriting,
                                             std::memory_order_acq_rel,
                                             std::memory_order_relaxed)) {
        char local_name[sizeof(s.captured_name)] = {};
        strlcpy(local_name, name, sizeof(local_name));
        strlcpy(s.captured_name, local_name, sizeof(s.captured_name));
        s.name_state.store(kNameReady, std::memory_order_release);
        LOGI("HYOS: captured process name %s", local_name);
        break;
      }
    }
  }
  return ret;
}

pid_t forkHook() {
  State& s = state();
  ForkFn original =
      reinterpret_cast<ForkFn>(__atomic_load_n(&s.orig_fork, __ATOMIC_ACQUIRE));
  if (!original) original = s.fallback_fork.load(std::memory_order_acquire);
  pid_t res = original ? original() : -1;
  if (res == 0) {
    onForkChildState();
  }
  return res;
}

}  // namespace

// no allocation here
void onForkChildState() {
  State& s = state();
  s.is_spawner.store(false, std::memory_order_release);
  const pid_t self_pid = getpid();
  const pid_t spawner = s.spawner_pid.load(std::memory_order_acquire);
  const pid_t prev_pid =
      s.child_pid.exchange(self_pid, std::memory_order_acq_rel);
  if (prev_pid == self_pid) {
    return;
  }

  const bool from_specialized_child = (prev_pid != 0 && prev_pid != spawner) ||
                                      s.fired.load(std::memory_order_acquire);
  if (from_specialized_child) {
    s.in_child.store(false, std::memory_order_release);
    s.fired.store(true, std::memory_order_release);
    s.captured_name[0] = '\0';
    s.name_state.store(kNameEmpty, std::memory_order_release);
    return;
  }

  s.in_child.store(true, std::memory_order_release);
  s.fired.store(false, std::memory_order_release);
  s.captured_name[0] = '\0';
  s.name_state.store(kNameEmpty, std::memory_order_release);
}

void atForkPrepare() { installMutex().lock(); }

void atForkParent() { installMutex().unlock(); }

void atForkChild() {
  installMutex().unlock();
  onForkChildState();
}

void resolveFallbacks() {
  State& s = state();
  if (!s.fallback_fork.load(std::memory_order_acquire)) {
    s.fallback_fork.store(reinterpret_cast<ForkFn>(dlsym(RTLD_DEFAULT, "fork")),
                          std::memory_order_release);
  }
  if (!s.inline_ctx_active.load(std::memory_order_acquire) &&
      !__atomic_load_n(&s.orig_setcontext, __ATOMIC_ACQUIRE) &&
      !s.fallback_setcontext.load(std::memory_order_acquire)) {
    s.fallback_setcontext.store(
        reinterpret_cast<SetcontextFn>(
            dlsym(RTLD_DEFAULT, "selinux_android_setcontext")),
        std::memory_order_release);
  }
}

void installHooks() {
  State& s = state();
  std::lock_guard<std::mutex> lk(installMutex());
  resolveFallbacks();
  findSpawnerImage();

  struct InstallingScope {
    InstallingScope() {
      g_installing_tid.store(gettid(), std::memory_order_release);
    }
    ~InstallingScope() { g_installing_tid.store(0, std::memory_order_release); }
  } installing_scope;

  if (s.spawner.inode != 0 &&
      !s.plt_fork_tried.load(std::memory_order_acquire)) {
    s.plt_fork_tried.store(true, std::memory_order_release);
    const bool plt_ok =
        hook::pltHook(reinterpret_cast<void*>(s.spawner.base), "fork",
                      reinterpret_cast<void*>(forkHook), &s.orig_fork);
    if (plt_ok && __atomic_load_n(&s.orig_fork, __ATOMIC_ACQUIRE) != nullptr) {
      LOGI("HYOS: PLT hooked fork");
    } else {
      if (plt_ok) {
        ForkFn fb = s.fallback_fork.load(std::memory_order_acquire);
        if (fb) {
          void* ignored = nullptr;
          (void)hook::pltHook(reinterpret_cast<void*>(s.spawner.base), "fork",
                              reinterpret_cast<void*>(fb), &ignored);
        }
        LOGW("HYOS: PLT fork hook returned no original, attempted rollback");
      } else {
        LOGW("HYOS: cannot hook fork, app specialization will not fire");
      }
      __atomic_store_n(&s.orig_fork, nullptr, __ATOMIC_RELEASE);
    }
  }
  if (s.spawner.inode != 0 &&
      !s.plt_ctx_tried.load(std::memory_order_acquire)) {
    s.plt_ctx_tried.store(true, std::memory_order_release);
    if (!__atomic_load_n(&s.orig_setcontext, __ATOMIC_ACQUIRE)) {
      const bool plt_ok = hook::pltHook(
          reinterpret_cast<void*>(s.spawner.base), "selinux_android_setcontext",
          reinterpret_cast<void*>(setcontextHook), &s.orig_setcontext);
      if (plt_ok &&
          __atomic_load_n(&s.orig_setcontext, __ATOMIC_ACQUIRE) != nullptr) {
        LOGI("HYOS: PLT hooked selinux_android_setcontext");
      } else {
        if (plt_ok) {
          SetcontextFn fb =
              s.fallback_setcontext.load(std::memory_order_acquire);
          if (fb) {
            void* ignored = nullptr;
            (void)hook::pltHook(reinterpret_cast<void*>(s.spawner.base),
                                "selinux_android_setcontext",
                                reinterpret_cast<void*>(fb), &ignored);
          }
          LOGW(
              "HYOS: PLT selinux_android_setcontext hook returned no original, "
              "attempted rollback");
        }
        __atomic_store_n(&s.orig_setcontext, nullptr, __ATOMIC_RELEASE);
      }
    }
  }

  if (!__atomic_load_n(&s.orig_setcontext, __ATOMIC_ACQUIRE) &&
      !s.inline_ctx_active.load(std::memory_order_acquire)) {
    void* fn = dlsym(RTLD_DEFAULT, "selinux_android_setcontext");
    void* pinned_handle = nullptr;
    if (!fn) {
      pinned_handle = dlopen("libselinux.so", RTLD_NOW);
      if (pinned_handle) {
        fn = dlsym(pinned_handle, "selinux_android_setcontext");
      }
    }
    bool keep_handle = false;
    if (fn) {
      const SetcontextFn saved_fallback =
          s.fallback_setcontext.load(std::memory_order_acquire);
      s.fallback_setcontext.store(nullptr, std::memory_order_release);
      __atomic_store_n(&s.orig_setcontext, nullptr, __ATOMIC_RELEASE);
      if (api::inlineHook(fn, reinterpret_cast<void*>(setcontextHook),
                          &s.orig_setcontext) == ZN_SUCCESS) {
        if (__atomic_load_n(&s.orig_setcontext, __ATOMIC_ACQUIRE)) {
          s.inline_ctx_active.store(true, std::memory_order_release);
          keep_handle = true;
          LOGI("HYOS: inline hooked selinux_android_setcontext");
        } else if (api::inlineUnhook(fn) == ZN_SUCCESS) {
          s.fallback_setcontext.store(saved_fallback,
                                      std::memory_order_release);
          LOGW("HYOS: inline setcontext hook had no original and was removed");
        } else {
          s.inline_ctx_active.store(true, std::memory_order_release);
          keep_handle = true;
          LOGW(
              "HYOS: inline setcontext hook has no original and cannot be "
              "removed; replacements fail closed");
        }
      } else {
        __atomic_store_n(&s.orig_setcontext, nullptr, __ATOMIC_RELEASE);
        s.fallback_setcontext.store(saved_fallback, std::memory_order_release);
        LOGW("HYOS: cannot inline hook selinux_android_setcontext");
      }
    }
    if (pinned_handle && !keep_handle) dlclose(pinned_handle);
  }
  if (!__atomic_load_n(&s.orig_setname, __ATOMIC_ACQUIRE) &&
      !s.inline_setname_active.load(std::memory_order_acquire)) {
    void* fn = dlsym(RTLD_DEFAULT, "pthread_setname_np");
    void* pinned_handle = nullptr;
    if (!fn) {
      pinned_handle = dlopen("libc.so", RTLD_NOW);
      if (pinned_handle) {
        fn = dlsym(pinned_handle, "pthread_setname_np");
      }
    }
    bool keep_handle = false;
    if (fn) {
      __atomic_store_n(&s.orig_setname, nullptr, __ATOMIC_RELEASE);
      if (api::inlineHook(fn, reinterpret_cast<void*>(setnameHook),
                          &s.orig_setname) == ZN_SUCCESS) {
        if (__atomic_load_n(&s.orig_setname, __ATOMIC_ACQUIRE)) {
          s.inline_setname_active.store(true, std::memory_order_release);
          keep_handle = true;
          LOGI("HYOS: inline hooked pthread_setname_np");
        } else if (api::inlineUnhook(fn) == ZN_SUCCESS) {
          LOGW("HYOS: inline setname hook had no original and was removed");
        } else {
          s.inline_setname_active.store(true, std::memory_order_release);
          keep_handle = true;
          LOGW(
              "HYOS: inline setname hook has no original and cannot be "
              "removed; "
              "replacements fail closed");
        }
      } else {
        __atomic_store_n(&s.orig_setname, nullptr, __ATOMIC_RELEASE);
        LOGW("HYOS: cannot inline hook pthread_setname_np");
      }
    }
    if (pinned_handle && !keep_handle) dlclose(pinned_handle);
  }
  if (!__atomic_load_n(&s.orig_setcontext, __ATOMIC_ACQUIRE) &&
      !s.warned.exchange(true, std::memory_order_acq_rel)) {
    LOGW(
        "HYOS: selinux_android_setcontext not available, onAppSpecialized will "
        "not fire");
  }
}

}  // namespace znn::hyos
