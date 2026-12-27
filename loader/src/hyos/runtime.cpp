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

#include "hyos/runtime.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

#include <atomic>
#include <mutex>

#include "hook/engine.h"
#include "hyos/hooks.h"
#include "hyos/state.h"
#include "log.h"
#include "utils/atfork_handlers.h"

namespace znn::hyos {
namespace {

char g_atfork_cookie = 0;
std::atomic<bool> g_atfork_owned{false};
std::atomic<bool> g_atfork_registered{false};

std::mutex& registerMutex() {
  static auto* m = new std::mutex();
  return *m;
}

void runtimeAtforkPrepare() {
  registerMutex().lock();
  atForkPrepare();
}

void runtimeAtforkParent() {
  atForkParent();
  registerMutex().unlock();
}

void runtimeAtforkChild() {
  atForkChild();
  registerMutex().unlock();
}

const ZygiskNextRuntime kRuntime = {
    .type = ZN_RUNTIME_HYOS,
    .api_version = ZYGISK_NEXT_HYOS_API_VERSION,
    .registerModule = registerModule,
};

}  // namespace

bool active() { return state().active.load(std::memory_order_acquire); }

void setActive(bool value) {
  state().active.store(value, std::memory_order_release);
}

void deliverAppSpecialized(const char* pkg_name, const char* se_info) {
  State& s = state();
  if (!s.in_child.load(std::memory_order_acquire) ||
      s.module_count.load(std::memory_order_acquire) == 0) {
    return;
  }
  bool expected = false;
  if (!s.fired.compare_exchange_strong(expected, true,
                                       std::memory_order_acq_rel,
                                       std::memory_order_relaxed)) {
    return;
  }

  char process_name[256] = {};
  char package_name[256] = {};
  char se_info_buf[512] = {};

  {
    const int cmd_fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (cmd_fd >= 0) {
      char cmd_buf[256] = {};
      size_t got = 0;
      while (got + 1 < sizeof(cmd_buf)) {
        const ssize_t n =
            read(cmd_fd, cmd_buf + got, sizeof(cmd_buf) - 1 - got);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        got += static_cast<size_t>(n);
      }
      close(cmd_fd);
      size_t arg0_len = strnlen(cmd_buf, got);
      while (arg0_len > 0 &&
             (cmd_buf[arg0_len - 1] == ' ' || cmd_buf[arg0_len - 1] == '\t')) {
        --arg0_len;
      }
      cmd_buf[arg0_len] = '\0';
      const char* slash = strrchr(cmd_buf, '/');
      const char* base = slash ? slash + 1 : cmd_buf;
      if (cmd_buf[0] != '\0' && strcmp(base, "hyos_spawner") != 0 &&
          strncmp(cmd_buf, "<pre-initialize", 15) != 0) {
        strlcpy(process_name, cmd_buf, sizeof(process_name));
      }
    }
  }

  int state_now = s.name_state.load(std::memory_order_acquire);
  if (process_name[0] == '\0') {
    for (int spins = 0; state_now == kNameWriting && spins < 10000; ++spins) {
      sched_yield();
      state_now = s.name_state.load(std::memory_order_acquire);
    }
  }
  if (process_name[0] == '\0' && state_now == kNameReady) {
    bool locked_name = false;
    for (int spins = 0; spins < 4096; ++spins) {
      int cur = kNameReady;
      if (s.name_state.compare_exchange_weak(cur, kNameWriting,
                                             std::memory_order_acq_rel,
                                             std::memory_order_acquire)) {
        locked_name = true;
        break;
      }
      if (cur == kNameEmpty) break;
      if (cur == kNameWriting) sched_yield();
    }
    if (locked_name) {
      strlcpy(process_name, s.captured_name, sizeof(process_name));
      s.name_state.store(kNameReady, std::memory_order_release);
    }
  }
  if (process_name[0] == '\0') {
    char comm[32] = {};
    if (prctl(PR_GET_NAME, comm, 0, 0, 0) == 0 && comm[0] != '\0' &&
        strcmp(comm, "hyos_spawner") != 0 &&
        strncmp(comm, "<pre-initialize", 15) != 0) {
      strlcpy(process_name, comm, sizeof(process_name));
    } else if (pkg_name && pkg_name[0] != '\0') {
      strlcpy(process_name, pkg_name, sizeof(process_name));
    } else {
      strlcpy(process_name, "hyos_app", sizeof(process_name));
    }
  }
  if (pkg_name && strlen(process_name) == 15) {
    const size_t pkg_len = strlen(pkg_name);
    if (pkg_len > 15 && strcmp(pkg_name + (pkg_len - 15), process_name) == 0) {
      strlcpy(process_name, pkg_name, sizeof(process_name));
    }
  }
  strlcpy(package_name, pkg_name ? pkg_name : "", sizeof(package_name));
  strlcpy(se_info_buf, se_info ? se_info : "", sizeof(se_info_buf));

  ZnHyosAppSpecializeArgs args = {process_name, package_name, se_info_buf};
  LOGI("HYOS app specialized: process=%s package=%s se_info=%s", process_name,
       package_name, se_info_buf);
  int count = s.module_count.load(std::memory_order_acquire);
  for (int i = 0; i < count; ++i) {
    if (!s.modules[i].onAppSpecialized) continue;
#if defined(__cpp_exceptions)
    try {
#endif
      s.modules[i].onAppSpecialized(&args);
#if defined(__cpp_exceptions)
    } catch (...) {
      LOGE("HYOS: module %d failed onAppSpecialized with an exception", i);
    }
#endif
  }
}

int registerModule(const void* module) {
  if (!module) return ZN_FAILED;
  const auto* m = static_cast<const ZygiskNextHyosModule*>(module);
  if (!m->onAppSpecialized) return ZN_FAILED;
  if (m->target_api_version < 1 ||
      m->target_api_version > ZYGISK_NEXT_HYOS_API_VERSION) {
    LOGE("HYOS: module targets API version %d, only up to %d supported",
         m->target_api_version, ZYGISK_NEXT_HYOS_API_VERSION);
    return ZN_FAILED;
  }
  State& s = state();
#if defined(__cpp_exceptions)
  try {
#endif
    int index = 0;
    {
      std::lock_guard<std::mutex> lk(registerMutex());
      index = s.module_count.load(std::memory_order_relaxed);
      if (index >= kMaxModules) {
        LOGE("HYOS: too many modules registered (max %d)", kMaxModules);
        return ZN_FAILED;
      }
      s.modules[index] = *m;
      s.module_count.store(index + 1, std::memory_order_release);
    }

    if (s.is_spawner.load(std::memory_order_acquire) &&
        !s.in_child.load(std::memory_order_acquire)) {
      (void)hook::acquirePltBackend();
      (void)hook::acquireInlineBackend();
      static auto* atfork_once = new std::once_flag();
      std::call_once(*atfork_once, [&]() {
        (void)registerMutex();
        s.spawner_pid.store(getpid(), std::memory_order_release);
        const bool owned =
            atfork::registerHandlers(runtimeAtforkPrepare, runtimeAtforkParent,
                                     runtimeAtforkChild, &g_atfork_cookie);
        g_atfork_owned.store(owned, std::memory_order_relaxed);
        g_atfork_registered.store(true, std::memory_order_release);
      });
      installHooks();
    }
    LOGI("HYOS: module registered (%d)", index + 1);
    return ZN_SUCCESS;
#if defined(__cpp_exceptions)
  } catch (...) {
    LOGE("HYOS: module registration failed with an exception");
    return ZN_FAILED;
  }
#endif
}

const ZygiskNextRuntime* runtime() { return &kRuntime; }

bool atforkRemovable() {
  return !g_atfork_registered.load(std::memory_order_acquire) ||
         g_atfork_owned.load(std::memory_order_relaxed);
}

bool removeAtfork() {
  if (!g_atfork_registered.load(std::memory_order_acquire)) return true;
  if (!g_atfork_owned.load(std::memory_order_relaxed)) return false;
  atfork::unregisterHandlers(&g_atfork_cookie);
  g_atfork_registered.store(false, std::memory_order_release);
  return true;
}

}  // namespace znn::hyos
