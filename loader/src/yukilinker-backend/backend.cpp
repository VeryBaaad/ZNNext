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

#include <android/dlext.h>
#include <android/log.h>
#include <dlfcn.h>
#include <link.h>
#include <string.h>
#include <unistd.h>

#include <cstdint>
#include <mutex>
#include <new>
#include <string>

#include "yukilinker.h"

namespace {

struct YukiHandle {
  yukilinker_c_handle handle{};
};

yukilinker_c_runtime* runtime = nullptr;
yukilinker_c_namespace* system_namespace = nullptr;
std::mutex runtime_mutex;
thread_local char saved_dlerror[512]{};
thread_local bool has_saved_dlerror = false;

void saveDlerror(const char* message) {
  if (!message) return;
  size_t length = strnlen(message, sizeof(saved_dlerror) - 1);
  memcpy(saved_dlerror, message, length);
  saved_dlerror[length] = '\0';
  has_saved_dlerror = true;
}

__attribute__((noinline, disable_tail_calls)) void* systemDlopen(
    void*, const yukilinker_c_host_dlopen_request* request) {
  if (!request || !request->name) return nullptr;
  void* handle = nullptr;
  if (request->extension) {
    handle = android_dlopen_ext(
        request->name, request->flags,
        static_cast<const android_dlextinfo*>(request->extension));
  } else {
    handle = dlopen(request->name, request->flags);
  }
  if (!handle) saveDlerror(dlerror());
  return handle;
}

__attribute__((noinline, disable_tail_calls)) int systemDlsym(
    void*, void* handle, const char* name, const char* version,
    void** address) {
  if (!name || !address) return 0;
  (void)dlerror();
  void* result = version ? dlvsym(handle, name, version) : dlsym(handle, name);
  if (const char* error = dlerror()) {
    saveDlerror(error);
    return 0;
  }
  *address = result;
  return 1;
}

__attribute__((noinline, disable_tail_calls)) int systemDlclose(void*,
                                                                void* handle) {
  const int result = dlclose(handle);
  if (result != 0) saveDlerror(dlerror());
  return result;
}

__attribute__((noinline, disable_tail_calls)) int systemDladdr(
    void*, const void* address, Dl_info* info) {
  return dladdr(address, info);
}

__attribute__((noinline, disable_tail_calls)) char* systemDlerror(void*) {
  if (has_saved_dlerror) {
    has_saved_dlerror = false;
    return saved_dlerror;
  }
  return dlerror();
}

__attribute__((noinline, disable_tail_calls)) int systemIteratePhdr(
    void*, int (*callback)(struct dl_phdr_info*, size_t, void*), void* data) {
  return dl_iterate_phdr(callback, data);
}

size_t hostPageSize(void*) {
  const long size = sysconf(_SC_PAGESIZE);
  return size > 0 ? static_cast<size_t>(size) : 0;
}

int hostCloseFd(void*, int fd) { return close(fd); }

void hostLog(void*, uint32_t level, const char* message, size_t length) {
  const int priority = level >= 3   ? ANDROID_LOG_ERROR
                       : level == 2 ? ANDROID_LOG_WARN
                       : level == 1 ? ANDROID_LOG_INFO
                                    : ANDROID_LOG_DEBUG;
  __android_log_write(priority, "ZNNextYuki",
                      std::string(message, length).c_str());
}

const yukilinker_c_host_services services{
    sizeof(yukilinker_c_host_services),
    YUKILINKER_C_HOST_SERVICES_VERSION,
    nullptr,
    systemDlopen,
    systemDlsym,
    systemDlclose,
    systemDladdr,
    systemDlerror,
    systemIteratePhdr,
    hostLog,
    hostPageSize,
    hostCloseFd,
    nullptr,
};

bool ensureRuntime() {
  std::lock_guard<std::mutex> lock(runtime_mutex);
  if (runtime && system_namespace) return true;
  if (!runtime) runtime = yukilinker_c_runtime_create(&services);
  if (!runtime) return false;
  if (!system_namespace) {
    system_namespace = yukilinker_c_namespace_create(runtime, nullptr);
    if (!system_namespace) return false;
    const uint32_t flags =
        YUKILINKER_C_NAMESPACE_LINK_SYSTEM | YUKILINKER_C_NAMESPACE_LINK_ALL;
    if (yukilinker_c_namespace_link(runtime, system_namespace, nullptr, flags,
                                    nullptr) != YUKILINKER_C_OK) {
      (void)yukilinker_c_namespace_destroy(runtime, system_namespace);
      system_namespace = nullptr;
      return false;
    }
  }
  return true;
}

void logOpenError(const char* name, const yukilinker_c_error& error) {
  __android_log_print(
      ANDROID_LOG_ERROR, "ZNNextYuki",
      "PRIVATE open failed for %s: code=%u stage=%u symbol=%s detail=%s",
      name ? name : "<null>", error.detail.code, error.detail.stage,
      error.detail.symbol, error.system_message);
}

}  // namespace

extern "C" __attribute__((visibility("default"))) void* znn_yukilinker_open(
    int fd, const char* origin, int file_backed) {
  if (fd < 0 || !origin || !ensureRuntime()) return nullptr;
  auto* state = new (std::nothrow) YukiHandle();
  if (!state) return nullptr;
  yukilinker_c_open_options options{};
  options.size = sizeof(options);
  options.backend = YUKILINKER_C_BACKEND_PRIVATE;
  options.flags = RTLD_NOW | RTLD_LOCAL;
  options.file_backed = file_backed ? 1U : 0U;
  options.namespace_scope = system_namespace;
  options.origin = origin;
  options.force_load = 1;
  yukilinker_c_error error{};
  state->handle = yukilinker_c_open_fd(runtime, fd, &options, &error);
  if (state->handle.generation == 0) {
    logOpenError(origin, error);
    delete state;
    return nullptr;
  }
  return state;
}

extern "C" __attribute__((visibility("default"))) void* znn_yukilinker_symbol(
    void* opaque, const char* name) {
  if (!opaque || !name) return nullptr;
  auto* state = static_cast<YukiHandle*>(opaque);
  const auto result =
      yukilinker_c_lookup(runtime, state->handle, name, nullptr);
  if (!result.found) {
    logOpenError("symbol lookup", result.error);
    return nullptr;
  }
  return result.address;
}

extern "C" __attribute__((visibility("default"))) int znn_yukilinker_close(
    void* opaque) {
  if (!opaque) return 1;
  auto* state = static_cast<YukiHandle*>(opaque);
  const auto result = yukilinker_c_close(runtime, state->handle);
  if (result.handle_valid) {
    logOpenError("close", result.error);
    return 0;
  }
  delete state;
  return 1;
}

extern "C" __attribute__((visibility("default"))) void
znn_yukilinker_prepare_fork() {
  if (runtime) yukilinker_c_prepare_fork(runtime);
}

extern "C" __attribute__((visibility("default"))) void
znn_yukilinker_after_fork(int child) {
  if (runtime) yukilinker_c_after_fork(runtime, child != 0);
}

extern "C" __attribute__((visibility("default"))) int
znn_yukilinker_shutdown() {
  std::lock_guard<std::mutex> lock(runtime_mutex);
  if (!runtime) return 1;

  yukilinker_c_runtime_stats stats{};
  const bool stats_valid =
      yukilinker_c_query_stats(runtime, &stats) == YUKILINKER_C_OK;
  bool namespace_gone = false;
  if (system_namespace) {
    const uint32_t namespace_result =
        yukilinker_c_namespace_destroy(runtime, system_namespace);
    if (namespace_result == YUKILINKER_C_OK) {
      system_namespace = nullptr;
      namespace_gone = true;
    } else if (!stats_valid || stats.images != 0 || stats.handles != 0) {
      return 0;
    }
  }

  yukilinker_c_error_detail error{};
  if (!yukilinker_c_try_shutdown(runtime, &error)) return 0;
  if (!yukilinker_c_runtime_destroy(runtime)) return 0;
  // If the namespace could not be destroyed even though no images or handles
  // remain, retire the runtime anyway. Its caller stubs, atfork handlers, keys,
  // and process-exit entries are the sources of runtime residue; leaving the
  // namespace object behind is preferable to keeping the runtime active.
  if (!namespace_gone) system_namespace = nullptr;
  runtime = nullptr;
  return 1;
}
