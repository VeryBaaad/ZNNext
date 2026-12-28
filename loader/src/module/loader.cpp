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

#include "module/loader.h"

#include <dlfcn.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "api/api.h"
#include "hook/engine.h"
#include "ipc/channel.h"
#include "log.h"
#include "module/handle.h"
#include "module/linker.h"
#include "process/self.h"
#include "utils/atfork_handlers.h"
#include "utils/dlext.h"
#include "utils/elf_util.h"

namespace znn::module {
namespace {

struct LoadRecord {
  const std::string& path;
  std::chrono::steady_clock::time_point start =
      std::chrono::steady_clock::now();
  bool loaded = false;

  ~LoadRecord() {
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - start);
    const char* slash = strrchr(path.c_str(), '/');
    const char* name = slash ? slash + 1 : path.c_str();
    for (const unsigned char* ch = reinterpret_cast<const unsigned char*>(name);
         *ch; ++ch) {
      if (*ch < 32 || *ch == 127) {
        name = "?";
        break;
      }
    }
    __android_log_print(ANDROID_LOG_INFO, "ZNNextLoad", "%s %lld %s",
                        loaded ? "loaded" : "failed",
                        static_cast<long long>(elapsed.count()),
                        *name ? name : "?");
  }
};

std::mutex& loadedMutex() {
  static auto* m = new std::mutex();
  return *m;
}

char g_atfork_cookie = 0;
std::atomic<bool> g_atfork_owned{false};
std::atomic<bool> g_atfork_registered{false};

std::vector<ModuleHandle*>& loadedModules() {
  static auto* v = new std::vector<ModuleHandle*>();
  return *v;
}

void companionAtforkPrepare() {
  linker::prepareFork();
  loadedMutex().lock();
  for (ModuleHandle* h : loadedModules()) {
    if (h) h->companion_mutex.lock();
  }
  hook::engineAtforkPrepare();
  api::hookAtforkPrepare();
  process::btiAtforkPrepare();
}

void companionAtforkParent() {
  process::btiAtforkParent();
  api::hookAtforkParent();
  hook::engineAtforkParent();
  auto& modules = loadedModules();
  for (auto it = modules.rbegin(); it != modules.rend(); ++it) {
    if (*it) (*it)->companion_mutex.unlock();
  }
  loadedMutex().unlock();
  linker::parentFork();
}

void companionAtforkChild() {
  process::btiAtforkChild();
  api::hookAtforkChild();
  hook::engineAtforkChild();
  auto& modules = loadedModules();
  for (auto it = modules.rbegin(); it != modules.rend(); ++it) {
    if (*it) {
      (*it)->companion_accepting = false;
      (*it)->companion_listen_fd.closeIfOwned();
      (*it)->companion_in_flight_listen_fd.closeIfOwned();
      (*it)->companion_channel.closeIfOwned();
      (*it)->companion_mutex.unlock();
    }
  }
  loadedMutex().unlock();
  linker::childFork();
}

void ensureCompanionAtforkRegistered() {
  static auto* atfork_once = new std::once_flag();
  std::call_once(*atfork_once, [] {
    (void)loadedMutex();
    (void)loadedModules();
    const bool owned =
        atfork::registerHandlers(companionAtforkPrepare, companionAtforkParent,
                                 companionAtforkChild, &g_atfork_cookie);
    g_atfork_owned.store(owned, std::memory_order_relaxed);
    g_atfork_registered.store(true, std::memory_order_release);
  });
}

int openCompanionChannel(const Plan& plan, const PlanModule& module) {
  const int fd = ipc::bindChannel(plan.nonce, module.index);
  if (fd < 0) {
    LOGE("module %s: cannot open its companion channel", module.path.c_str());
  }
  return fd;
}

void loadEntry(const Plan& plan, PlanModule& entry) {
  LoadRecord record{entry.path};
  int module_fd = entry.fd;
  entry.fd = -1;
  struct FdGuard {
    int* fd;
    ~FdGuard() {
      if (*fd >= 0) {
        close(*fd);
        *fd = -1;
      }
    }
  } fd_guard{&module_fd};

#if defined(__cpp_exceptions)
  try {
#endif
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size > 0) {
      size_t min_align = 0;
      if (!elfLoadSegmentsFitPageSize(module_fd, static_cast<size_t>(page_size),
                                      &min_align) &&
          min_align != 0) {
        LOGW(
            "%s is ELF-aligned to %zu bytes, but this process uses %ld-byte "
            "pages; rebuild it with -Wl,-z,max-page-size=%ld",
            entry.path.c_str(), min_align, page_size, page_size);
      }
    }

    const int orig_fd = module_fd;
    auto library = std::make_unique<linker::Library>();
    const linker::Backend backend = linker::parseBackend(plan.linker);
    if (!library->load(module_fd, entry.path.c_str(), backend)) {
      LOGE("%s could not be loaded with the selected linker (fd %d)",
           entry.path.c_str(), orig_fd);
      return;
    }
    close(module_fd);
    module_fd = -1;

    auto* m = reinterpret_cast<ZygiskNextModule*>(library->symbol("zn_module"));
    if (!m || !m->onModuleLoaded) {
      LOGE("%s does not export zn_module", entry.path.c_str());
      return;
    }
    if (m->target_api_version < 1 ||
        m->target_api_version > ZYGISK_NEXT_API_VERSION) {
      LOGW("%s declares API version %d, which is not supported",
           entry.path.c_str(), m->target_api_version);
      return;
    }

    auto handle = std::unique_ptr<ModuleHandle>(new ModuleHandle());
    handle->lib_path = entry.path;
    handle->module_library = std::move(*library);

    if (entry.companion) {
      handle->has_companion = true;
      handle->companion_nonce = plan.nonce;
      handle->companion_index = entry.index;
      memcpy(handle->companion_token, plan.token,
             sizeof(handle->companion_token));
      handle->listener_owner_pid = getpid();
      handle->companion_listen_fd.adopt(openCompanionChannel(plan, entry));
    }

    ModuleHandle* raw_handle = handle.get();
    raw_handle->module_callback = m->onModuleLoaded;
    raw_handle->module_api = api::apiForVersion(m->target_api_version);
    ensureCompanionAtforkRegistered();
    {
      std::lock_guard<std::mutex> lk(loadedMutex());
      loadedModules().push_back(raw_handle);
      handle.release();
    }

    struct CompanionLoadCleanup {
      ModuleHandle* handle;
      bool is_spawner;
      bool* loaded;
      ~CompanionLoadCleanup() {
        if (!handle || !handle->has_companion) return;
        if (!*loaded) {
          std::unique_lock<std::mutex> lk(handle->companion_mutex);
          handle->companion_cv.wait(
              lk, [&] { return !handle->companion_accepting; });
          handle->companion_listen_fd.closeIfOwned();
          handle->companion_channel.closeIfOwned();
          return;
        }
        if (!is_spawner) return;

        int listen_fd = -1;
        bool listen_matches = false;
        uint32_t nonce = 0;
        {
          std::unique_lock<std::mutex> lk(handle->companion_mutex);
          handle->companion_cv.wait(
              lk, [&] { return !handle->companion_accepting; });
          if (!handle->companion_channel.valid() &&
              handle->companion_listen_fd.valid()) {
            handle->companion_in_flight_listen_fd =
                handle->companion_listen_fd.release();
            listen_fd = handle->companion_in_flight_listen_fd.fd;
            listen_matches = handle->companion_in_flight_listen_fd.matches();
            nonce = handle->companion_nonce;
            handle->companion_accepting = true;
          }
        }
        if (listen_fd >= 0) {
          if (listen_matches && handle->listener_owner_pid == getpid()) {
            constexpr int kSpawnerDrainTimeoutMs = 500;
            const int accepted =
                ipc::acceptChannel(listen_fd, nonce, kSpawnerDrainTimeoutMs);
            if (accepted >= 0) close(accepted);
          }
          std::lock_guard<std::mutex> lk(handle->companion_mutex);
          handle->companion_in_flight_listen_fd.closeIfOwned();
          handle->companion_accepting = false;
          handle->companion_cv.notify_all();
        }
        std::lock_guard<std::mutex> lk(handle->companion_mutex);
        handle->companion_listen_fd.closeIfOwned();
        handle->companion_in_flight_listen_fd.closeIfOwned();
        handle->companion_channel.closeIfOwned();
      }
    } companion_cleanup{raw_handle,
                        entry.companion && process::isSpawnerProcess(),
                        &record.loaded};

    LOGI("loading module %s (linker=%s, companion=%s, api=%d)",
         entry.path.c_str(), plan.linker.c_str(),
         entry.companion ? "yes" : "no", m->target_api_version);
    raw_handle->module_callback(raw_handle, raw_handle->module_api);
    record.loaded = true;
#if defined(__cpp_exceptions)
  } catch (...) {
    LOGE("module %s threw an exception during load", entry.path.c_str());
  }
#endif
}

}  // namespace

void ensureCoreAtforkRegistered() { ensureCompanionAtforkRegistered(); }

bool coreAtforkRemovable() {
  return !g_atfork_registered.load(std::memory_order_acquire) ||
         g_atfork_owned.load(std::memory_order_relaxed);
}

bool removeCoreAtforkRegistered() {
  if (!g_atfork_registered.load(std::memory_order_acquire)) return true;
  if (!g_atfork_owned.load(std::memory_order_relaxed)) return false;
  atfork::unregisterHandlers(&g_atfork_cookie);
  g_atfork_registered.store(false, std::memory_order_release);
  return true;
}

bool reloadModule(const std::string& path) {
  bool reloaded = false;
  std::lock_guard<std::mutex> lock(loadedMutex());
  for (ModuleHandle* handle : loadedModules()) {
    if (!handle || !handle->module_callback || handle->lib_path != path)
      continue;
    LOGI("reloading module %s", path.c_str());
    handle->module_callback(handle, handle->module_api);
    reloaded = true;
  }
  return reloaded;
}

bool hasLoadedModules() {
  std::lock_guard<std::mutex> lock(loadedMutex());
  return !loadedModules().empty();
}

void startReloadServer() {
  static std::once_flag once;
  std::call_once(once, [] {
    std::thread([] {
      const int server = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
      if (server < 0) return;
      sockaddr_un address{};
      address.sun_family = AF_UNIX;
      const std::string name = "znn_reload_" + std::to_string(getpid());
      address.sun_path[0] = '\0';
      memcpy(address.sun_path + 1, name.data(), name.size());
      const socklen_t length = static_cast<socklen_t>(
          offsetof(sockaddr_un, sun_path) + 1 + name.size());
      if (bind(server, reinterpret_cast<sockaddr*>(&address), length) != 0 ||
          listen(server, 4) != 0) {
        close(server);
        return;
      }
      for (;;) {
        const int client = accept4(server, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) continue;
        ucred credentials{};
        socklen_t credentials_length = sizeof(credentials);
        bool allowed = getsockopt(client, SOL_SOCKET, SO_PEERCRED, &credentials,
                                  &credentials_length) == 0 &&
                       credentials.uid == 0;
        char path[PATH_MAX]{};
        const ssize_t size =
            allowed ? read(client, path, sizeof(path) - 1) : -1;
        bool reloaded = size > 0 && reloadModule(std::string(
                                        path, static_cast<size_t>(size)));
        const uint8_t result = reloaded ? 0 : 1;
        (void)write(client, &result, sizeof(result));
        close(client);
      }
    }).detach();
  });
}

void loadAll(Plan& plan) {
  size_t count = 0;
  for (const auto& entry : plan.modules) {
    if (!entry.zygisk) ++count;
  }
  LOGI("loading %zu module(s) from the boot plan", count);
  for (auto& entry : plan.modules) {
    if (entry.zygisk) continue;
    loadEntry(plan, entry);
  }
  if (count > 0) startReloadServer();
}

}  // namespace znn::module
