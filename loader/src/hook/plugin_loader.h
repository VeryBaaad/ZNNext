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
 * Copyright (C) 2026 Rouyashiki Developers
 * Copyright (C) 2026 VeryBaaad <verybaaad@outlook.com>
 */

#pragma once

#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>

#include "hook/backend.h"
#include "hook/plugin_atfork.h"
#include "log.h"
#include "process/self.h"
#include "utils/dlext.h"
#include "utils/elf_nodelete.h"

namespace znn::hook::detail {

constexpr int kMinStagedFd = 512;

struct StagedFd {
  int fd = -1;
  uint64_t dev = 0;
  uint64_t ino = 0;
};

inline void closeRawFdIfOpen(int* fd) {
  if (fd && *fd >= 0) {
    close(*fd);
    *fd = -1;
  }
}

inline bool sameStagedInode(const StagedFd& staged) {
  if (staged.fd < 0) return false;
  struct stat st{};
  if (fstat(staged.fd, &st) != 0) return false;
  return static_cast<uint64_t>(st.st_dev) == staged.dev &&
         static_cast<uint64_t>(st.st_ino) == staged.ino;
}

inline void closeStagedFd(StagedFd* staged) {
  if (!staged || staged->fd < 0) return;
  if (sameStagedInode(*staged)) {
    close(staged->fd);
  }
  *staged = StagedFd{};
}

inline StagedFd adoptStagedFd(int* raw_fd) {
  StagedFd out{};
  if (!raw_fd || *raw_fd < 0) return out;

  int fd = *raw_fd;
  *raw_fd = -1;

  struct stat st{};
  if (fstat(fd, &st) != 0) {
    close(fd);
    return out;
  }

  const int moved = fcntl(fd, F_DUPFD_CLOEXEC, kMinStagedFd);
  if (moved >= 0) {
    close(fd);
    fd = moved;
  } else {
    const int flags = fcntl(fd, F_GETFD);
    if (flags >= 0 && (flags & FD_CLOEXEC) == 0) {
      (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
  }

  out.fd = fd;
  out.dev = static_cast<uint64_t>(st.st_dev);
  out.ino = static_cast<uint64_t>(st.st_ino);
  return out;
}

inline void* loadLibraryFromFd(StagedFd* io_fd, const std::string& soname) {
  if (!io_fd || io_fd->fd < 0) {
    LOGE("hook plugin %s: no plugin descriptor provided", soname.c_str());
    return nullptr;
  }

  const StagedFd staged = *io_fd;
  *io_fd = StagedFd{};
  if (!sameStagedInode(staged)) {
    LOGE("hook plugin %s: staged descriptor %d is no longer valid",
         soname.c_str(), staged.fd);
    return nullptr;
  }

  if (!znn::clearElfNodeleteFlag(staged.fd)) {
    LOGW("hook plugin %s: cannot clear the NODELETE flag", soname.c_str());
  }
  void* handle = dlopenFd(staged.fd, soname.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (sameStagedInode(staged)) {
    close(staged.fd);
  }
  if (!handle) {
    const char* err = dlerror();
    LOGE("failed to load %s (fd %d): %s", soname.c_str(), staged.fd,
         err ? err : "unknown error");
    return nullptr;
  }
  return handle;
}

inline bool hostServicesValid(const backend::HostServices* host) {
  return host && host->abi_version == backend::kBackendAbiVersion &&
         host->make_code_pages_writable && host->apply_code_page_protection &&
         host->find_memory_protection && host->query_executable_span &&
         host->current_caller_owner && host->record_code_entry_bti &&
         host->patch_got_slots && host->write_code_bytes &&
         host->check_arm64_relocated_bti_safety;
}

inline bool metadataTextValid(const char* value, size_t limit) {
  if (!value) return false;
  const size_t size = strnlen(value, limit + 1);
  if (size == 0 || size > limit) return false;
  bool nonblank = false;
  for (size_t index = 0; index < size; ++index) {
    const unsigned char ch = static_cast<unsigned char>(value[index]);
    if (ch < 0x20 || ch == 0x7f) return false;
    nonblank |= ch != ' ';
  }
  return nonblank;
}

inline bool metadataUrlValid(const char* value) {
  if (!metadataTextValid(value, 2048) ||
      std::strncmp(value, "https://", 8) != 0 || value[8] == '\0' ||
      value[8] == '/') {
    return false;
  }
  bool in_authority = true;
  for (const char* cursor = value + 8; *cursor; ++cursor) {
    if (*cursor == ' ') return false;
    if (*cursor == '/') in_authority = false;
    if (in_authority && *cursor == '@') return false;
  }
  return true;
}

template <typename Traits>
bool pluginMetadataValid(void* handle, const typename Traits::Engine& engine) {
  (void)dlerror();
  auto query = reinterpret_cast<backend::PluginMetadataQueryFn>(
      dlsym(handle, backend::kPluginMetadataQuerySymbol));
  if (!query) {
    (void)dlerror();
    return false;
  }
  const backend::PluginMetadata* metadata = query();
  return metadata &&
         metadata->abi_version == backend::kPluginMetadataAbiVersion &&
         metadata->struct_size >= sizeof(backend::PluginMetadata) &&
         metadata->version_code != 0 &&
         metadataTextValid(metadata->name, 128) &&
         metadataTextValid(metadata->id, 48) &&
         std::strcmp(metadata->id, Traits::engineName(engine)) == 0 &&
         metadataTextValid(metadata->kind, 6) &&
         std::strcmp(metadata->kind, Traits::kindName()) == 0 &&
         metadataTextValid(metadata->android_abi, 16) &&
         std::strcmp(metadata->android_abi, ZNN_ANDROID_ABI) == 0 &&
         metadataUrlValid(metadata->repository) &&
         (!metadata->update_url || metadataUrlValid(metadata->update_url)) &&
         metadataTextValid(metadata->license, 512);
}

template <typename Vtable>
struct LoadedPluginHandle {
  void* dl_handle = nullptr;
  const Vtable* vtable = nullptr;
  std::string soname;
  uintptr_t atfork_base = 0;
  bool atfork_armed = false;
  bool unload_safe = true;
};

template <typename Vtable>
void closeLoadedPlugin(LoadedPluginHandle<Vtable>* loaded) {
  if (!loaded || !loaded->dl_handle) return;
  if (!loaded->unload_safe) {
    LOGW("%s: leaving the plugin loaded because its atfork state is unknown",
         loaded->soname.c_str());
    loaded->dl_handle = nullptr;
    loaded->vtable = nullptr;
    return;
  }
  if (loaded->atfork_armed) plugin_atfork::disarm(loaded->atfork_base);
  dlclose(loaded->dl_handle);
  loaded->dl_handle = nullptr;
  loaded->vtable = nullptr;
}

template <typename Traits>
LoadedPluginHandle<typename Traits::Vtable> openPlugin(
    const typename Traits::Engine& engine, StagedFd* io_fd) {
  LoadedPluginHandle<typename Traits::Vtable> out{};
  out.soname = Traits::sonamePrefix();
  out.soname += Traits::engineName(engine);
  out.soname += ".so";

  void* handle = loadLibraryFromFd(io_fd, out.soname);
  if (!handle) return out;

  if (!pluginMetadataValid<Traits>(handle, engine)) {
    LOGE("%s exported incompatible plugin metadata", out.soname.c_str());
    dlclose(handle);
    return out;
  }

  (void)dlerror();
  auto query = reinterpret_cast<typename Traits::QueryFn>(
      dlsym(handle, Traits::querySymbol()));
  if (!query) {
    (void)dlerror();
    LOGE("%s does not export %s", out.soname.c_str(), Traits::querySymbol());
    dlclose(handle);
    return out;
  }

  const typename Traits::Vtable* vtable = query();
  if (!vtable || vtable->abi_version != backend::kBackendAbiVersion ||
      !vtable->init || !vtable->hook || !vtable->name) {
    LOGE("%s exported an incompatible %s backend vtable", out.soname.c_str(),
         Traits::kindLabel());
    dlclose(handle);
    return out;
  }

  (void)dlerror();
  auto bind_host = reinterpret_cast<backend::BackendBindHostFn>(
      dlsym(handle, backend::kBackendBindHostSymbol));
  if (!bind_host) {
    (void)dlerror();
    LOGE("%s does not export %s", out.soname.c_str(),
         backend::kBackendBindHostSymbol);
    dlclose(handle);
    return out;
  }

  const backend::HostServices* host = process::hostServices();
  if (!hostServicesValid(host)) {
    LOGE("%s: host services ABI v%u unavailable", out.soname.c_str(),
         backend::kBackendAbiVersion);
    dlclose(handle);
    return out;
  }
  bind_host(host);

  const plugin_atfork::ArmResult atfork =
      plugin_atfork::arm(const_cast<typename Traits::Vtable*>(vtable));
  out.atfork_base = atfork.base;
  out.atfork_armed = atfork.armed;
  out.unload_safe = atfork.unload_safe;
  if (!out.unload_safe) {
    LOGW("%s: cannot track pthread_atfork handlers", out.soname.c_str());
  }
  out.dl_handle = handle;
  out.vtable = vtable;
  return out;
}

template <typename Traits>
class BackendSlot {
 public:
  using Engine = typename Traits::Engine;
  using Vtable = typename Traits::Vtable;

  const Vtable* activeVtable() const {
    return vtable_.load(std::memory_order_acquire);
  }

  void configure(const Engine& requested, int requested_fd,
                 const Engine& fallback, int fallback_fd) {
    std::lock_guard<std::mutex> lock(mutex_);
    const Engine resolved =
        Traits::isSupported(requested) ? requested : Traits::disabled();
    const Engine resolved_fb =
        (resolved != Traits::disabled() && Traits::isSupported(fallback) &&
         fallback != resolved)
            ? fallback
            : Traits::disabled();
    if (!finalized_ && !initializing_) {
      closeStagedFd(&primary_fd_);
      closeStagedFd(&fallback_fd_);
      engine_ = resolved;
      fallback_engine_ = resolved_fb;
      if (resolved != Traits::disabled()) {
        primary_fd_ = adoptStagedFd(&requested_fd);
      }
      if (resolved_fb != Traits::disabled()) {
        fallback_fd_ = adoptStagedFd(&fallback_fd);
      }
    }
    closeRawFdIfOpen(&requested_fd);
    closeRawFdIfOpen(&fallback_fd);
  }

  void releaseUnusedStagedFds() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!initializing_) {
      closeStagedFd(&primary_fd_);
      closeStagedFd(&fallback_fd_);
      if (!finalized_) {
        engine_ = Traits::disabled();
        vtable_.store(nullptr, std::memory_order_release);
        finalized_ = true;
        done_.store(true, std::memory_order_release);
        cv_.notify_all();
      }
    }
  }

  void atforkPrepare() { mutex_.lock(); }

  void atforkParent() { mutex_.unlock(); }

  void atforkChild() {
    if (initializing_ && !finalized_) {
      closeStagedFd(&primary_fd_);
      closeStagedFd(&fallback_fd_);
      engine_ = Traits::disabled();
      vtable_.store(nullptr, std::memory_order_release);
      finalized_ = true;
      done_.store(true, std::memory_order_release);
      initializing_ = false;
    }
    mutex_.unlock();
  }

  const Vtable* acquire(bool& acquiring_flag) {
    if (done_.load(std::memory_order_acquire)) {
      return vtable_.load(std::memory_order_acquire);
    }
    if (acquiring_flag) return nullptr;

    struct RecursionGuard {
      bool* flag;
      ~RecursionGuard() { *flag = false; }
    } rec_guard{&acquiring_flag};
    acquiring_flag = true;

    Engine requested = Traits::disabled();
    Engine fallback = Traits::disabled();
    StagedFd primary_fd{};
    StagedFd fallback_fd{};
    struct ScopedFds {
      BackendSlot* slot;
      StagedFd* first;
      StagedFd* second;
      bool clear_global = false;
      ~ScopedFds() {
        closeStagedFd(first);
        closeStagedFd(second);
        if (clear_global) {
          std::lock_guard<std::mutex> lock(slot->mutex_);
          slot->primary_fd_ = StagedFd{};
          slot->fallback_fd_ = StagedFd{};
        }
      }
    } fd_guard{this, &primary_fd, &fallback_fd, false};

    {
      std::unique_lock<std::mutex> lock(mutex_);
      cv_.wait(lock, [this] { return finalized_ || !initializing_; });
      if (finalized_) {
        return vtable_.load(std::memory_order_acquire);
      }
      requested = engine_;
      fallback = fallback_engine_;
      primary_fd = primary_fd_;
      fallback_fd = fallback_fd_;
      if (requested == Traits::disabled()) {
        primary_fd_ = StagedFd{};
        fallback_fd_ = StagedFd{};
        finalized_ = true;
        done_.store(true, std::memory_order_release);
        cv_.notify_all();
        return nullptr;
      }
      initializing_ = true;
      fd_guard.clear_global = true;
    }

    struct InitGuard {
      BackendSlot* slot;
      bool active = true;
      ~InitGuard() {
        if (active) {
          std::lock_guard<std::mutex> lock(slot->mutex_);
          slot->engine_ = Traits::disabled();
          slot->vtable_.store(nullptr, std::memory_order_release);
          slot->finalized_ = true;
          slot->done_.store(true, std::memory_order_release);
          slot->initializing_ = false;
          slot->cv_.notify_all();
        }
      }
    } init_guard{this, true};

    Engine chosen = requested;
    const Vtable* ready = nullptr;
    void* ready_handle = nullptr;
    uintptr_t ready_atfork_base = 0;
    bool ready_atfork_armed = false;
    bool ready_unload_safe = true;
    {
      LoadedPluginHandle<Vtable> loaded{};
#if defined(__cpp_exceptions)
      try {
#endif
        loaded = openPlugin<Traits>(requested, &primary_fd);
        if (loaded.vtable) {
          if (loaded.vtable->init()) {
            ready = loaded.vtable;
            ready_handle = loaded.dl_handle;
            ready_atfork_base = loaded.atfork_base;
            ready_atfork_armed = loaded.atfork_armed;
            ready_unload_safe = loaded.unload_safe;
            closeStagedFd(&fallback_fd);
          } else {
            LOGW("%s initialization failed", loaded.soname.c_str());
            closeLoadedPlugin(&loaded);
          }
        }
#if defined(__cpp_exceptions)
      } catch (...) {
        LOGE("%s threw an exception during initialization",
             loaded.soname.empty() ? Traits::engineName(requested)
                                   : loaded.soname.c_str());
        closeLoadedPlugin(&loaded);
        ready = nullptr;
      }
#endif
    }

    if (!ready && fallback != Traits::disabled() && fallback != requested &&
        fallback_fd.fd >= 0) {
      LoadedPluginHandle<Vtable> fb{};
#if defined(__cpp_exceptions)
      try {
#endif
        fb = openPlugin<Traits>(fallback, &fallback_fd);
        if (fb.vtable && fb.vtable->init()) {
          LOGE("hook engines: selected %s %s=%s; %s unavailable in pid %d",
               ZNN_ANDROID_ABI, Traits::kindName(),
               Traits::engineName(fallback), Traits::engineName(requested),
               getpid());
          chosen = fallback;
          ready = fb.vtable;
          ready_handle = fb.dl_handle;
          ready_atfork_base = fb.atfork_base;
          ready_atfork_armed = fb.atfork_armed;
          ready_unload_safe = fb.unload_safe;
        } else {
          if (fb.vtable) LOGW("%s initialization failed", fb.soname.c_str());
          closeLoadedPlugin(&fb);
        }
#if defined(__cpp_exceptions)
      } catch (...) {
        LOGE("%s threw an exception during fallback initialization",
             fb.soname.empty() ? Traits::engineName(fallback)
                               : fb.soname.c_str());
        closeLoadedPlugin(&fb);
        ready = nullptr;
      }
#endif
    }

    if (!ready) {
      LOGE("hook engines: selected %s %s=disable; %s unavailable in pid %d",
           ZNN_ANDROID_ABI, Traits::kindName(), Traits::engineName(requested),
           getpid());
      chosen = Traits::disabled();
    }

    std::lock_guard<std::mutex> lock(mutex_);
    primary_fd_ = StagedFd{};
    fallback_fd_ = StagedFd{};
    fd_guard.clear_global = false;
    engine_ = chosen;
    dl_handle_ = ready_handle;
    atfork_base_ = ready_atfork_base;
    atfork_armed_ = ready_atfork_armed;
    unload_safe_ = ready_unload_safe;
    vtable_.store(ready, std::memory_order_release);
    finalized_ = true;
    done_.store(true, std::memory_order_release);
    initializing_ = false;
    init_guard.active = false;
    cv_.notify_all();
    return ready;
  }

  void release() {
    void* handle = nullptr;
    uintptr_t atfork_base = 0;
    bool atfork_armed = false;
    bool unload_safe = true;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      closeStagedFd(&primary_fd_);
      closeStagedFd(&fallback_fd_);
      handle = dl_handle_;
      atfork_base = atfork_base_;
      atfork_armed = atfork_armed_;
      unload_safe = unload_safe_;
      dl_handle_ = nullptr;
      atfork_base_ = 0;
      atfork_armed_ = false;
      unload_safe_ = true;
      engine_ = Traits::disabled();
      vtable_.store(nullptr, std::memory_order_release);
      finalized_ = true;
      done_.store(true, std::memory_order_release);
      initializing_ = false;
      cv_.notify_all();
    }
    if (!handle) return;
    if (!unload_safe) {
      LOGW("hook engines: leaving a loaded plugin behind");
      return;
    }
    if (atfork_armed) plugin_atfork::disarm(atfork_base);
    dlclose(handle);
  }

 private:
  std::mutex mutex_;
  std::condition_variable cv_;
  bool finalized_ = false;
  bool initializing_ = false;
  StagedFd primary_fd_{};
  StagedFd fallback_fd_{};
  Engine fallback_engine_ = Traits::disabled();
  std::atomic<bool> done_{false};
  Engine engine_ = Traits::disabled();
  std::atomic<const Vtable*> vtable_{nullptr};
  void* dl_handle_ = nullptr;
  uintptr_t atfork_base_ = 0;
  bool atfork_armed_ = false;
  bool unload_safe_ = true;
};

}  // namespace znn::hook::detail
