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

#pragma once

#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>

#include "hook/backend.h"
#include "log.h"
#include "process/self.h"
#include "utils/dlext.h"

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

template <typename Vtable>
struct LoadedPluginHandle {
  void* dl_handle = nullptr;
  const Vtable* vtable = nullptr;
  std::string soname;
};

template <typename Traits>
LoadedPluginHandle<typename Traits::Vtable> openPlugin(
    typename Traits::Engine engine, StagedFd* io_fd) {
  LoadedPluginHandle<typename Traits::Vtable> out{};
  out.soname = Traits::sonamePrefix();
  out.soname += Traits::engineName(engine);
  out.soname += ".so";

  void* handle = loadLibraryFromFd(io_fd, out.soname);
  if (!handle) return out;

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

  out.dl_handle = handle;
  out.vtable = vtable;
  return out;
}

template <typename Traits>
class BackendSlot {
 public:
  using Engine = typename Traits::Engine;
  using Vtable = typename Traits::Vtable;

  Engine currentEngine() const {
    return engine_.load(std::memory_order_acquire);
  }

  const Vtable* activeVtable() const {
    return vtable_.load(std::memory_order_acquire);
  }

  void configure(Engine requested, int requested_fd, Engine fallback,
                 int fallback_fd) {
    std::lock_guard<std::mutex> lock(mutex_);
    const Engine resolved =
        Traits::isSupported(requested) ? requested : Traits::kDisable;
    const Engine resolved_fb =
        (resolved != Traits::kDisable && Traits::isSupported(fallback) &&
         fallback != resolved)
            ? fallback
            : Traits::kDisable;
    if (!finalized_ && !initializing_) {
      closeStagedFd(&primary_fd_);
      closeStagedFd(&fallback_fd_);
      engine_.store(resolved, std::memory_order_release);
      fallback_engine_ = resolved_fb;
      if (resolved != Traits::kDisable) {
        primary_fd_ = adoptStagedFd(&requested_fd);
      }
      if (resolved_fb != Traits::kDisable) {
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
        engine_.store(Traits::kDisable, std::memory_order_release);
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
      engine_.store(Traits::kDisable, std::memory_order_release);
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

    Engine requested = Traits::kDisable;
    Engine fallback = Traits::kDisable;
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
      requested = engine_.load(std::memory_order_acquire);
      fallback = fallback_engine_;
      primary_fd = primary_fd_;
      fallback_fd = fallback_fd_;
      if (requested == Traits::kDisable) {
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
          slot->engine_.store(Traits::kDisable, std::memory_order_release);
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
    {
      LoadedPluginHandle<Vtable> loaded{};
#if defined(__cpp_exceptions)
      try {
#endif
        loaded = openPlugin<Traits>(requested, &primary_fd);
        if (loaded.vtable) {
          if (loaded.vtable->init()) {
            ready = loaded.vtable;
            closeStagedFd(&fallback_fd);
          } else {
            LOGW("%s initialization failed", loaded.soname.c_str());
            if (loaded.dl_handle) dlclose(loaded.dl_handle);
          }
        }
#if defined(__cpp_exceptions)
      } catch (...) {
        LOGE("%s threw an exception during initialization",
             loaded.soname.empty() ? Traits::engineName(requested)
                                   : loaded.soname.c_str());
        if (loaded.dl_handle) dlclose(loaded.dl_handle);
        ready = nullptr;
      }
#endif
    }

    if (!ready && fallback != Traits::kDisable && fallback != requested &&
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
        } else {
          if (fb.vtable) LOGW("%s initialization failed", fb.soname.c_str());
          if (fb.dl_handle) dlclose(fb.dl_handle);
        }
#if defined(__cpp_exceptions)
      } catch (...) {
        LOGE("%s threw an exception during fallback initialization",
             fb.soname.empty() ? Traits::engineName(fallback)
                               : fb.soname.c_str());
        if (fb.dl_handle) dlclose(fb.dl_handle);
        ready = nullptr;
      }
#endif
    }

    if (!ready) {
      LOGE("hook engines: selected %s %s=disable; %s unavailable in pid %d",
           ZNN_ANDROID_ABI, Traits::kindName(), Traits::engineName(requested),
           getpid());
      chosen = Traits::kDisable;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    primary_fd_ = StagedFd{};
    fallback_fd_ = StagedFd{};
    fd_guard.clear_global = false;
    engine_.store(chosen, std::memory_order_release);
    vtable_.store(ready, std::memory_order_release);
    finalized_ = true;
    done_.store(true, std::memory_order_release);
    initializing_ = false;
    init_guard.active = false;
    cv_.notify_all();
    return ready;
  }

 private:
  std::mutex mutex_;
  std::condition_variable cv_;
  bool finalized_ = false;
  bool initializing_ = false;
  StagedFd primary_fd_{};
  StagedFd fallback_fd_{};
  Engine fallback_engine_ = Traits::kDisable;
  std::atomic<bool> done_{false};
  std::atomic<Engine> engine_{Traits::defaultEngine()};
  std::atomic<const Vtable*> vtable_{nullptr};
};

}  // namespace znn::hook::detail
