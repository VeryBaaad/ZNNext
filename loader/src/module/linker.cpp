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

#include "module/linker.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <link.h>
#include <linux/memfd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <mutex>
#include <vector>

#include "log.h"
#include "utils/dlext.h"

#if defined(ZNN_HAS_CSOLOADER)
#include "csoloader.h"
#endif

#if defined(ZNN_HAS_YUKILINKER)
extern "C" {
extern const unsigned char znn_yuki_backend_start[];
extern const unsigned char znn_yuki_backend_end[];
}
#endif

namespace znn::module::linker {
namespace {

std::atomic<bool> anonymous_memory{false};

struct DynamicState {
  void* handle = nullptr;
};

#if defined(ZNN_HAS_CSOLOADER)
struct CsoState {
  csoloader loader{};
};
#endif

#if defined(ZNN_HAS_YUKILINKER)
using YukiOpenFn = void* (*)(int, const char*, int);
using YukiSymbolFn = void* (*)(void*, const char*);
using YukiCloseFn = int (*)(void*);
using YukiForkFn = void (*)();
using YukiAfterForkFn = void (*)(int);
using YukiShutdownFn = int (*)();

struct YukiApi {
  void* library = nullptr;
  YukiOpenFn open = nullptr;
  YukiSymbolFn symbol = nullptr;
  YukiCloseFn close = nullptr;
  YukiForkFn prepare_fork = nullptr;
  YukiAfterForkFn after_fork = nullptr;
  YukiShutdownFn shutdown = nullptr;
};

struct YukiState {
  void* handle = nullptr;
};

YukiApi& yukiApi() {
  static auto* api = new YukiApi();
  return *api;
}

std::mutex& yukiMutex() {
  static auto* mutex = new std::mutex();
  return *mutex;
}

std::mutex& retainedYukiMutex() {
  static auto* mutex = new std::mutex();
  return *mutex;
}

std::vector<YukiState*>& retainedYukiStates() {
  static auto* states = new std::vector<YukiState*>();
  return *states;
}

void retainYukiState(YukiState* state) {
  if (!state) return;
  std::lock_guard<std::mutex> lock(retainedYukiMutex());
  retainedYukiStates().push_back(state);
}

void retryRetainedYukiStates() {
  std::lock_guard<std::mutex> lock(retainedYukiMutex());
  YukiApi& api = yukiApi();
  if (!api.close) return;
  auto& states = retainedYukiStates();
  for (auto it = states.begin(); it != states.end();) {
    if (api.close((*it)->handle)) {
      delete *it;
      it = states.erase(it);
    } else {
      ++it;
    }
  }
}

using AshmemCreateRegionFn = int (*)(const char*, size_t);

AshmemCreateRegionFn resolveAshmemCreateRegion() {
  static void* library = nullptr;
  static AshmemCreateRegionFn function = nullptr;
  if (function) return function;
  function = reinterpret_cast<AshmemCreateRegionFn>(
      dlsym(RTLD_DEFAULT, "ashmem_create_region"));
  if (function) return function;
  for (const char* name : {"libcutils.so", "libutils.so"}) {
    library = dlopen(name, RTLD_NOW | RTLD_LOCAL);
    if (!library) continue;
    function = reinterpret_cast<AshmemCreateRegionFn>(
        dlsym(library, "ashmem_create_region"));
    if (function) return function;
    dlclose(library);
    library = nullptr;
  }
  return nullptr;
}

int createYukiBackingFd(size_t size) {
#if defined(SYS_memfd_create)
  const int memfd = static_cast<int>(
      syscall(SYS_memfd_create, "znn-yukilinker", MFD_CLOEXEC));
  if (memfd >= 0) return memfd;
#endif
  const auto ashmem_create_region = resolveAshmemCreateRegion();
  if (!ashmem_create_region) return -1;
  const int fd = ashmem_create_region("znn-yukilinker", size);
  if (fd < 0) return -1;
  const int flags = fcntl(fd, F_GETFD);
  if (flags >= 0) fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
  return fd;
}

bool loadYukiApi() {
  std::lock_guard<std::mutex> lock(yukiMutex());
  YukiApi& api = yukiApi();
  if (api.open && api.symbol && api.close && api.prepare_fork &&
      api.after_fork) {
    retryRetainedYukiStates();
    return true;
  }

  const size_t size =
      static_cast<size_t>(znn_yuki_backend_end - znn_yuki_backend_start);
  const int fd = createYukiBackingFd(size);
  if (fd < 0) {
    LOGE("YukiLinker backend anonymous fd creation failed");
    return false;
  }
  size_t written = 0;
  while (written < size) {
    const ssize_t count =
        write(fd, znn_yuki_backend_start + written, size - written);
    if (count <= 0) break;
    written += static_cast<size_t>(count);
  }
  if (written != size) {
    LOGE("YukiLinker backend write failed");
    close(fd);
    return false;
  }

  if (lseek(fd, 0, SEEK_SET) < 0) {
    LOGE("YukiLinker backend rewind failed: %s", strerror(errno));
    close(fd);
    return false;
  }

  void* library =
      znn::dlopenFd(fd, "libznn_yukilinker_backend.so", RTLD_NOW | RTLD_LOCAL);
  close(fd);
  if (!library) {
    const char* error = dlerror();
    LOGE("YukiLinker backend load failed: %s", error ? error : "unknown error");
    return false;
  }

  api.library = library;
  api.open =
      reinterpret_cast<YukiOpenFn>(dlsym(library, "znn_yukilinker_open"));
  api.symbol =
      reinterpret_cast<YukiSymbolFn>(dlsym(library, "znn_yukilinker_symbol"));
  api.close =
      reinterpret_cast<YukiCloseFn>(dlsym(library, "znn_yukilinker_close"));
  api.prepare_fork = reinterpret_cast<YukiForkFn>(
      dlsym(library, "znn_yukilinker_prepare_fork"));
  api.after_fork = reinterpret_cast<YukiAfterForkFn>(
      dlsym(library, "znn_yukilinker_after_fork"));
  api.shutdown = reinterpret_cast<YukiShutdownFn>(
      dlsym(library, "znn_yukilinker_shutdown"));
  if (!api.open || !api.symbol || !api.close || !api.prepare_fork ||
      !api.after_fork) {
    LOGE("YukiLinker backend is missing an entry point");
    dlclose(library);
    api = YukiApi{};
    return false;
  }
  retryRetainedYukiStates();
  return true;
}
#endif

}  // namespace

Backend parseBackend(const std::string& name) {
  if (name == "csoloader") return Backend::CSOLoader;
  if (name == "yukilinker") return Backend::YukiLinker;
  return Backend::Dynamic;
}

Library::~Library() {
  close();
#if defined(ZNN_HAS_YUKILINKER)
  if (state_ && backend_ == Backend::YukiLinker) {
    retainYukiState(static_cast<YukiState*>(state_));
    state_ = nullptr;
  }
#endif
}

Library::Library(Library&& other) noexcept
    : backend_(other.backend_), state_(other.state_) {
  other.state_ = nullptr;
}

Library& Library::operator=(Library&& other) noexcept {
  if (this != &other) {
    close();
    if (state_) return *this;
    backend_ = other.backend_;
    state_ = other.state_;
    other.state_ = nullptr;
  }
  return *this;
}

bool Library::load(int fd, const char* path, Backend backend) {
  close();
  if (state_) return false;
  backend_ = backend;
  if (fd < 0 || !path) return false;

  if (backend == Backend::Dynamic) {
    auto* state = new DynamicState();
    state->handle = znn::dlopenFd(fd, path, RTLD_NOW | RTLD_LOCAL);
    if (!state->handle) {
      delete state;
      return false;
    }
    state_ = state;
    return true;
  }

#if defined(ZNN_HAS_CSOLOADER)
  if (backend == Backend::CSOLoader) {
    auto* state = new CsoState();
    char proc_path[64];
    snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);
    if (!csoloader_load(&state->loader, proc_path)) {
      delete state;
      LOGE("CSOLoader failed to load %s", path);
      LOGW("CSOLoader is not usable for %s; using Dynamic Linker", path);
      return load(fd, path, Backend::Dynamic);
    }
    state_ = state;
    return true;
  }
#else
  if (backend == Backend::CSOLoader) {
    LOGW("CSOLoader is unavailable for this ABI; using Dynamic Linker");
    return load(fd, path, Backend::Dynamic);
  }
#endif

#if defined(ZNN_HAS_YUKILINKER)
  if (backend == Backend::YukiLinker) {
    if (!loadYukiApi()) {
      LOGW("YukiLinker is unavailable; using Dynamic Linker");
      return load(fd, path, Backend::Dynamic);
    }
    auto* state = new YukiState();
    state->handle = yukiApi().open(fd, path, anonymous_memory.load() ? 0 : 1);
    if (!state->handle) {
      delete state;
      LOGE("YukiLinker failed to load %s", path);
      if (lseek(fd, 0, SEEK_SET) < 0) {
        LOGE("YukiLinker fallback rewind failed: %s", strerror(errno));
        return false;
      }
      LOGW("YukiLinker is not usable for %s; using Dynamic Linker", path);
      return load(fd, path, Backend::Dynamic);
    }
    state_ = state;
    return true;
  }
#else
  if (backend == Backend::YukiLinker) {
    LOGW("YukiLinker is unavailable for this ABI; using Dynamic Linker");
    return load(fd, path, Backend::Dynamic);
  }
#endif
  return false;
}

void* Library::symbol(const char* name) const {
  if (!state_ || !name) return nullptr;
  if (backend_ == Backend::Dynamic)
    return dlsym(static_cast<DynamicState*>(state_)->handle, name);
#if defined(ZNN_HAS_CSOLOADER)
  if (backend_ == Backend::CSOLoader)
    return csoloader_get_symbol(&static_cast<CsoState*>(state_)->loader, name);
#endif
#if defined(ZNN_HAS_YUKILINKER)
  if (backend_ == Backend::YukiLinker) {
    return loadYukiApi()
               ? yukiApi().symbol(static_cast<YukiState*>(state_)->handle, name)
               : nullptr;
  }
#endif
  return nullptr;
}

void Library::close() {
  if (!state_) return;
  if (backend_ == Backend::Dynamic) {
    auto* state = static_cast<DynamicState*>(state_);
    if (state->handle) dlclose(state->handle);
    delete state;
  }
#if defined(ZNN_HAS_CSOLOADER)
  else if (backend_ == Backend::CSOLoader) {
    auto* state = static_cast<CsoState*>(state_);
    csoloader_unload(&state->loader);
    delete state;
  }
#endif
#if defined(ZNN_HAS_YUKILINKER)
  else if (backend_ == Backend::YukiLinker) {
    auto* state = static_cast<YukiState*>(state_);
    if (loadYukiApi() && yukiApi().close(state->handle)) {
      delete state;
    } else {
      LOGW("YukiLinker retained a library while closing it");
      return;
    }
  }
#endif
  state_ = nullptr;
}

void setAnonymousMemory(bool enabled) {
  anonymous_memory.store(enabled, std::memory_order_relaxed);
}

void prepareFork() {
#if defined(ZNN_HAS_YUKILINKER)
  if (yukiApi().prepare_fork) yukiApi().prepare_fork();
#endif
}

void parentFork() {
#if defined(ZNN_HAS_YUKILINKER)
  if (yukiApi().after_fork) yukiApi().after_fork(0);
#endif
}

void childFork() {
#if defined(ZNN_HAS_YUKILINKER)
  if (yukiApi().after_fork) yukiApi().after_fork(1);
#endif
}

bool hasRetainedYukiStates() {
#if defined(ZNN_HAS_YUKILINKER)
  std::lock_guard<std::mutex> lock(retainedYukiMutex());
  return !retainedYukiStates().empty();
#else
  return false;
#endif
}

bool shutdownYukiBackend() {
#if defined(ZNN_HAS_YUKILINKER)
  std::lock_guard<std::mutex> lock(yukiMutex());
  YukiApi& api = yukiApi();
  if (!api.library) return true;
  retryRetainedYukiStates();
  if (hasRetainedYukiStates()) return false;
  if (!api.shutdown) return false;
  if (!api.shutdown()) return false;
  dlclose(api.library);
  api = YukiApi{};
  return true;
#else
  return true;
#endif
}

}  // namespace znn::module::linker
