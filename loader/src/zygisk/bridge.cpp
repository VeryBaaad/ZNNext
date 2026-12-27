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

#include "zygisk/bridge.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <regex.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>
#include <vector>

#include "hook/engine.h"
#include "hook/inline.h"
#include "hook/plt.h"
#include "hyos/runtime.h"
#include "ipc/channel.h"
#include "log.h"
#include "module/linker.h"
#include "module/loader.h"
#include "process/code_cleanup.h"
#include "process/deny.h"
#include "process/mount_deny.h"
#include "process/self.h"
#include "utils/atexit_scrub.h"
#include "utils/dlext.h"
#include "znn_zygisk_bridge.h"
#include "zygisk/native_trampoline.h"

namespace znn::zygisk {
namespace {

using EntryReadyFn = bool (*)(void*, uint32_t, JNIEnv*);
using HostInitFn = void (*)(const ZnnZygiskDeps*);

struct ModuleState {
  module::PlanModule module;
  std::vector<uint8_t> content;
  bool loaded = false;
  bool failed = false;
  module::linker::Library* library = nullptr;
};

struct ModuleEntry {
  std::vector<ModuleState> modules;
  std::string linker;
  uint32_t nonce = 0;
  uint8_t token[16]{};
  EntryReadyFn entry_ready = nullptr;
  void* host_handle = nullptr;
  void* pending_host_handle = nullptr;
  void* loader_handle = nullptr;
  bool active = false;
};

struct PendingRegister {
  bool by_inode = false;
  dev_t dev = 0;
  ino_t inode = 0;
  std::string regex;
  std::string symbol;
  void* replacement = nullptr;
  void** original = nullptr;
};

struct PendingExclude {
  std::string regex;
  std::string symbol;
};

struct AppliedRegister {
  void* base = nullptr;
  std::string symbol;
  void* replacement = nullptr;
  void* original = nullptr;
};

std::vector<AppliedRegister>& applied_registers() {
  static auto* records = new std::vector<AppliedRegister>();
  return *records;
}

bool released_engines = false;

ModuleEntry& entry() {
  static auto* state = new ModuleEntry();
  return *state;
}

std::vector<PendingRegister>& pending_registers() {
  static auto* records = new std::vector<PendingRegister>();
  return *records;
}

std::vector<PendingExclude>& pending_excludes() {
  static auto* records = new std::vector<PendingExclude>();
  return *records;
}

bool readModuleContent(ModuleState& item) {
  const int fd = item.module.fd;
  if (fd < 0) return false;
  struct stat status{};
  if (fstat(fd, &status) != 0 || status.st_size <= 0) {
    close(fd);
    item.module.fd = -1;
    return false;
  }
  if (lseek(fd, 0, SEEK_SET) < 0) {
    close(fd);
    item.module.fd = -1;
    return false;
  }
  const size_t size = static_cast<size_t>(status.st_size);
  item.content.resize(size);
  size_t done = 0;
  while (done < size) {
    const ssize_t count = read(fd, item.content.data() + done, size - done);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) break;
    done += static_cast<size_t>(count);
  }
  close(fd);
  item.module.fd = -1;
  if (done != size) {
    item.content.clear();
    return false;
  }
  return true;
}

using AshmemCreateRegionFn = int (*)(const char*, size_t);

int createAnonymousFd(size_t size) {
  int fd = -1;
#if defined(SYS_memfd_create)
  fd = static_cast<int>(syscall(SYS_memfd_create, "jit-cache", MFD_CLOEXEC));
#endif
  if (fd < 0) {
    static AshmemCreateRegionFn create = [] {
      auto* function = reinterpret_cast<AshmemCreateRegionFn>(
          dlsym(RTLD_DEFAULT, "ashmem_create_region"));
      if (function) return function;
      for (const char* name : {"libcutils.so", "libutils.so"}) {
        void* library = dlopen(name, RTLD_NOW | RTLD_LOCAL);
        if (!library) continue;
        function = reinterpret_cast<AshmemCreateRegionFn>(
            dlsym(library, "ashmem_create_region"));
        if (function) return function;
        dlclose(library);
      }
      return function;
    }();
    if (create) {
      fd = create("jit-cache", size);
      if (fd >= 0) {
        const int flags = fcntl(fd, F_GETFD);
        if (flags >= 0) (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
      }
    }
  }
  return fd;
}

bool loadOne(ModuleEntry& state, ModuleState& item, JNIEnv* env) {
  module::PlanModule& module = item.module;
  if (item.content.empty()) return false;
  const int load_fd = createAnonymousFd(item.content.size());
  if (load_fd < 0) {
    LOGE("zygisk: cannot create a descriptor for %s", module.path.c_str());
    return false;
  }
  size_t written = 0;
  while (written < item.content.size()) {
    const ssize_t count = write(load_fd, item.content.data() + written,
                                item.content.size() - written);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) break;
    written += static_cast<size_t>(count);
  }
  if (written != item.content.size() || lseek(load_fd, 0, SEEK_SET) < 0) {
    LOGE("zygisk: cannot write %s into memory", module.path.c_str());
    close(load_fd);
    return false;
  }
  auto* library = new module::linker::Library();
  const module::linker::Backend backend =
      module::linker::parseBackend(state.linker);
  const std::string anonymous_origin =
      "/jit-cache/" + std::to_string(module.index);
  const bool loaded = library->load(load_fd, anonymous_origin.c_str(), backend);
  close(load_fd);
  if (!loaded) {
    const char* error = dlerror();
    LOGE("zygisk: cannot load %s: %s", module.path.c_str(),
         error ? error : "(no dynamic linker error)");
    delete library;
    return false;
  }
  void* symbol = library->symbol("zygisk_module_entry");
  if (!symbol || !state.entry_ready) {
    LOGE("zygisk: %s has no zygisk_module_entry", module.path.c_str());
    delete library;
    return false;
  }
  const bool accepted = state.entry_ready(symbol, module.index, env);
  if (!accepted) {
    delete library;
    return false;
  }
  item.library = library;
  return true;
}

std::string moduleDirectory(const std::string& library_path) {
  const size_t zygisk = library_path.rfind("/zygisk/");
  if (zygisk != std::string::npos) return library_path.substr(0, zygisk);
  const size_t slash = library_path.rfind('/');
  if (slash == std::string::npos) return {};
  const std::string parent = library_path.substr(0, slash);
  const size_t second = parent.rfind('/');
  if (second == std::string::npos) return {};
  return parent.substr(0, second);
}

void loadModules(void*, JNIEnv* env) {
  ModuleEntry& state = entry();
  if (!state.active) return;
  for (auto& item : state.modules) {
    if (item.loaded || item.failed) continue;
    if (loadOne(state, item, env)) {
      item.loaded = true;
    } else {
      item.failed = true;
    }
  }
}

void unloadModule(void*, uint32_t index) {
  ModuleEntry& state = entry();
  for (auto& item : state.modules) {
    if (item.module.index != index || !item.library) continue;
    delete item.library;
    item.library = nullptr;
    std::vector<uint8_t>().swap(item.content);
    item.loaded = false;
    item.failed = true;
    return;
  }
}

int connectCompanion(void*, uint32_t index) {
  ModuleEntry& state = entry();
  for (const auto& item : state.modules) {
    if (item.module.index != index) continue;
    if (!item.module.companion) return -1;
    return ipc::connectCompanionChannel(state.nonce, index, state.token);
  }
  return -1;
}

int getModuleDir(void*, uint32_t index) {
  ModuleEntry& state = entry();
  for (const auto& item : state.modules) {
    if (item.module.index != index) continue;
    const int remote =
        ipc::connectModuleDirChannel(state.nonce, index, state.token);
    if (remote >= 0) return remote;
    const std::string directory = moduleDirectory(item.module.path);
    if (directory.empty()) return -1;
    const int fd = open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
      LOGW("zygisk: cannot open module directory %s", directory.c_str());
    }
    return fd;
  }
  return -1;
}

bool isExcluded(const std::string& path, const std::string& symbol) {
  for (const auto& exclude : pending_excludes()) {
    regex_t expression{};
    if (regcomp(&expression, exclude.regex.c_str(), REG_NOSUB) != 0) {
      continue;
    }
    const bool matches = regexec(&expression, path.c_str(), 0, nullptr, 0) == 0;
    regfree(&expression);
    if (!matches) continue;
    if (exclude.symbol.empty() || exclude.symbol == symbol) return true;
  }
  return false;
}

bool commitPending(void*) {
  const auto maps = process::parseMaps("self");
  bool ok = true;
  for (const auto& pending : pending_registers()) {
    if (pending.by_inode) {
      for (const auto& map : maps) {
        if (map.offset != 0 || map.dev != pending.dev ||
            map.inode != pending.inode) {
          continue;
        }
        if (!hook::pltHook(reinterpret_cast<void*>(map.start),
                           pending.symbol.c_str(), pending.replacement,
                           pending.original)) {
          ok = false;
        } else if (pending.original && *pending.original) {
          applied_registers().push_back({reinterpret_cast<void*>(map.start),
                                         pending.symbol, pending.replacement,
                                         *pending.original});
        }
      }
      continue;
    }
    regex_t expression{};
    if (regcomp(&expression, pending.regex.c_str(), REG_NOSUB) != 0) {
      ok = false;
      continue;
    }
    for (const auto& map : maps) {
      if (map.offset != 0 || !map.is_private || (map.perms & PROT_READ) == 0) {
        continue;
      }
      if (regexec(&expression, map.path.c_str(), 0, nullptr, 0) != 0) continue;
      if (isExcluded(map.path, pending.symbol)) continue;
      if (!hook::pltHook(reinterpret_cast<void*>(map.start),
                         pending.symbol.c_str(), pending.replacement,
                         pending.original)) {
        ok = false;
      } else if (pending.original && *pending.original) {
        applied_registers().push_back({reinterpret_cast<void*>(map.start),
                                       pending.symbol, pending.replacement,
                                       *pending.original});
      }
    }
    regfree(&expression);
  }
  pending_registers().clear();
  pending_excludes().clear();
  return ok;
}

bool registerInode(void*, dev_t dev, ino_t inode, const char* symbol,
                   void* replacement, void** original) {
  if (!symbol || !replacement) return false;
  PendingRegister pending;
  pending.by_inode = true;
  pending.dev = dev;
  pending.inode = inode;
  pending.symbol = symbol;
  pending.replacement = replacement;
  pending.original = original;
  pending_registers().push_back(std::move(pending));
  return true;
}

bool registerRegex(void*, const char* regex, const char* symbol,
                   void* replacement, void** original) {
  if (!regex || !symbol || !replacement) return false;
  PendingRegister pending;
  pending.regex = regex;
  pending.symbol = symbol;
  pending.replacement = replacement;
  pending.original = original;
  pending_registers().push_back(std::move(pending));
  return true;
}

void excludeRegex(void*, const char* regex, const char* symbol) {
  if (!regex) return;
  PendingExclude exclude;
  exclude.regex = regex;
  exclude.symbol = symbol ? symbol : "";
  pending_excludes().push_back(std::move(exclude));
}

void restoreAppliedRegisters() {
  auto& records = applied_registers();
  for (auto it = records.rbegin(); it != records.rend(); ++it) {
    if (it->base && !it->symbol.empty() && it->replacement && it->original) {
      (void)hook::gotRestore(it->base, it->symbol.c_str(), it->replacement,
                             it->original);
    }
  }
  records.clear();
}

bool restoreHook(void*, void* replacement) {
  if (!replacement) return false;
  bool found = false;
  bool restored = true;
  auto& records = applied_registers();
  for (auto it = records.begin(); it != records.end();) {
    if (it->replacement != replacement) {
      ++it;
      continue;
    }
    found = true;
    if (it->base && !it->symbol.empty() && it->original &&
        !hook::gotRestore(it->base, it->symbol.c_str(), it->replacement,
                          it->original)) {
      restored = false;
    }
    it = records.erase(it);
  }
  return !found || restored;
}

void requestHostUnload(void*) {
  ModuleEntry& state = entry();
  if (state.pending_host_handle) return;
  state.pending_host_handle = state.host_handle;
  state.host_handle = nullptr;
  state.entry_ready = nullptr;
  state.active = false;
}

void* finishHostUnload() {
  ModuleEntry& state = entry();
  void* handle = state.pending_host_handle;
  state.pending_host_handle = nullptr;
  if (!handle) return nullptr;
  clearNativeMethodTrampolines();
  if (dlclose(handle) != 0) {
    LOGE("zygisk: cannot unload the host library");
    return nullptr;
  }
  if (!released_engines) return nullptr;
  // Handlers registered without an owned cookie survive dlclose; keep the
  // loader mapped when they cannot be removed safely.
  if (!module::coreAtforkRemovable() || !hyos::atforkRemovable()) {
    return nullptr;
  }
  module::removeCoreAtforkRegistered();
  hyos::removeAtfork();
  void* loader_handle = state.loader_handle;
  state.loader_handle = nullptr;
  return loader_handle;
}

void releaseEngines(void*) {
  if (released_engines) return;
  if (module::hasLoadedModules() || hook::inlineHooksActive()) return;
  released_engines = true;
  restoreAppliedRegisters();
  hook::releaseHookEngines();
  hook::releaseInlineAllocations();
  (void)module::linker::shutdownYukiBackend();
  (void)atexit_scrub::scrubFingerprint();
}

}  // namespace

void* finishHostUnloadFromTrampoline() { return finishHostUnload(); }

void startup(module::Plan& plan, void* loader_handle) {
  ModuleEntry& state = entry();
  if (state.active) return;
  if (plan.zygisk_fd < 0) return;
  state.nonce = plan.nonce;
  state.loader_handle = loader_handle;
  memcpy(state.token, plan.token, sizeof(state.token));
  state.linker = plan.linker;
  for (auto& module : plan.modules) {
    if (!module.zygisk) continue;
    ModuleState item;
    item.module = std::move(module);
    if (!readModuleContent(item)) {
      LOGW("zygisk: cannot read %s", item.module.path.c_str());
      item.failed = true;
    }
    state.modules.push_back(std::move(item));
    module.fd = -1;
  }
  if (state.modules.empty()) return;

  const int host_fd = plan.zygisk_fd;
  plan.zygisk_fd = -1;
  void* handle = dlopenFd(host_fd, "/znn-host", RTLD_NOW | RTLD_LOCAL);
  if (host_fd >= 0) close(host_fd);
  if (!handle) {
    LOGE("zygisk: cannot load the built-in host: %s", dlerror());
    for (auto& item : state.modules) {
      if (item.module.fd >= 0) close(item.module.fd);
    }
    return;
  }
  auto init = reinterpret_cast<HostInitFn>(dlsym(handle, "znn_zygisk_init"));
  auto ready =
      reinterpret_cast<EntryReadyFn>(dlsym(handle, "znn_zygisk_module_loaded"));
  if (!init || !ready) {
    LOGE("zygisk: the built-in host is missing its exports");
    dlclose(handle);
    for (auto& item : state.modules) {
      if (item.module.fd >= 0) close(item.module.fd);
    }
    return;
  }
  state.entry_ready = ready;
  state.host_handle = handle;
  state.active = true;

  ZnnZygiskDeps deps{};
  deps.load_modules = &loadModules;
  deps.unload_module = &unloadModule;
  deps.connect_companion = &connectCompanion;
  deps.get_module_dir = &getModuleDir;
  deps.plt_register_inode = &registerInode;
  deps.plt_register_regex = &registerRegex;
  deps.plt_exclude = &excludeRegex;
  deps.plt_commit = &commitPending;
  deps.inline_hook = [](void* target, void* replacement,
                        void** original) -> bool {
    return hook::inlineHook(target, replacement, original);
  };
  deps.inline_unhook = [](void* target) -> bool {
    return hook::inlineUnhook(target);
  };
  deps.clean_process_code = [](void*) {
    process::clearStaleMainExecutablePages();
  };
  deps.process_flags = [](void*, uint32_t uid) {
    return process::denyFlags(uid);
  };
  deps.release_process_flags = [](void*) { process::releaseDenyState(); };
  deps.hide_denied_mounts = [](void*) { return process::hideDeniedMounts(); };
  deps.release_engines = &releaseEngines;
  deps.plt_restore = &restoreHook;
  deps.request_unload = &requestHostUnload;
  deps.native_method_trampoline = &wrapNativeMethod;
  init(&deps);
}

}  // namespace znn::zygisk
