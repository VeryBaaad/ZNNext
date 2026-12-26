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

#include "utils/dlext.h"

#include <android/dlext.h>
#include <dlfcn.h>
#include <sys/auxv.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <mutex>

extern "C" int __system_property_get(const char* name, char* value);

#include "log.h"
#include "process/self.h"
#include "utils/elf_util.h"

namespace znn {
namespace {

using PublicDlopenExtFn = void* (*)(const char*, int, const android_dlextinfo*);
using LoaderDlopenExtFn = void* (*)(const char*, int, const android_dlextinfo*,
                                    const void*);
using GetExportedNamespaceFn = android_namespace_t* (*)(const char*);
constexpr uint64_t kAndroidDlextForceLoad = 0x40;

int androidSdkLevel() {
  char value[92] = {};
  if (__system_property_get("ro.build.version.sdk", value) <= 0) return 0;
  return atoi(value);
}

struct ResolvedDlopenExt {
  void* libdl_handle = nullptr;
  PublicDlopenExtFn public_fn = nullptr;
  LoaderDlopenExtFn loader_fn = nullptr;
  android_namespace_t* apex_system_ns = nullptr;
  bool is_apex_process = false;
};

uintptr_t resolveLinkerSymbol(const char* symbol) {
#if defined(__LP64__)
  constexpr const char* kLinkers[] = {"linker64", "linker_asan64",
                                      "linker_hwasan64"};
#else
  constexpr const char* kLinkers[] = {"linker", "linker_asan"};
#endif
  for (const char* linker : kLinkers) {
    const uintptr_t address = resolveLibrarySymbol(linker, symbol);
    if (address != 0) return address;
  }
  return 0;
}

android_namespace_t* resolveApexSystemNamespace(bool is_apex_process) {
  if (!is_apex_process) return nullptr;

  GetExportedNamespaceFn get_ns = nullptr;
  void* libdl_android = nullptr;
  if (void* sym = dlsym(RTLD_DEFAULT, "android_get_exported_namespace")) {
    get_ns = reinterpret_cast<GetExportedNamespaceFn>(sym);
  } else {
    (void)dlerror();
    libdl_android = dlopen("libdl_android.so", RTLD_NOW | RTLD_NOLOAD);
    if (!libdl_android) (void)dlerror();
    if (libdl_android) {
      if (void* sym = dlsym(libdl_android, "android_get_exported_namespace")) {
        get_ns = reinterpret_cast<GetExportedNamespaceFn>(sym);
      } else {
        (void)dlerror();
      }
    }
    if (!get_ns) {
      if (const uintptr_t addr =
              resolveLinkerSymbol("__loader_android_get_exported_namespace")) {
        get_ns = reinterpret_cast<GetExportedNamespaceFn>(addr);
      }
    }
  }
  android_namespace_t* ns = get_ns ? get_ns("system") : nullptr;
  if (libdl_android) dlclose(libdl_android);
  return ns;
}

const void* executableEntryAddress() {
  uintptr_t entry = static_cast<uintptr_t>(getauxval(AT_ENTRY));
#if defined(__arm__)
  entry &= ~uintptr_t{1};
#endif
  return reinterpret_cast<const void*>(entry);
}

const ResolvedDlopenExt& resolvedDlopenExt() {
  static std::once_flag once;
  static ResolvedDlopenExt resolved;
  std::call_once(once, [] {
    if (void* symbol = dlsym(RTLD_DEFAULT, "android_dlopen_ext")) {
      resolved.public_fn = reinterpret_cast<PublicDlopenExtFn>(symbol);
    } else {
      (void)dlerror();
      void* libdl = dlopen("libdl.so", RTLD_NOW | RTLD_NOLOAD);
      if (!libdl) {
        (void)dlerror();
        libdl = dlopen("libdl.so", RTLD_NOW);
      }
      if (libdl) {
        if (void* symbol = dlsym(libdl, "android_dlopen_ext")) {
          resolved.libdl_handle = libdl;
          resolved.public_fn = reinterpret_cast<PublicDlopenExtFn>(symbol);
        } else {
          (void)dlerror();
          dlclose(libdl);
        }
      } else {
        (void)dlerror();
      }
    }

    const std::string exe = process::exePath();
    resolved.is_apex_process = (exe.rfind("/apex/", 0) == 0);
    resolved.apex_system_ns =
        resolveApexSystemNamespace(resolved.is_apex_process);

    if (const uintptr_t address =
            resolveLinkerSymbol("__loader_android_dlopen_ext")) {
      resolved.loader_fn = reinterpret_cast<LoaderDlopenExtFn>(address);
    }
  });
  return resolved;
}

void* invokeDlopenExt(const ResolvedDlopenExt& fn, const char* name, int flags,
                      const android_dlextinfo* ext, const void* caller_addr) {
  if (fn.public_fn) return fn.public_fn(name, flags, ext);
  return fn.loader_fn(name, flags, ext, caller_addr);
}

}  // namespace

void* dlopenFd(int fd, const char* name, int flags) {
  const ResolvedDlopenExt& fn = resolvedDlopenExt();
  if (!fn.public_fn && !fn.loader_fn) {
    (void)dlerror();
    LOGE("dlopen %s: this process has no android_dlopen_ext",
         name ? name : "<null>");
    return nullptr;
  }

  android_dlextinfo ext = {};
  ext.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
  if (androidSdkLevel() >= 23) ext.flags |= kAndroidDlextForceLoad;
  ext.library_fd = fd;
  if (fn.apex_system_ns) {
    ext.flags |= ANDROID_DLEXT_USE_NAMESPACE;
    ext.library_namespace = fn.apex_system_ns;
  }
  void* handle = invokeDlopenExt(fn, name, flags, &ext,
                                 reinterpret_cast<const void*>(&dlopenFd));
  const bool can_fallback_ns =
      fn.loader_fn != nullptr &&
      (fn.apex_system_ns != nullptr || fn.is_apex_process);
  if (handle || !can_fallback_ns) {
    return handle;
  }

  const void* entry = executableEntryAddress();
  if (!entry) return nullptr;

  (void)dlerror();
  (void)lseek(fd, 0, SEEK_SET);
  android_dlextinfo fallback_ext = {};
  fallback_ext.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
  if (androidSdkLevel() >= 23) {
    fallback_ext.flags |= kAndroidDlextForceLoad;
  }
  fallback_ext.library_fd = fd;
  return fn.loader_fn(name, flags, &fallback_ext, entry);
}

}  // namespace znn
