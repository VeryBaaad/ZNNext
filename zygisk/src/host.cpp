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

#include <android/log.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <vector>

#include "host_internal.h"

namespace znn::zygisk {
namespace {

HostState g_state;
bool g_initialized = false;
void* g_original_create_vm = nullptr;
void* g_original_load_native_bridge = nullptr;
const RuntimeCallbacks* g_runtime_callbacks = nullptr;
void* g_create_vm_inline_target = nullptr;
void* g_load_native_bridge_inline_target = nullptr;
bool g_create_vm_plt_hooked = false;
bool g_load_native_bridge_plt_hooked = false;
#if !defined(__LP64__)
bool g_dlsym_plt_hooked = false;
#endif

using CreateVmFn = jint (*)(JavaVM**, JNIEnv**, void*);
using GetCreatedVmsFn = jint (*)(JavaVM**, jsize, jsize*);
using RegisterZygoteNativesFn = jint (*)(JNIEnv*);

bool load_native_bridge_wrapper(const char*, const RuntimeCallbacks*);
jint create_vm_wrapper(JavaVM**, JNIEnv**, void*);
#if !defined(__LP64__)
void* dlsym_wrapper(void*, const char*);
extern void* g_original_dlsym;
#endif

bool unhookInlineTarget(void*& target, const char* name) {
  if (!target) return true;
  if (!g_state.deps.inline_unhook || !g_state.deps.inline_unhook(target)) {
    __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                        "cannot remove the %s inline hook", name);
    return false;
  }
  Dl_info info{};
  const long page_size = sysconf(_SC_PAGESIZE);
  if (page_size > 0 && dladdr(target, &info) != 0 && info.dli_fname &&
      info.dli_fname[0] == '/' && strncmp(info.dli_fname, "/memfd:", 7) != 0) {
    const uintptr_t page = reinterpret_cast<uintptr_t>(target) &
                           ~(static_cast<uintptr_t>(page_size) - 1);
    (void)madvise(reinterpret_cast<void*>(page), static_cast<size_t>(page_size),
                  MADV_DONTNEED);
  }
  target = nullptr;
  return true;
}

bool bootstrapInlineHooksCleared() {
  return g_create_vm_inline_target == nullptr &&
         g_load_native_bridge_inline_target == nullptr;
}

void reset_force_unmount_options() {
  for (size_t i = 0; i < g_state.module_count; ++i) {
    g_state.modules[i].force_unmount = false;
  }
}

bool force_unmount_requested() {
  for (size_t i = 0; i < g_state.module_count; ++i) {
    if (g_state.modules[i].valid && g_state.modules[i].force_unmount) {
      return true;
    }
  }
  return false;
}

void maybeReleaseEngines() {
  if (!g_state.deps.release_engines || !bootstrapInlineHooksCleared()) return;
  for (size_t i = 0; i < g_state.module_count; ++i) {
    if (g_state.modules[i].valid && g_state.plt_hooks_requested) return;
  }
  auto release = g_state.deps.release_engines;
  g_state.deps.release_engines = nullptr;
  release(g_state.deps.context);
}

bool restore_create_vm_hooks() {
  HostState& host = state();
  bool ok = true;
  if (g_create_vm_inline_target &&
      !unhookInlineTarget(g_create_vm_inline_target, "JNI_CreateJavaVM")) {
    ok = false;
  }
  if (g_load_native_bridge_inline_target &&
      !unhookInlineTarget(g_load_native_bridge_inline_target,
                          "LoadNativeBridge")) {
    ok = false;
  }
  if (g_create_vm_plt_hooked) {
    if (!host.deps.plt_restore ||
        !host.deps.plt_restore(host.deps.context,
                               reinterpret_cast<void*>(&create_vm_wrapper))) {
      ok = false;
    } else {
      g_create_vm_plt_hooked = false;
    }
  }
  if (g_load_native_bridge_plt_hooked) {
    if (!host.deps.plt_restore ||
        !host.deps.plt_restore(
            host.deps.context,
            reinterpret_cast<void*>(&load_native_bridge_wrapper))) {
      ok = false;
    } else {
      g_load_native_bridge_plt_hooked = false;
    }
  }
#if !defined(__LP64__)
  if (g_dlsym_plt_hooked) {
    if (!host.deps.plt_restore ||
        !host.deps.plt_restore(host.deps.context,
                               reinterpret_cast<void*>(&dlsym_wrapper))) {
      ok = false;
    } else {
      g_dlsym_plt_hooked = false;
    }
  }
#endif
  if (ok) {
    g_original_create_vm = nullptr;
    g_original_load_native_bridge = nullptr;
  }
  return ok;
}

bool finish_specialization(JNIEnv* env) {
  if (g_state.bootstrap_cleanup_done) return false;
  g_state.bootstrap_cleanup_done = true;
  const bool jni_ok = restore_jni_bootstrap_hooks(env);
  const bool vm_ok = restore_create_vm_hooks();
  if (jni_ok && vm_ok) {
    g_state.hooks_installed = false;
  } else {
    __android_log_print(
        ANDROID_LOG_WARN, "ZNNextZygisk",
        "cannot fully restore the in-process hooks (jni=%d vm=%d)", jni_ok,
        vm_ok);
  }
  return jni_ok && vm_ok;
}

bool patchPointer(void* slot, void* value, void** original) {
  if (!slot) return false;
  const uintptr_t address = reinterpret_cast<uintptr_t>(slot);
#if defined(__LP64__)
  const uintptr_t untagged = address & 0x00ffffffffffffffULL;
#else
  const uintptr_t untagged = address;
#endif
  const long page_size = sysconf(_SC_PAGESIZE);
  if (page_size <= 0) return false;
  int protection = 0;
  bool found = false;
  uintptr_t mapped_address = address;
  FILE* maps = fopen("/proc/self/maps", "re");
  if (!maps) return false;
  char line[512];
  while (fgets(line, sizeof(line), maps)) {
    unsigned long start = 0;
    unsigned long end = 0;
    char permissions[8] = {};
    if (sscanf(line, "%lx-%lx %7s", &start, &end, permissions) != 3) continue;
    if (address >= start && address < end) {
      mapped_address = address;
    } else if (untagged >= start && untagged < end) {
      mapped_address = untagged;
    } else {
      continue;
    }
    if (permissions[0] == 'r') protection |= PROT_READ;
    if (permissions[1] == 'w') protection |= PROT_WRITE;
    if (permissions[2] == 'x') protection |= PROT_EXEC;
    found = true;
    break;
  }
  fclose(maps);
  if (!found) {
    __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                        "cannot find the mapping for %p", slot);
    return false;
  }
  const uintptr_t page =
      mapped_address & ~(static_cast<uintptr_t>(page_size) - 1);
  if (mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(page_size),
               protection | PROT_WRITE) != 0) {
    __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                        "cannot make %p writable: errno=%d", slot, errno);
    return false;
  }
  void* old = *reinterpret_cast<void**>(slot);
  *reinterpret_cast<void**>(slot) = value;
  if (original) *original = old;
  (void)mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(page_size),
                 protection);
  return true;
}

using LoadNativeBridgeFn = bool (*)(const char*, const RuntimeCallbacks*);

bool load_native_bridge_wrapper(const char* name,
                                const RuntimeCallbacks* callbacks) {
  if (callbacks) g_runtime_callbacks = callbacks;
  void* const inline_target = g_load_native_bridge_inline_target;
  if (inline_target && unhookInlineTarget(g_load_native_bridge_inline_target,
                                          "LoadNativeBridge")) {
    g_original_load_native_bridge = inline_target;
    auto real = reinterpret_cast<LoadNativeBridgeFn>(inline_target);
    return real(name, callbacks);
  }
  auto original =
      reinterpret_cast<LoadNativeBridgeFn>(g_original_load_native_bridge);
  return original ? original(name, callbacks) : false;
}

jint create_vm_wrapper(JavaVM** vm, JNIEnv** env, void* args) {
  void* const inline_target = g_create_vm_inline_target;
  const bool target_restored =
      !inline_target ||
      unhookInlineTarget(g_create_vm_inline_target, "JNI_CreateJavaVM");
  if (target_restored && inline_target) {
    g_original_create_vm = inline_target;
  }
  void* const original_address =
      inline_target && target_restored ? inline_target : g_original_create_vm;
  auto original = reinterpret_cast<CreateVmFn>(original_address);
  if (!original) return JNI_ERR;
  const jint result = original(vm, env, args);
  if (result == JNI_OK && env && *env) {
    t_env = *env;
    install_jni_hooks(*env);
  }
  if (g_state.deps.clean_process_code) {
    g_state.deps.clean_process_code(g_state.deps.context);
  }
  if (!target_restored && g_create_vm_inline_target) {
    void* const target = g_create_vm_inline_target;
    if (unhookInlineTarget(g_create_vm_inline_target, "JNI_CreateJavaVM")) {
      g_original_create_vm = target;
    }
  }
  (void)unhookInlineTarget(g_load_native_bridge_inline_target,
                           "LoadNativeBridge");
  return result;
}

#if !defined(__LP64__)
// The 32-bit runtime resolves JNI_CreateJavaVM through dlsym while initializing
// the invocation table, so replace that lookup instead of patching its
// PC-relative Thumb prologue.
using DlsymFn = void* (*)(void*, const char*);

void* g_original_dlsym = nullptr;

void* dlsym_wrapper(void* handle, const char* name) {
  auto original = reinterpret_cast<DlsymFn>(g_original_dlsym);
  void* result = original ? original(handle, name) : nullptr;
  if (result && name && strcmp(name, "JNI_CreateJavaVM") == 0) {
    if (!g_original_create_vm) g_original_create_vm = result;
    return reinterpret_cast<void*>(&create_vm_wrapper);
  }
  return result;
}
#endif

void* resolve_symbol(const char* name) {
  void* symbol = dlsym(RTLD_DEFAULT, name);
  if (symbol) return symbol;
  (void)dlerror();
  for (const char* library :
       {"libart.so", "libnativehelper.so", "libandroid_runtime.so"}) {
    void* handle = dlopen(library, RTLD_NOW | RTLD_NOLOAD);
    if (!handle) continue;
    symbol = dlsym(handle, name);
    if (symbol) return symbol;
    (void)dlerror();
  }
  return nullptr;
}

AppArgsV1 to_v1(const AppArgsV5& args) {
  AppArgsV1 v1{};
  v1.uid = args.uid;
  v1.gid = args.gid;
  v1.gids = args.gids;
  v1.runtime_flags = args.runtime_flags;
  v1.mount_external = args.mount_external;
  v1.se_info = args.se_info;
  v1.nice_name = args.nice_name;
  v1.instruction_set = args.instruction_set;
  v1.app_data_dir = args.app_data_dir;
  v1.is_child_zygote = args.is_child_zygote;
  v1.is_top_app = args.is_top_app;
  v1.pkg_data_info_list = args.pkg_data_info_list;
  v1.whitelisted_data_info_list = args.whitelisted_data_info_list;
  v1.mount_data_dirs = args.mount_data_dirs;
  v1.mount_storage_dirs = args.mount_storage_dirs;
  return v1;
}

void apply_exempt_fds(JNIEnv* env, AppArgsV5* args) {
  if (!env || !args) {
    clear_exempt_fds();
    return;
  }
  jintArray existing = args->fds_to_ignore ? *args->fds_to_ignore : nullptr;
  jsize existing_length = 0;
  std::vector<jint> existing_values;
  if (existing) {
    existing_length = env->GetArrayLength(existing);
    if (env->ExceptionCheck() || existing_length > 65536) {
      env->ExceptionClear();
      existing_length = 0;
    } else {
      existing_values.resize(static_cast<size_t>(existing_length));
      env->GetIntArrayRegion(existing, 0, existing_length,
                             existing_values.data());
      if (env->ExceptionCheck()) {
        env->ExceptionClear();
        existing_length = 0;
        existing_values.clear();
      }
    }
  }
  if (g_state.exempt_count == 0) return;
  if (!args->fds_to_ignore) {
    clear_exempt_fds();
    return;
  }
  const jsize frame_count = static_cast<jsize>(g_state.exempt_count);
  if (existing_length + frame_count > 65536) {
    clear_exempt_fds();
    return;
  }
  jintArray merged = env->NewIntArray(existing_length + frame_count);
  if (!merged) {
    env->ExceptionClear();
    clear_exempt_fds();
    return;
  }
  if (existing_length > 0) {
    env->SetIntArrayRegion(merged, 0, existing_length, existing_values.data());
  }
  if (!env->ExceptionCheck()) {
    env->SetIntArrayRegion(merged, existing_length, frame_count,
                           g_state.exempt_fds);
  }
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
  } else {
    *args->fds_to_ignore = merged;
  }
  clear_exempt_fds();
}

}  // namespace

bool patchJniRegisterNatives(void* slot, void* replacement, void** original) {
  return patchPointer(slot, replacement, original);
}

thread_local JNIEnv* t_env = nullptr;
thread_local AppArgsV5* t_pre_app_args = nullptr;
thread_local bool t_fd_exemption_available = false;

HostState& state() { return g_state; }

void clear_exempt_fds() { g_state.exempt_count = 0; }

void record_companion_fd(int fd, uint32_t module_index) {
  struct stat status{};
  if (fd < 0 || fstat(fd, &status) != 0) return;
  g_state.companion_fds.push_back(CompanionFd{
      fd, static_cast<dev_t>(status.st_dev), static_cast<ino_t>(status.st_ino),
      static_cast<mode_t>(status.st_mode), module_index});
}

void close_leaked_companion_fds() {
  for (const CompanionFd& recorded : g_state.companion_fds) {
    bool exempt = false;
    for (size_t index = 0; index < g_state.exempt_count; ++index) {
      if (g_state.exempt_fds[index] == recorded.fd) {
        exempt = true;
        break;
      }
    }
    if (exempt) continue;

    struct stat status{};
    if (fstat(recorded.fd, &status) != 0 || status.st_dev != recorded.device ||
        status.st_ino != recorded.inode || status.st_mode != recorded.mode) {
      continue;
    }
    __android_log_print(
        ANDROID_LOG_WARN, "ZNNextZygisk",
        "module %u left connectCompanion fd %d open; closing it",
        recorded.module_index, recorded.fd);
    close(recorded.fd);
  }
  g_state.companion_fds.clear();
}

AppArgsV5 AppFrame::make_v5() {
  AppArgsV5 args{};
  args.uid = &uid;
  args.gid = &gid;
  args.gids = &gids;
  args.runtime_flags = &runtime_flags;
  args.rlimits = has_rlimits ? &rlimits : nullptr;
  args.mount_external = &mount_external;
  args.se_info = &se_info;
  args.nice_name = &nice_name;
  args.instruction_set = &instruction_set;
  args.app_data_dir = &app_data_dir;
  args.fds_to_ignore = has_fds_to_ignore ? &fds_to_ignore : nullptr;
  args.is_child_zygote = has_is_child_zygote ? &is_child_zygote : nullptr;
  args.is_top_app = has_is_top_app ? &is_top_app : nullptr;
  args.pkg_data_info_list =
      has_pkg_data_info_list ? &pkg_data_info_list : nullptr;
  args.whitelisted_data_info_list =
      has_whitelisted_data_info_list ? &whitelisted_data_info_list : nullptr;
  args.mount_data_dirs = has_mount_data_dirs ? &mount_data_dirs : nullptr;
  args.mount_storage_dirs =
      has_mount_storage_dirs ? &mount_storage_dirs : nullptr;
  args.mount_sysprop_overrides =
      has_mount_sysprop_overrides ? &mount_sysprop_overrides : nullptr;
  return args;
}

AppArgsV1 AppFrame::make_v1(const AppArgsV5& args) { return to_v1(args); }

ServerArgs ServerFrame::make() {
  ServerArgs args{};
  args.uid = &uid;
  args.gid = &gid;
  args.gids = &gids;
  args.runtime_flags = &runtime_flags;
  args.permitted_capabilities = &permitted_capabilities;
  args.effective_capabilities = &effective_capabilities;
  return args;
}

void init(const HostDeps* deps) {
  if (g_initialized) return;
  g_initialized = true;
  if (deps) g_state.deps = *deps;
  auto get_created_vms = reinterpret_cast<GetCreatedVmsFn>(
      resolve_symbol("JNI_GetCreatedJavaVMs"));
  JavaVM* vm = nullptr;
  jsize vm_count = 0;
  if (!get_created_vms || get_created_vms(&vm, 1, &vm_count) != JNI_OK || !vm ||
      vm_count == 0) {
    install_create_vm_hook();
    return;
  }
  JNIEnv* env = nullptr;
  jint status = vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
  bool attached = false;
  if (status == JNI_EDETACHED) {
    if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK) return;
    attached = true;
  } else if (status != JNI_OK) {
    return;
  }
  if (env) {
    // A pre-existing VM cannot provide LoadNativeBridge's startup callbacks to
    // a late host. Hook only JNI registration here, then refresh Zygote's
    // registrations so their original entry points can be captured.
    install_jni_hooks(env);
    auto register_zygote =
        reinterpret_cast<RegisterZygoteNativesFn>(resolve_symbol(
            "_ZN7android39register_com_android_internal_os_ZygoteEP7_JNIEnv"));
    if (register_zygote) {
      if (register_zygote(env) != JNI_OK) {
        __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                            "cannot re-register Zygote native methods");
        if (env->ExceptionCheck()) env->ExceptionClear();
      }
    } else {
      __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                          "cannot resolve the Zygote JNI registration");
    }
  }
  if (attached) {
    (void)vm->DetachCurrentThread();
    t_env = nullptr;
  }
}

void install_native_bridge_hook() {
  if (g_original_load_native_bridge) return;
  constexpr const char* kSymbol =
      "_ZN7android16LoadNativeBridgeEPKcPKNS_28NativeBridgeRuntimeCallbacksE";
  void* symbol = dlsym(RTLD_DEFAULT, kSymbol);
  if (!symbol) {
    void* bridge = dlopen("libnativebridge.so", RTLD_NOW | RTLD_NOLOAD);
    if (bridge) symbol = dlsym(bridge, kSymbol);
  }
  if (symbol && g_state.deps.inline_hook) {
    if (g_state.deps.inline_hook(
            symbol, reinterpret_cast<void*>(&load_native_bridge_wrapper),
            &g_original_load_native_bridge)) {
      g_load_native_bridge_inline_target = symbol;
      return;
    }
  }
  if (g_state.deps.plt_register_regex && g_state.deps.plt_commit) {
    const bool queued = g_state.deps.plt_register_regex(
        g_state.deps.context, "/libart\\.so$", kSymbol,
        reinterpret_cast<void*>(&load_native_bridge_wrapper),
        &g_original_load_native_bridge);
    if (queued) {
      (void)g_state.deps.plt_commit(g_state.deps.context);
      g_load_native_bridge_plt_hooked =
          g_original_load_native_bridge != nullptr;
    }
  }
}

const RuntimeCallbacks* runtime_callbacks() { return g_runtime_callbacks; }

void install_create_vm_hook() {
  install_native_bridge_hook();
  if (g_original_create_vm) return;
  if (g_state.deps.inline_hook) {
    void* symbol = resolve_symbol("JNI_CreateJavaVM");
    if (symbol) {
      if (g_state.deps.inline_hook(symbol,
                                   reinterpret_cast<void*>(create_vm_wrapper),
                                   &g_original_create_vm)) {
        g_create_vm_inline_target = symbol;
        return;
      }
    }
  }
  if (g_state.deps.plt_register_regex && g_state.deps.plt_commit) {
    if (g_state.deps.plt_register_regex(
            g_state.deps.context, "/libandroid_runtime\\.so$",
            "JNI_CreateJavaVM", reinterpret_cast<void*>(create_vm_wrapper),
            &g_original_create_vm) &&
        g_state.deps.plt_commit(g_state.deps.context)) {
      g_create_vm_plt_hooked = g_original_create_vm != nullptr;
      return;
    }
#if !defined(__LP64__)
    if (g_state.deps.plt_register_regex(
            g_state.deps.context, "/libandroid_runtime\\.so$", "dlsym",
            reinterpret_cast<void*>(&dlsym_wrapper), &g_original_dlsym) &&
        g_state.deps.plt_commit(g_state.deps.context)) {
      g_dlsym_plt_hooked = g_original_dlsym != nullptr;
      return;
    }
#endif
  }
  __android_log_print(ANDROID_LOG_ERROR, "ZNNextZygisk",
                      "cannot install the JNI_CreateJavaVM hook");
}

void ensure_modules_loaded(JNIEnv* env) {
  if (env) t_env = env;
  if (g_state.modules_loaded) return;
  if (g_state.skip_zygisk_modules) {
    g_state.modules_loaded = true;
    return;
  }
  g_state.modules_loaded = true;
  if (g_state.deps.load_modules) {
    g_state.deps.load_modules(g_state.deps.context, env);
  }
}

void dispatch_pre_app(JNIEnv* env, AppArgsV5* args,
                      bool fd_exemption_available) {
  t_fd_exemption_available = fd_exemption_available;
  reset_force_unmount_options();
  g_state.state_flags = 0;
  g_state.skip_zygisk_modules = false;
  g_state.hide_zygisk_mounts = false;
  if (g_state.deps.process_flags) {
    const uint32_t uid =
        args && args->uid ? static_cast<uint32_t>(*args->uid) : 0;
    const uint32_t flags =
        g_state.deps.process_flags(g_state.deps.context, uid);
    g_state.state_flags =
        ((flags & 1U) != 0 ? ::zygisk::PROCESS_ON_DENYLIST : 0U) |
        ((flags & 8U) != 0 ? ::zygisk::PROCESS_GRANTED_ROOT : 0U);
    if (g_state.deps.release_process_flags) {
      g_state.deps.release_process_flags(g_state.deps.context);
    }
    const uint32_t policy = (flags >> 1) & 3U;
    g_state.skip_zygisk_modules = (flags & 1U) != 0 && policy == 1U;
    g_state.hide_zygisk_mounts = (flags & 1U) != 0 && policy != 0;
  }
  ensure_modules_loaded(env);
  t_env = env;
  t_pre_app_args = args;
  for (size_t i = 0; i < g_state.module_count; ++i) {
    ModuleRecord& module = g_state.modules[i];
    if (!module.valid || !module.abi.preAppSpecialize) continue;
    if (module.api_version <= 2) {
      AppArgsV1 v1 = to_v1(*args);
      module.abi.preAppSpecialize(module.impl, &v1);
    } else {
      module.abi.preAppSpecialize(module.impl, args);
    }
  }
  t_pre_app_args = nullptr;
  close_leaked_companion_fds();
  if ((g_state.hide_zygisk_mounts || force_unmount_requested()) &&
      g_state.deps.hide_denied_mounts) {
    g_state.deps.hide_denied_mounts(g_state.deps.context);
  }
  if (fd_exemption_available) {
    apply_exempt_fds(env, args);
  }
  t_fd_exemption_available = false;
}

void dispatch_post_app(JNIEnv* env, const AppArgsV5* args) {
  t_env = env;
  t_pre_app_args = nullptr;
  for (size_t i = 0; i < g_state.module_count; ++i) {
    ModuleRecord& module = g_state.modules[i];
    if (!module.valid || !module.abi.postAppSpecialize) continue;
    if (module.api_version <= 2) {
      AppArgsV1 v1 = to_v1(*args);
      module.abi.postAppSpecialize(module.impl, &v1);
    } else {
      module.abi.postAppSpecialize(module.impl, args);
    }
    if (module.unload && g_state.deps.unload_module) {
      g_state.deps.unload_module(g_state.deps.context, module.index);
      module.valid = false;
    }
  }
  clear_exempt_fds();
  close_leaked_companion_fds();
  const bool is_child_zygote =
      args->is_child_zygote && *args->is_child_zygote != JNI_FALSE;
  if (is_child_zygote) {
    return;
  }
  g_state.specialization_complete = true;
  const bool cleanup_ok = finish_specialization(env);
  maybeReleaseEngines();
  if (cleanup_ok && g_state.deps.request_unload) {
    g_state.deps.request_unload(g_state.deps.context);
  }
}

void dispatch_pre_server(JNIEnv* env, ServerArgs* args) {
  reset_force_unmount_options();
  g_state.state_flags = 0;
  g_state.skip_zygisk_modules = false;
  g_state.hide_zygisk_mounts = false;
  if (g_state.deps.process_flags) {
    const uint32_t uid =
        args && args->uid ? static_cast<uint32_t>(*args->uid) : 0;
    const uint32_t flags =
        g_state.deps.process_flags(g_state.deps.context, uid);
    g_state.state_flags =
        ((flags & 1U) != 0 ? ::zygisk::PROCESS_ON_DENYLIST : 0U) |
        ((flags & 8U) != 0 ? ::zygisk::PROCESS_GRANTED_ROOT : 0U);
    if (g_state.deps.release_process_flags) {
      g_state.deps.release_process_flags(g_state.deps.context);
    }
    const uint32_t policy = (flags >> 1) & 3U;
    g_state.skip_zygisk_modules = (flags & 1U) != 0 && policy == 1U;
    g_state.hide_zygisk_mounts = (flags & 1U) != 0 && policy != 0;
  }
  if (g_state.deps.clean_process_code) {
    g_state.deps.clean_process_code(g_state.deps.context);
  }
  ensure_modules_loaded(env);
  t_env = env;
  for (size_t i = 0; i < g_state.module_count; ++i) {
    ModuleRecord& module = g_state.modules[i];
    if (!module.valid || !module.abi.preServerSpecialize) continue;
    module.abi.preServerSpecialize(module.impl, args);
  }
  close_leaked_companion_fds();
  if ((g_state.hide_zygisk_mounts || force_unmount_requested()) &&
      g_state.deps.hide_denied_mounts) {
    g_state.deps.hide_denied_mounts(g_state.deps.context);
  }
}

void dispatch_post_server(JNIEnv* env, const ServerArgs* args) {
  t_env = env;
  for (size_t i = 0; i < g_state.module_count; ++i) {
    ModuleRecord& module = g_state.modules[i];
    if (!module.valid || !module.abi.postServerSpecialize) continue;
    module.abi.postServerSpecialize(module.impl, args);
    if (module.unload && g_state.deps.unload_module) {
      g_state.deps.unload_module(g_state.deps.context, module.index);
      module.valid = false;
    }
  }
  clear_exempt_fds();
  g_state.specialization_complete = true;
  const bool cleanup_ok = finish_specialization(env);
  maybeReleaseEngines();
  if (cleanup_ok && g_state.deps.request_unload) {
    g_state.deps.request_unload(g_state.deps.context);
  }
}

}  // namespace znn::zygisk

extern "C" __attribute__((visibility("default"))) void znn_zygisk_init(
    const ZnnZygiskDeps* deps) {
  znn::zygisk::init(reinterpret_cast<const znn::zygisk::HostDeps*>(deps));
}

extern "C" __attribute__((visibility("default"))) bool znn_zygisk_module_loaded(
    void* raw_entry, uint32_t index, JNIEnv* env) {
  using namespace znn::zygisk;
  auto entry = reinterpret_cast<EntryFn>(raw_entry);
  if (!entry) return false;
  HostState& host = state();
  if (host.module_count >= kMaxModules) return false;
  ModuleRecord& record = host.modules[host.module_count];
  record = ModuleRecord{};
  record.index = index;
  record.table.base.impl = &record;
  record.table.base.registerModule = &register_module;
  ++host.module_count;
  entry(&record.table, env);
  if (!record.valid) return false;
  return true;
}
