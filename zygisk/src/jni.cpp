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
#include <malloc.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "host_internal.h"

namespace znn::zygisk {

// ART rotates the stack canary in ForkCommon, so frames above it must skip
// canary checks when the original specialization call returns.
#if defined(__clang__) || defined(__GNUC__)
#define ZNN_NO_STACK_PROTECTOR __attribute__((no_stack_protector))
#else
#define ZNN_NO_STACK_PROTECTOR
#endif

bool callbacks_usable();
void* art_method_entry(JNIEnv* env, jclass clazz, const char* name,
                       const char* signature);
void* unwrap_zygote_native(const char* name, const char* signature,
                           void* current);

namespace {

struct NativeMethodEntry {
  std::string name;
  std::string signature;
  void* fn = nullptr;
};

struct NativeClassEntry {
  jobject class_ref = nullptr;
  std::vector<NativeMethodEntry> methods;
};

std::mutex& registry_mutex() {
  static auto* mutex = new std::mutex();
  return *mutex;
}

std::vector<NativeClassEntry>& registry_classes() {
  static auto* classes = new std::vector<NativeClassEntry>();
  return *classes;
}

thread_local bool t_internal_registration = false;
bool g_register_hooked = false;
bool g_fork_hooked = false;
void* g_original_register_natives = nullptr;
void* g_original_fork = nullptr;
void* g_register_inline_target = nullptr;
void* g_fork_inline_target = nullptr;
bool g_fork_plt_hooked = false;
constexpr pid_t kNoFakeFork = -2;
thread_local pid_t t_fake_fork_pid = kNoFakeFork;

}  // namespace

namespace {

NativeClassEntry* find_class_locked(JNIEnv* env, jobject clazz) {
  auto& classes = registry_classes();
  for (auto& entry : classes) {
    if (entry.class_ref && env->IsSameObject(entry.class_ref, clazz)) {
      return &entry;
    }
  }
  return nullptr;
}

NativeClassEntry* find_or_add_class_locked(JNIEnv* env, jclass clazz) {
  if (auto* existing = find_class_locked(env, clazz)) return existing;
  jobject ref = env->NewGlobalRef(clazz);
  if (!ref) return nullptr;
  auto& classes = registry_classes();
  classes.push_back(NativeClassEntry{ref, {}});
  return &classes.back();
}

void record_registration(JNIEnv* env, jclass clazz,
                         const JNINativeMethod* methods, jint count) {
  if (!env || !clazz || !methods || count <= 0) return;
  std::lock_guard<std::mutex> lock(registry_mutex());
  NativeClassEntry* entry = find_or_add_class_locked(env, clazz);
  if (!entry) return;
  for (jint i = 0; i < count; ++i) {
    const JNINativeMethod& method = methods[i];
    if (!method.name || !method.signature) continue;
    bool found = false;
    for (auto& known : entry->methods) {
      if (known.name == method.name && known.signature == method.signature) {
        known.fn = method.fnPtr;
        found = true;
        break;
      }
    }
    if (!found) {
      entry->methods.push_back(
          NativeMethodEntry{method.name, method.signature, method.fnPtr});
    }
  }
}

}  // namespace

void native_registry_hook(JNIEnv* env, const char* class_name,
                          JNINativeMethod* methods, int count) {
  if (!env || !class_name || !methods || count <= 0) return;
  if (state().specialization_complete) {
    for (int i = 0; i < count; ++i) methods[i].fnPtr = nullptr;
    return;
  }
  for (int i = 0; i < count; ++i) {
    if (methods[i].name == nullptr || methods[i].signature == nullptr) {
      methods[i].fnPtr = nullptr;
    }
  }
  jclass clazz = env->FindClass(class_name);
  if (!clazz) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    for (int i = 0; i < count; ++i) methods[i].fnPtr = nullptr;
    return;
  }

  bool handled = false;
  const RuntimeCallbacks* callbacks = runtime_callbacks();
  if (callbacks_usable()) {
    const uint32_t snapshot_count = callbacks->getNativeMethodCount(env, clazz);
    if (!env->ExceptionCheck() && snapshot_count == 0) {
      handled = true;
      for (int i = 0; i < count; ++i) {
        methods[i].fnPtr = nullptr;
        if (methods[i].name) {
          __android_log_print(
              ANDROID_LOG_WARN, "ZNNextZygisk",
              "hookJniNativeMethods found no registered natives for %s.%s",
              class_name, methods[i].name);
        }
      }
    } else if (!env->ExceptionCheck() && snapshot_count <= (1u << 20)) {
      handled = true;
      for (int i = 0; i < count; ++i) {
        JNINativeMethod& requested = methods[i];
        void* replacement = requested.fnPtr;
        requested.fnPtr = nullptr;
        if (!replacement || !requested.name) continue;
        std::vector<JNINativeMethod> before(snapshot_count);
        const uint32_t before_count = callbacks->getNativeMethods(
            env, clazz, before.data(), snapshot_count);
        if (env->ExceptionCheck()) {
          env->ExceptionClear();
          continue;
        }
        JNINativeMethod registration{requested.name, requested.signature,
                                     replacement};
        t_internal_registration = true;
        const jint result = env->RegisterNatives(clazz, &registration, 1);
        t_internal_registration = false;
        if (result != JNI_OK || env->ExceptionCheck()) {
          if (env->ExceptionCheck()) env->ExceptionClear();
          continue;
        }
        std::vector<JNINativeMethod> after(snapshot_count);
        const uint32_t after_count = callbacks->getNativeMethods(
            env, clazz, after.data(), snapshot_count);
        if (env->ExceptionCheck()) {
          env->ExceptionClear();
          continue;
        }
        const size_t limit = std::min({
            static_cast<size_t>(before_count),
            static_cast<size_t>(after_count),
            static_cast<size_t>(snapshot_count),
        });
        bool resolved = false;
        for (size_t index = 0; index < limit; ++index) {
          if (before[index].fnPtr != after[index].fnPtr &&
              after[index].fnPtr == replacement && after[index].name &&
              strcmp(after[index].name, requested.name) == 0) {
            requested.fnPtr = unwrap_zygote_native(
                requested.name, requested.signature, before[index].fnPtr);
            resolved = true;
            break;
          }
        }
        if (!resolved) {
          __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                              "hookJniNativeMethods could not resolve %s.%s%s",
                              class_name, requested.name,
                              requested.signature ? requested.signature : "");
        }
      }
    }
  }
  if (env->ExceptionCheck()) env->ExceptionClear();

  if (!handled) {
    std::vector<JNINativeMethod> registrations;
    registrations.reserve(static_cast<size_t>(count));
    for (int i = 0; i < count; ++i) {
      JNINativeMethod& requested = methods[i];
      if (!requested.name || !requested.signature) continue;
      void* replacement = requested.fnPtr;
      requested.fnPtr = nullptr;
      if (!replacement) continue;

      void* original = nullptr;
      {
        std::lock_guard<std::mutex> lock(registry_mutex());
        NativeClassEntry* entry = find_class_locked(env, clazz);
        if (entry) {
          for (const auto& known : entry->methods) {
            if (known.name == requested.name &&
                known.signature == requested.signature) {
              original = unwrap_zygote_native(requested.name,
                                              requested.signature, known.fn);
              break;
            }
          }
        }
      }
      if (!original) {
        original =
            art_method_entry(env, clazz, requested.name, requested.signature);
      }
      if (!original) {
        __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                            "hookJniNativeMethods could not resolve %s.%s%s",
                            class_name, requested.name, requested.signature);
        continue;
      }
      requested.fnPtr = original;
      registrations.push_back(
          JNINativeMethod{requested.name, requested.signature, replacement});
    }
    if (!registrations.empty()) {
      t_internal_registration = true;
      const jint result = env->RegisterNatives(
          clazz, registrations.data(), static_cast<jint>(registrations.size()));
      t_internal_registration = false;
      if (result != JNI_OK || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                            "hookJniNativeMethods failed for %s", class_name);
      }
    }
  }
  env->DeleteLocalRef(clazz);
}

namespace {

struct MethodHook {
  const char* name;
  const char* signature;
  void* wrapper;
  void** original;
  void* installed = nullptr;
};

void* g_orig_fork_app_c = nullptr;
void* g_orig_fork_app_b = nullptr;
void* g_orig_fork_app_u = nullptr;
void* g_orig_fork_app_r = nullptr;
void* g_orig_fork_app_q_alt = nullptr;
void* g_orig_fork_app_p = nullptr;
void* g_orig_fork_app_o = nullptr;
void* g_orig_fork_app_l = nullptr;
void* g_orig_specialize_c = nullptr;
void* g_orig_specialize_u = nullptr;
void* g_orig_specialize_r = nullptr;
void* g_orig_specialize_q = nullptr;
void* g_orig_specialize_q_alt = nullptr;
void* g_orig_fork_server_l = nullptr;
void* g_orig_fork_server_samsung_q = nullptr;

class SigchldBlock {
 public:
  SigchldBlock() {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGCHLD);
    if (pthread_sigmask(SIG_BLOCK, &set, &old_) == 0) active_ = true;
  }
  ~SigchldBlock() {
    if (active_) (void)pthread_sigmask(SIG_SETMASK, &old_, nullptr);
  }

 private:
  sigset_t old_{};
  bool active_ = false;
};

pid_t raw_fork() {
  auto original = reinterpret_cast<pid_t (*)()>(g_original_fork);
  return original ? original() : -1;
}

void purge_native_memory_before_fork() {
#ifdef M_PURGE
  using MalloptFn = int (*)(int, int);
  auto mallopt_fn = reinterpret_cast<MalloptFn>(dlsym(RTLD_DEFAULT, "mallopt"));
  if (!mallopt_fn) return;
#ifdef M_PURGE_ALL
  if (mallopt_fn(M_PURGE_ALL, 0) == 1) return;
#endif
  (void)mallopt_fn(M_PURGE, 0);
#endif
}

template <typename Call>
ZNN_NO_STACK_PROTECTOR jint wrap_app_fork(JNIEnv* env, AppFrame& frame,
                                          Call call) {
  t_env = env;
  SigchldBlock sigchld;
  t_fake_fork_pid = kNoFakeFork;
  purge_native_memory_before_fork();
  const pid_t pid = raw_fork();
  if (pid < 0) return static_cast<jint>(pid);
  if (pid > 0) {
    t_fake_fork_pid = pid;
    const jint result = call();
    t_fake_fork_pid = kNoFakeFork;
    return result;
  }
  AppArgsV5 args = frame.make_v5();
  dispatch_pre_app(env, &args, true);
  // The original's ForkCommon runs in this child and restats the descriptor
  // table with the fds_to_ignore produced by preAppSpecialize. The fork hook
  // returns 0 here, so the original does not create another process.
  t_fake_fork_pid = 0;
  const jint result = call();
  t_fake_fork_pid = kNoFakeFork;
  dispatch_post_app(env, &args);
  return result;
}

template <typename Call>
ZNN_NO_STACK_PROTECTOR void wrap_app_specialize(JNIEnv* env, AppFrame& frame,
                                                Call call) {
  t_env = env;
  AppArgsV5 args = frame.make_v5();
  dispatch_pre_app(env, &args, false);
  call();
  dispatch_post_app(env, &args);
}

template <typename Call>
ZNN_NO_STACK_PROTECTOR jint wrap_server_fork(JNIEnv* env, ServerFrame& frame,
                                             Call call) {
  t_env = env;
  SigchldBlock sigchld;
  t_fake_fork_pid = kNoFakeFork;
  purge_native_memory_before_fork();
  const pid_t pid = raw_fork();
  if (pid < 0) return static_cast<jint>(pid);
  if (pid > 0) {
    t_fake_fork_pid = pid;
    const jint result = call();
    t_fake_fork_pid = kNoFakeFork;
    return result;
  }
  ServerArgs args = frame.make();
  dispatch_pre_server(env, &args);
  // The fork hook makes the original's fork return 0 in this prefork child.
  t_fake_fork_pid = 0;
  const jint result = call();
  t_fake_fork_pid = kNoFakeFork;
  dispatch_post_server(env, &args);
  return result;
}

}  // namespace

// ---------------------------------------------------------------------------
// Specialization wrappers. Each wrapper mirrors the argument list used by the
// Android runtime on the corresponding signature so the module ABI receives
// the exact AppSpecializeArgs layout it was built against.
// ---------------------------------------------------------------------------

ZNN_NO_STACK_PROTECTOR jint app_fork_c(
    JNIEnv* env, jclass clazz, jint uid, jint cgroup_uid, jint gid,
    jintArray gids, jint runtime_flags, jobjectArray rlimits,
    jint mount_external, jstring se_info, jstring nice_name,
    jintArray fds_to_close, jintArray fds_to_ignore, jboolean is_child_zygote,
    jstring instruction_set, jstring app_data_dir, jboolean is_top_app,
    jboolean use_fifo_ui, jobjectArray pkg_data_info_list,
    jobjectArray whitelisted_data_info_list, jboolean mount_data_dirs,
    jboolean mount_storage_dirs, jboolean mount_sysprop_overrides) {
  (void)cgroup_uid;
  (void)fds_to_close;
  (void)use_fifo_ui;
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.fds_to_ignore = fds_to_ignore;
  frame.is_child_zygote = is_child_zygote;
  frame.is_top_app = is_top_app;
  frame.pkg_data_info_list = pkg_data_info_list;
  frame.whitelisted_data_info_list = whitelisted_data_info_list;
  frame.mount_data_dirs = mount_data_dirs;
  frame.mount_storage_dirs = mount_storage_dirs;
  frame.mount_sysprop_overrides = mount_sysprop_overrides;
  frame.has_fds_to_ignore = true;
  frame.has_is_child_zygote = true;
  frame.has_is_top_app = true;
  frame.has_pkg_data_info_list = true;
  frame.has_whitelisted_data_info_list = true;
  frame.has_mount_data_dirs = true;
  frame.has_mount_storage_dirs = true;
  frame.has_mount_sysprop_overrides = true;
  return wrap_app_fork(env, frame, [&] {
    auto original = reinterpret_cast<decltype(&app_fork_c)>(g_orig_fork_app_c);
    if (!original) return static_cast<jint>(-1);
    return original(env, clazz, frame.uid, cgroup_uid, frame.gid, frame.gids,
                    frame.runtime_flags, frame.rlimits, frame.mount_external,
                    frame.se_info, frame.nice_name, fds_to_close,
                    frame.fds_to_ignore, frame.is_child_zygote,
                    frame.instruction_set, frame.app_data_dir, frame.is_top_app,
                    use_fifo_ui, frame.pkg_data_info_list,
                    frame.whitelisted_data_info_list, frame.mount_data_dirs,
                    frame.mount_storage_dirs, frame.mount_sysprop_overrides);
  });
}

ZNN_NO_STACK_PROTECTOR jint
app_fork_b(JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
           jint runtime_flags, jobjectArray rlimits, jint mount_external,
           jstring se_info, jstring nice_name, jintArray fds_to_close,
           jintArray fds_to_ignore, jboolean is_child_zygote,
           jstring instruction_set, jstring app_data_dir, jboolean is_top_app,
           jboolean use_fifo_ui, jobjectArray pkg_data_info_list,
           jobjectArray whitelisted_data_info_list, jboolean mount_data_dirs,
           jboolean mount_storage_dirs, jboolean mount_sysprop_overrides) {
  (void)fds_to_close;
  (void)use_fifo_ui;
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.fds_to_ignore = fds_to_ignore;
  frame.is_child_zygote = is_child_zygote;
  frame.is_top_app = is_top_app;
  frame.pkg_data_info_list = pkg_data_info_list;
  frame.whitelisted_data_info_list = whitelisted_data_info_list;
  frame.mount_data_dirs = mount_data_dirs;
  frame.mount_storage_dirs = mount_storage_dirs;
  frame.mount_sysprop_overrides = mount_sysprop_overrides;
  frame.has_fds_to_ignore = true;
  frame.has_is_child_zygote = true;
  frame.has_is_top_app = true;
  frame.has_pkg_data_info_list = true;
  frame.has_whitelisted_data_info_list = true;
  frame.has_mount_data_dirs = true;
  frame.has_mount_storage_dirs = true;
  frame.has_mount_sysprop_overrides = true;
  return wrap_app_fork(env, frame, [&] {
    auto original = reinterpret_cast<decltype(&app_fork_b)>(g_orig_fork_app_b);
    if (!original) return static_cast<jint>(-1);
    return original(env, clazz, frame.uid, frame.gid, frame.gids,
                    frame.runtime_flags, frame.rlimits, frame.mount_external,
                    frame.se_info, frame.nice_name, fds_to_close,
                    frame.fds_to_ignore, frame.is_child_zygote,
                    frame.instruction_set, frame.app_data_dir, frame.is_top_app,
                    use_fifo_ui, frame.pkg_data_info_list,
                    frame.whitelisted_data_info_list, frame.mount_data_dirs,
                    frame.mount_storage_dirs, frame.mount_sysprop_overrides);
  });
}

ZNN_NO_STACK_PROTECTOR jint app_fork_u(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jintArray fds_to_close,
    jintArray fds_to_ignore, jboolean is_child_zygote, jstring instruction_set,
    jstring app_data_dir, jboolean is_top_app, jobjectArray pkg_data_info_list,
    jobjectArray whitelisted_data_info_list, jboolean mount_data_dirs,
    jboolean mount_storage_dirs, jboolean mount_sysprop_overrides) {
  (void)fds_to_close;
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.fds_to_ignore = fds_to_ignore;
  frame.is_child_zygote = is_child_zygote;
  frame.is_top_app = is_top_app;
  frame.pkg_data_info_list = pkg_data_info_list;
  frame.whitelisted_data_info_list = whitelisted_data_info_list;
  frame.mount_data_dirs = mount_data_dirs;
  frame.mount_storage_dirs = mount_storage_dirs;
  frame.mount_sysprop_overrides = mount_sysprop_overrides;
  frame.has_fds_to_ignore = true;
  frame.has_is_child_zygote = true;
  frame.has_is_top_app = true;
  frame.has_pkg_data_info_list = true;
  frame.has_whitelisted_data_info_list = true;
  frame.has_mount_data_dirs = true;
  frame.has_mount_storage_dirs = true;
  frame.has_mount_sysprop_overrides = true;
  return wrap_app_fork(env, frame, [&] {
    auto original = reinterpret_cast<decltype(&app_fork_u)>(g_orig_fork_app_u);
    if (!original) return static_cast<jint>(-1);
    return original(env, clazz, frame.uid, frame.gid, frame.gids,
                    frame.runtime_flags, frame.rlimits, frame.mount_external,
                    frame.se_info, frame.nice_name, fds_to_close,
                    frame.fds_to_ignore, frame.is_child_zygote,
                    frame.instruction_set, frame.app_data_dir, frame.is_top_app,
                    frame.pkg_data_info_list, frame.whitelisted_data_info_list,
                    frame.mount_data_dirs, frame.mount_storage_dirs,
                    frame.mount_sysprop_overrides);
  });
}

ZNN_NO_STACK_PROTECTOR jint app_fork_r(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jintArray fds_to_close,
    jintArray fds_to_ignore, jboolean is_child_zygote, jstring instruction_set,
    jstring app_data_dir, jboolean is_top_app, jobjectArray pkg_data_info_list,
    jobjectArray whitelisted_data_info_list, jboolean mount_data_dirs,
    jboolean mount_storage_dirs) {
  (void)fds_to_close;
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.fds_to_ignore = fds_to_ignore;
  frame.is_child_zygote = is_child_zygote;
  frame.is_top_app = is_top_app;
  frame.pkg_data_info_list = pkg_data_info_list;
  frame.whitelisted_data_info_list = whitelisted_data_info_list;
  frame.mount_data_dirs = mount_data_dirs;
  frame.mount_storage_dirs = mount_storage_dirs;
  frame.has_fds_to_ignore = true;
  frame.has_is_child_zygote = true;
  frame.has_is_top_app = true;
  frame.has_pkg_data_info_list = true;
  frame.has_whitelisted_data_info_list = true;
  frame.has_mount_data_dirs = true;
  frame.has_mount_storage_dirs = true;
  return wrap_app_fork(env, frame, [&] {
    auto original = reinterpret_cast<decltype(&app_fork_r)>(g_orig_fork_app_r);
    if (!original) return static_cast<jint>(-1);
    return original(env, clazz, frame.uid, frame.gid, frame.gids,
                    frame.runtime_flags, frame.rlimits, frame.mount_external,
                    frame.se_info, frame.nice_name, fds_to_close,
                    frame.fds_to_ignore, frame.is_child_zygote,
                    frame.instruction_set, frame.app_data_dir, frame.is_top_app,
                    frame.pkg_data_info_list, frame.whitelisted_data_info_list,
                    frame.mount_data_dirs, frame.mount_storage_dirs);
  });
}

ZNN_NO_STACK_PROTECTOR jint app_fork_q_alt(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jintArray fds_to_close,
    jintArray fds_to_ignore, jboolean is_child_zygote, jstring instruction_set,
    jstring app_data_dir, jboolean is_top_app) {
  (void)fds_to_close;
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.fds_to_ignore = fds_to_ignore;
  frame.is_child_zygote = is_child_zygote;
  frame.is_top_app = is_top_app;
  frame.has_fds_to_ignore = true;
  frame.has_is_child_zygote = true;
  frame.has_is_top_app = true;
  return wrap_app_fork(env, frame, [&] {
    auto original =
        reinterpret_cast<decltype(&app_fork_q_alt)>(g_orig_fork_app_q_alt);
    if (!original) return static_cast<jint>(-1);
    return original(
        env, clazz, frame.uid, frame.gid, frame.gids, frame.runtime_flags,
        frame.rlimits, frame.mount_external, frame.se_info, frame.nice_name,
        fds_to_close, frame.fds_to_ignore, frame.is_child_zygote,
        frame.instruction_set, frame.app_data_dir, frame.is_top_app);
  });
}

ZNN_NO_STACK_PROTECTOR jint
app_fork_p(JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
           jint runtime_flags, jobjectArray rlimits, jint mount_external,
           jstring se_info, jstring nice_name, jintArray fds_to_close,
           jintArray fds_to_ignore, jboolean is_child_zygote,
           jstring instruction_set, jstring app_data_dir) {
  (void)fds_to_close;
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.fds_to_ignore = fds_to_ignore;
  frame.is_child_zygote = is_child_zygote;
  frame.has_fds_to_ignore = true;
  frame.has_is_child_zygote = true;
  return wrap_app_fork(env, frame, [&] {
    auto original = reinterpret_cast<decltype(&app_fork_p)>(g_orig_fork_app_p);
    if (!original) return static_cast<jint>(-1);
    return original(env, clazz, frame.uid, frame.gid, frame.gids,
                    frame.runtime_flags, frame.rlimits, frame.mount_external,
                    frame.se_info, frame.nice_name, fds_to_close,
                    frame.fds_to_ignore, frame.is_child_zygote,
                    frame.instruction_set, frame.app_data_dir);
  });
}

ZNN_NO_STACK_PROTECTOR jint app_fork_o(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jintArray fds_to_close,
    jintArray fds_to_ignore, jstring instruction_set, jstring app_data_dir) {
  (void)fds_to_close;
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.fds_to_ignore = fds_to_ignore;
  frame.has_fds_to_ignore = true;
  return wrap_app_fork(env, frame, [&] {
    auto original = reinterpret_cast<decltype(&app_fork_o)>(g_orig_fork_app_o);
    if (!original) return static_cast<jint>(-1);
    return original(env, clazz, frame.uid, frame.gid, frame.gids,
                    frame.runtime_flags, frame.rlimits, frame.mount_external,
                    frame.se_info, frame.nice_name, fds_to_close,
                    frame.fds_to_ignore, frame.instruction_set,
                    frame.app_data_dir);
  });
}

ZNN_NO_STACK_PROTECTOR jint
app_fork_l(JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
           jint runtime_flags, jobjectArray rlimits, jint mount_external,
           jstring se_info, jstring nice_name, jintArray fds_to_close,
           jstring instruction_set, jstring app_data_dir) {
  (void)fds_to_close;
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  return wrap_app_fork(env, frame, [&] {
    auto original = reinterpret_cast<decltype(&app_fork_l)>(g_orig_fork_app_l);
    if (!original) return static_cast<jint>(-1);
    return original(env, clazz, frame.uid, frame.gid, frame.gids,
                    frame.runtime_flags, frame.rlimits, frame.mount_external,
                    frame.se_info, frame.nice_name, fds_to_close,
                    frame.instruction_set, frame.app_data_dir);
  });
}

ZNN_NO_STACK_PROTECTOR void specialize_c(
    JNIEnv* env, jclass clazz, jint uid, jint cgroup_uid, jint gid,
    jintArray gids, jint runtime_flags, jobjectArray rlimits,
    jint mount_external, jstring se_info, jstring nice_name,
    jboolean is_child_zygote, jstring instruction_set, jstring app_data_dir,
    jboolean is_top_app, jobjectArray pkg_data_info_list,
    jobjectArray whitelisted_data_info_list, jboolean mount_data_dirs,
    jboolean mount_storage_dirs, jboolean mount_sysprop_overrides) {
  (void)cgroup_uid;
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.is_child_zygote = is_child_zygote;
  frame.is_top_app = is_top_app;
  frame.pkg_data_info_list = pkg_data_info_list;
  frame.whitelisted_data_info_list = whitelisted_data_info_list;
  frame.mount_data_dirs = mount_data_dirs;
  frame.mount_storage_dirs = mount_storage_dirs;
  frame.mount_sysprop_overrides = mount_sysprop_overrides;
  frame.has_is_child_zygote = true;
  frame.has_is_top_app = true;
  frame.has_pkg_data_info_list = true;
  frame.has_whitelisted_data_info_list = true;
  frame.has_mount_data_dirs = true;
  frame.has_mount_storage_dirs = true;
  frame.has_mount_sysprop_overrides = true;
  wrap_app_specialize(env, frame, [&] {
    auto original =
        reinterpret_cast<decltype(&specialize_c)>(g_orig_specialize_c);
    if (original) {
      original(env, clazz, frame.uid, cgroup_uid, frame.gid, frame.gids,
               frame.runtime_flags, frame.rlimits, frame.mount_external,
               frame.se_info, frame.nice_name, frame.is_child_zygote,
               frame.instruction_set, frame.app_data_dir, frame.is_top_app,
               frame.pkg_data_info_list, frame.whitelisted_data_info_list,
               frame.mount_data_dirs, frame.mount_storage_dirs,
               frame.mount_sysprop_overrides);
    }
  });
}

ZNN_NO_STACK_PROTECTOR void specialize_u(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jboolean is_child_zygote,
    jstring instruction_set, jstring app_data_dir, jboolean is_top_app,
    jobjectArray pkg_data_info_list, jobjectArray whitelisted_data_info_list,
    jboolean mount_data_dirs, jboolean mount_storage_dirs,
    jboolean mount_sysprop_overrides) {
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.is_child_zygote = is_child_zygote;
  frame.is_top_app = is_top_app;
  frame.pkg_data_info_list = pkg_data_info_list;
  frame.whitelisted_data_info_list = whitelisted_data_info_list;
  frame.mount_data_dirs = mount_data_dirs;
  frame.mount_storage_dirs = mount_storage_dirs;
  frame.mount_sysprop_overrides = mount_sysprop_overrides;
  frame.has_is_child_zygote = true;
  frame.has_is_top_app = true;
  frame.has_pkg_data_info_list = true;
  frame.has_whitelisted_data_info_list = true;
  frame.has_mount_data_dirs = true;
  frame.has_mount_storage_dirs = true;
  frame.has_mount_sysprop_overrides = true;
  wrap_app_specialize(env, frame, [&] {
    auto original =
        reinterpret_cast<decltype(&specialize_u)>(g_orig_specialize_u);
    if (original) {
      original(env, clazz, frame.uid, frame.gid, frame.gids,
               frame.runtime_flags, frame.rlimits, frame.mount_external,
               frame.se_info, frame.nice_name, frame.is_child_zygote,
               frame.instruction_set, frame.app_data_dir, frame.is_top_app,
               frame.pkg_data_info_list, frame.whitelisted_data_info_list,
               frame.mount_data_dirs, frame.mount_storage_dirs,
               frame.mount_sysprop_overrides);
    }
  });
}

ZNN_NO_STACK_PROTECTOR void specialize_r(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jboolean is_child_zygote,
    jstring instruction_set, jstring app_data_dir, jboolean is_top_app,
    jobjectArray pkg_data_info_list, jobjectArray whitelisted_data_info_list,
    jboolean mount_data_dirs, jboolean mount_storage_dirs) {
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.is_child_zygote = is_child_zygote;
  frame.is_top_app = is_top_app;
  frame.pkg_data_info_list = pkg_data_info_list;
  frame.whitelisted_data_info_list = whitelisted_data_info_list;
  frame.mount_data_dirs = mount_data_dirs;
  frame.mount_storage_dirs = mount_storage_dirs;
  frame.has_is_child_zygote = true;
  frame.has_is_top_app = true;
  frame.has_pkg_data_info_list = true;
  frame.has_whitelisted_data_info_list = true;
  frame.has_mount_data_dirs = true;
  frame.has_mount_storage_dirs = true;
  wrap_app_specialize(env, frame, [&] {
    auto original =
        reinterpret_cast<decltype(&specialize_r)>(g_orig_specialize_r);
    if (original) {
      original(env, clazz, frame.uid, frame.gid, frame.gids,
               frame.runtime_flags, frame.rlimits, frame.mount_external,
               frame.se_info, frame.nice_name, frame.is_child_zygote,
               frame.instruction_set, frame.app_data_dir, frame.is_top_app,
               frame.pkg_data_info_list, frame.whitelisted_data_info_list,
               frame.mount_data_dirs, frame.mount_storage_dirs);
    }
  });
}

ZNN_NO_STACK_PROTECTOR void specialize_q(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jboolean is_child_zygote,
    jstring instruction_set, jstring app_data_dir) {
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.is_child_zygote = is_child_zygote;
  frame.has_is_child_zygote = true;
  wrap_app_specialize(env, frame, [&] {
    auto original =
        reinterpret_cast<decltype(&specialize_q)>(g_orig_specialize_q);
    if (original) {
      original(env, clazz, frame.uid, frame.gid, frame.gids,
               frame.runtime_flags, frame.rlimits, frame.mount_external,
               frame.se_info, frame.nice_name, frame.is_child_zygote,
               frame.instruction_set, frame.app_data_dir);
    }
  });
}

ZNN_NO_STACK_PROTECTOR void specialize_q_alt(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jboolean is_child_zygote,
    jstring instruction_set, jstring app_data_dir, jboolean is_top_app) {
  AppFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.rlimits = rlimits;
  frame.mount_external = mount_external;
  frame.se_info = se_info;
  frame.nice_name = nice_name;
  frame.instruction_set = instruction_set;
  frame.app_data_dir = app_data_dir;
  frame.is_child_zygote = is_child_zygote;
  frame.is_top_app = is_top_app;
  frame.has_is_child_zygote = true;
  frame.has_is_top_app = true;
  wrap_app_specialize(env, frame, [&] {
    auto original =
        reinterpret_cast<decltype(&specialize_q_alt)>(g_orig_specialize_q_alt);
    if (original) {
      original(env, clazz, frame.uid, frame.gid, frame.gids,
               frame.runtime_flags, frame.rlimits, frame.mount_external,
               frame.se_info, frame.nice_name, frame.is_child_zygote,
               frame.instruction_set, frame.app_data_dir, frame.is_top_app);
    }
  });
}

ZNN_NO_STACK_PROTECTOR jint server_fork_l(JNIEnv* env, jclass clazz, jint uid,
                                          jint gid, jintArray gids,
                                          jint runtime_flags,
                                          jobjectArray rlimits,
                                          jlong permitted_capabilities,
                                          jlong effective_capabilities) {
  ServerFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.permitted_capabilities = permitted_capabilities;
  frame.effective_capabilities = effective_capabilities;
  return wrap_server_fork(env, frame, [&] {
    auto original =
        reinterpret_cast<decltype(&server_fork_l)>(g_orig_fork_server_l);
    if (!original) return static_cast<jint>(-1);
    return original(env, clazz, frame.uid, frame.gid, frame.gids,
                    frame.runtime_flags, rlimits, frame.permitted_capabilities,
                    frame.effective_capabilities);
  });
}

ZNN_NO_STACK_PROTECTOR jint server_fork_samsung_q(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jint extra1, jint extra2, jobjectArray rlimits,
    jlong permitted_capabilities, jlong effective_capabilities) {
  (void)extra1;
  (void)extra2;
  ServerFrame frame;
  frame.uid = uid;
  frame.gid = gid;
  frame.gids = gids;
  frame.runtime_flags = runtime_flags;
  frame.permitted_capabilities = permitted_capabilities;
  frame.effective_capabilities = effective_capabilities;
  return wrap_server_fork(env, frame, [&] {
    auto original = reinterpret_cast<decltype(&server_fork_samsung_q)>(
        g_orig_fork_server_samsung_q);
    if (!original) return static_cast<jint>(-1);
    return original(env, clazz, frame.uid, frame.gid, frame.gids,
                    frame.runtime_flags, extra1, extra2, rlimits,
                    frame.permitted_capabilities, frame.effective_capabilities);
  });
}

// Signature lookup table. It deliberately covers the AOSP signature families
// that Zygisk modules need to observe. Vendor-only variations that are unknown
// here are left untouched instead of being mis-called.
MethodHook g_method_hooks[] = {
    {"nativeForkAndSpecialize",
     "(III[II[[IILjava/lang/String;Ljava/lang/String;[I[IZLjava/lang/"
     "String;Ljava/lang/String;ZZ[Ljava/lang/String;[Ljava/lang/String;ZZZ)I",
     reinterpret_cast<void*>(&app_fork_c), &g_orig_fork_app_c},
    {"nativeForkAndSpecialize",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;[I[IZLjava/lang/"
     "String;Ljava/lang/String;ZZ[Ljava/lang/String;[Ljava/lang/String;ZZZ)I",
     reinterpret_cast<void*>(&app_fork_b), &g_orig_fork_app_b},
    {"nativeForkAndSpecialize",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;[I[IZLjava/lang/"
     "String;Ljava/lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZZ)I",
     reinterpret_cast<void*>(&app_fork_u), &g_orig_fork_app_u},
    {"nativeForkAndSpecialize",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;[I[IZLjava/lang/"
     "String;Ljava/lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZ)I",
     reinterpret_cast<void*>(&app_fork_r), &g_orig_fork_app_r},
    {"nativeForkAndSpecialize",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;[I[IZLjava/lang/"
     "String;Ljava/lang/String;Z)I",
     reinterpret_cast<void*>(&app_fork_q_alt), &g_orig_fork_app_q_alt},
    {"nativeForkAndSpecialize",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;[I[IZLjava/lang/"
     "String;Ljava/lang/String;)I",
     reinterpret_cast<void*>(&app_fork_p), &g_orig_fork_app_p},
    {"nativeForkAndSpecialize",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;[I[ILjava/lang/"
     "String;Ljava/lang/String;)I",
     reinterpret_cast<void*>(&app_fork_o), &g_orig_fork_app_o},
    {"nativeForkAndSpecialize",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;[ILjava/lang/String;Ljava/"
     "lang/String;)I",
     reinterpret_cast<void*>(&app_fork_l), &g_orig_fork_app_l},
    {"nativeSpecializeAppProcess",
     "(III[II[[IILjava/lang/String;Ljava/lang/String;ZLjava/lang/String;Ljava/"
     "lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZZ)V",
     reinterpret_cast<void*>(&specialize_c), &g_orig_specialize_c},
    {"nativeSpecializeAppProcess",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;ZLjava/lang/String;Ljava/"
     "lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZZ)V",
     reinterpret_cast<void*>(&specialize_u), &g_orig_specialize_u},
    {"nativeSpecializeAppProcess",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;ZLjava/lang/String;Ljava/"
     "lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZ)V",
     reinterpret_cast<void*>(&specialize_r), &g_orig_specialize_r},
    {"nativeSpecializeAppProcess",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;ZLjava/lang/String;Ljava/"
     "lang/String;)V",
     reinterpret_cast<void*>(&specialize_q), &g_orig_specialize_q},
    {"nativeSpecializeAppProcess",
     "(II[II[[IILjava/lang/String;Ljava/lang/String;ZLjava/lang/String;Ljava/"
     "lang/String;Z)V",
     reinterpret_cast<void*>(&specialize_q_alt), &g_orig_specialize_q_alt},
    {"nativeForkSystemServer", "(II[II[[IJJ)I",
     reinterpret_cast<void*>(&server_fork_l), &g_orig_fork_server_l},
    {"nativeForkSystemServer", "(II[IIII[[IJJ)I",
     reinterpret_cast<void*>(&server_fork_samsung_q),
     &g_orig_fork_server_samsung_q},
};
static_assert(sizeof(g_method_hooks) / sizeof(g_method_hooks[0]) ==
              ZNN_ZYGOTE_NATIVE_METHOD_COUNT);

void* unwrap_zygote_native(const char* name, const char* signature,
                           void* current) {
  if (!name || !signature || !current) return current;
  for (MethodHook& hook : g_method_hooks) {
    if (strcmp(name, hook.name) == 0 &&
        strcmp(signature, hook.signature) == 0 &&
        (current == hook.installed || current == hook.wrapper) &&
        hook.original && *hook.original) {
      return *hook.original;
    }
  }
  return current;
}

bool callbacks_usable() {
  const RuntimeCallbacks* callbacks = runtime_callbacks();
  return callbacks && callbacks->getNativeMethodCount &&
         callbacks->getNativeMethods;
}

std::atomic<size_t> g_art_method_entry_offset{0};
std::atomic<bool> g_art_method_entry_offset_known{false};

bool find_mapping(uintptr_t address, bool require_execute, size_t* available) {
#if defined(__LP64__)
  address &= 0x00ffffffffffffffULL;
#endif
  FILE* maps = fopen("/proc/self/maps", "re");
  if (!maps) return false;
  bool found = false;
  char line[512];
  while (fgets(line, sizeof(line), maps)) {
    unsigned long start = 0;
    unsigned long end = 0;
    char permissions[8] = {};
    if (sscanf(line, "%lx-%lx %7s", &start, &end, permissions) != 3 ||
        address < start || address >= end || permissions[0] != 'r' ||
        (require_execute && permissions[2] != 'x')) {
      continue;
    }
    if (available) *available = static_cast<size_t>(end - address);
    found = true;
    break;
  }
  fclose(maps);
  return found;
}

bool find_art_method_entry_offset(jmethodID method, void* expected,
                                  size_t* offset) {
  if (!method || !expected || !offset) return false;
  uintptr_t address = reinterpret_cast<uintptr_t>(method);
#if defined(__LP64__)
  address &= 0x00ffffffffffffffULL;
#endif
  size_t available = 0;
  if (!find_mapping(address, false, &available)) return false;
  const size_t limit = std::min(available, static_cast<size_t>(128));
  if (limit < sizeof(void*)) return false;
  for (size_t candidate = 0; candidate + sizeof(void*) <= limit;
       candidate += sizeof(void*)) {
    void* value = nullptr;
    memcpy(&value, reinterpret_cast<const void*>(address + candidate),
           sizeof(value));
    if (value == expected) {
      *offset = candidate;
      return true;
    }
  }
  return false;
}

void calibrate_art_method_entry_offset(JNIEnv* env, jclass clazz,
                                       const JNINativeMethod* methods,
                                       jint count) {
  if (!env || !clazz || !methods || count <= 0) return;
  size_t calibrated = 0;
  bool found = false;
  for (const MethodHook& hook : g_method_hooks) {
    for (jint index = 0; index < count; ++index) {
      const JNINativeMethod& method = methods[index];
      if (!method.name || !method.signature ||
          strcmp(method.name, hook.name) != 0 ||
          strcmp(method.signature, hook.signature) != 0 || !method.fnPtr) {
        continue;
      }
      jmethodID id =
          env->GetStaticMethodID(clazz, method.name, method.signature);
      if (!id && env->ExceptionCheck()) env->ExceptionClear();
      size_t offset = 0;
      if (!find_art_method_entry_offset(id, method.fnPtr, &offset)) continue;
      if (found && calibrated != offset) {
        __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                            "inconsistent ART native entrypoint layout");
        return;
      }
      calibrated = offset;
      found = true;
    }
  }
  if (!found) return;
  size_t expected = 0;
  if (!g_art_method_entry_offset.compare_exchange_strong(
          expected, calibrated, std::memory_order_acq_rel,
          std::memory_order_acquire) &&
      expected != calibrated) {
    __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                        "ART native entrypoint layout changed during startup");
    return;
  }
  g_art_method_entry_offset_known.store(true, std::memory_order_release);
}

void* art_method_entry(JNIEnv* env, jclass clazz, const char* name,
                       const char* signature) {
  if (!env || !clazz || !name || !signature) return nullptr;
  jmethodID id = env->GetStaticMethodID(clazz, name, signature);
  if (!id && env->ExceptionCheck()) env->ExceptionClear();
  if (!id) {
    id = env->GetMethodID(clazz, name, signature);
    if (!id && env->ExceptionCheck()) env->ExceptionClear();
  }
  if (!id || !g_art_method_entry_offset_known.load(std::memory_order_acquire))
    return nullptr;
  const size_t offset =
      g_art_method_entry_offset.load(std::memory_order_acquire);
  uintptr_t address = reinterpret_cast<uintptr_t>(id);
#if defined(__LP64__)
  address &= 0x00ffffffffffffffULL;
#endif
  size_t available = 0;
  if (!find_mapping(address, false, &available) || offset > available ||
      available - offset < sizeof(void*)) {
    return nullptr;
  }
  void* entry = nullptr;
  memcpy(&entry, reinterpret_cast<const void*>(address + offset),
         sizeof(entry));
  if (!entry ||
      !find_mapping(reinterpret_cast<uintptr_t>(entry), true, nullptr)) {
    return nullptr;
  }
  return unwrap_zygote_native(name, signature, entry);
}

bool class_looks_like_zygote(JNIEnv* env, jclass clazz) {
  if (!env || !clazz) return false;
  jclass class_class = env->FindClass("java/lang/Class");
  if (!class_class) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    return false;
  }
  jmethodID get_name =
      env->GetMethodID(class_class, "getName", "()Ljava/lang/String;");
  if (!get_name) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->DeleteLocalRef(class_class);
    return false;
  }
  auto* name = static_cast<jstring>(env->CallObjectMethod(clazz, get_name));
  bool result = false;
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
  } else if (name) {
    const char* chars = env->GetStringUTFChars(name, nullptr);
    if (chars) {
      result = strcmp(chars, "com.android.internal.os.Zygote") == 0;
      env->ReleaseStringUTFChars(name, chars);
    }
    env->DeleteLocalRef(name);
  }
  env->DeleteLocalRef(class_class);
  return result;
}

bool restore_register_natives_hook(JNIEnv* env) {
  HostState& host = state();
  if (!g_register_hooked) return true;

  bool restored = false;
  if (g_register_inline_target) {
    restored = host.deps.inline_unhook &&
               host.deps.inline_unhook(g_register_inline_target);
    if (restored) g_register_inline_target = nullptr;
  } else if (env && env->functions && g_original_register_natives) {
    void* slot = const_cast<void*>(
        reinterpret_cast<const void*>(&env->functions->RegisterNatives));
    restored =
        patchJniRegisterNatives(slot, g_original_register_natives, nullptr);
  }

  if (!restored) {
    __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                        "cannot remove the JNI RegisterNatives bootstrap hook");
    return false;
  }
  g_register_hooked = false;
  g_original_register_natives = nullptr;
  return true;
}

jint register_natives_wrapper(JNIEnv* env, jclass clazz,
                              const JNINativeMethod* methods, jint count) {
  auto original =
      reinterpret_cast<jint (*)(JNIEnv*, jclass, const JNINativeMethod*, jint)>(
          g_original_register_natives);
  if (!original) return JNI_ERR;
  if (!env || !methods || count <= 0) {
    return original(env, clazz, methods, count);
  }
  if (state().specialization_complete) {
    return original(env, clazz, methods, count);
  }

  const bool zygote_registration =
      !t_internal_registration && class_looks_like_zygote(env, clazz);
  std::vector<JNINativeMethod> copy(methods, methods + count);
  if (!t_internal_registration) {
    for (auto& method : copy) {
      if (!method.name || !method.signature) continue;
      for (auto& hook : g_method_hooks) {
        if (strcmp(method.name, hook.name) == 0 &&
            strcmp(method.signature, hook.signature) == 0) {
          const bool needs_fork =
              strcmp(method.name, "nativeSpecializeAppProcess") != 0;
          if (needs_fork && !g_original_fork) break;
          if (!class_looks_like_zygote(env, clazz)) break;
          void* trampoline = hook.wrapper;
          if (state().deps.native_method_trampoline) {
            const uint32_t method_id =
                static_cast<uint32_t>(&hook - g_method_hooks);
            void* wrapped = state().deps.native_method_trampoline(
                state().deps.context, method_id, hook.wrapper);
            if (wrapped) trampoline = wrapped;
          }
          hook.installed = trampoline;
          if (method.fnPtr != hook.wrapper && method.fnPtr != trampoline) {
            *hook.original = const_cast<void*>(method.fnPtr);
          }
          method.fnPtr = trampoline;
          break;
        }
      }
    }
  }
  const jint result = original(env, clazz, copy.data(), count);
  if (result == JNI_OK && !callbacks_usable() &&
      class_looks_like_zygote(env, clazz)) {
    calibrate_art_method_entry_offset(env, clazz, copy.data(), count);
  }
  if (result == JNI_OK && !callbacks_usable()) {
    record_registration(env, clazz, copy.data(), count);
  }
  if (result == JNI_OK && zygote_registration)
    (void)restore_register_natives_hook(env);
  return result;
}

pid_t fork_wrapper() {
  if (t_fake_fork_pid != kNoFakeFork) return t_fake_fork_pid;
  auto original = reinterpret_cast<pid_t (*)()>(g_original_fork);
  return original ? original() : -1;
}

void* resolve_fork() {
  void* symbol = dlsym(RTLD_DEFAULT, "fork");
  if (symbol) return symbol;
  (void)dlerror();
  void* libc = dlopen("libc.so", RTLD_NOW | RTLD_NOLOAD);
  if (!libc) return nullptr;
  symbol = dlsym(libc, "fork");
  if (!symbol) (void)dlerror();
  return symbol;
}

void install_jni_hooks(JNIEnv* env) {
  if (!env) return;
  t_env = env;
  HostState& host = state();
  if (!g_register_hooked && env->functions) {
    void* slot = const_cast<void*>(
        reinterpret_cast<const void*>(&env->functions->RegisterNatives));
    if (patchJniRegisterNatives(
            slot, reinterpret_cast<void*>(&register_natives_wrapper),
            &g_original_register_natives)) {
      g_register_hooked = true;
      g_register_inline_target = nullptr;
    } else if (host.deps.inline_hook) {
      void* fn = reinterpret_cast<void*>(env->functions->RegisterNatives);
      if (fn && host.deps.inline_hook(
                    fn, reinterpret_cast<void*>(&register_natives_wrapper),
                    &g_original_register_natives)) {
        g_register_hooked = true;
        g_register_inline_target = fn;
      }
    }
    if (!g_register_hooked) {
      __android_log_print(ANDROID_LOG_ERROR, "ZNNextZygisk",
                          "cannot hook RegisterNatives");
    }
  }
  if (!g_fork_hooked && host.deps.plt_register_regex && host.deps.plt_commit) {
    const bool queued = host.deps.plt_register_regex(
        host.deps.context, "/libandroid_runtime\\.so$", "fork",
        reinterpret_cast<void*>(&fork_wrapper), &g_original_fork);
    if (queued) host.deps.plt_commit(host.deps.context);
    if (g_original_fork) {
      g_fork_hooked = true;
      g_fork_plt_hooked = true;
    }
  }
  if (!g_fork_hooked && host.deps.inline_hook) {
    void* symbol = resolve_fork();
    if (symbol &&
        host.deps.inline_hook(symbol, reinterpret_cast<void*>(&fork_wrapper),
                              &g_original_fork)) {
      g_fork_hooked = true;
      g_fork_inline_target = symbol;
    } else if (symbol) {
      __android_log_print(ANDROID_LOG_ERROR, "ZNNextZygisk",
                          "cannot hook fork");
    }
  }
  host.hooks_installed = g_register_hooked && g_fork_hooked;
}

bool restore_zygote_native_methods(JNIEnv* env) {
  if (!env) return false;
  jclass zygote = env->FindClass("com/android/internal/os/Zygote");
  if (!zygote) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    return false;
  }
  bool ok = true;
  for (MethodHook& hook : g_method_hooks) {
    if (!hook.original || !*hook.original) continue;
    JNINativeMethod method{hook.name, hook.signature, *hook.original};
    if (env->RegisterNatives(zygote, &method, 1) != JNI_OK ||
        env->ExceptionCheck()) {
      if (env->ExceptionCheck()) env->ExceptionClear();
      __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                          "cannot restore the Zygote method %s", hook.name);
      ok = false;
    }
  }
  env->DeleteLocalRef(zygote);
  return ok;
}

bool restore_jni_bootstrap_hooks(JNIEnv* env) {
  HostState& host = state();
  bool register_ok = true;
  if (g_register_hooked) {
    if (g_register_inline_target) {
      if (!host.deps.inline_unhook ||
          !host.deps.inline_unhook(g_register_inline_target)) {
        register_ok = false;
      } else {
        g_register_inline_target = nullptr;
      }
    } else if (env && env->functions && g_original_register_natives) {
      void* slot = const_cast<void*>(
          reinterpret_cast<const void*>(&env->functions->RegisterNatives));
      if (!patchJniRegisterNatives(slot, g_original_register_natives,
                                   nullptr)) {
        __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                            "cannot restore the JNI RegisterNatives slot %p",
                            slot);
        register_ok = false;
      }
    } else {
      register_ok = false;
    }
    if (register_ok) {
      g_register_hooked = false;
      g_original_register_natives = nullptr;
    }
  }
  bool methods_ok = true;
  if (register_ok && env) {
    methods_ok = restore_zygote_native_methods(env);
  }
  bool fork_ok = true;
  if (g_fork_hooked) {
    if (g_fork_inline_target) {
      if (!host.deps.inline_unhook ||
          !host.deps.inline_unhook(g_fork_inline_target)) {
        fork_ok = false;
      } else {
        g_fork_inline_target = nullptr;
      }
    }
    if (g_fork_plt_hooked) {
      if (!host.deps.plt_restore ||
          !host.deps.plt_restore(host.deps.context,
                                 reinterpret_cast<void*>(&fork_wrapper))) {
        fork_ok = false;
      } else {
        g_fork_plt_hooked = false;
      }
    }
    if (fork_ok) {
      g_fork_hooked = false;
      g_original_fork = nullptr;
    }
  }
  if (!register_ok || !methods_ok || !fork_ok) {
    __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                        "restore failed (register=%d methods=%d fork=%d)",
                        register_ok, methods_ok, fork_ok);
  }
  return register_ok && methods_ok && fork_ok;
}

}  // namespace znn::zygisk
