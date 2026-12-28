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

#include "zygisk/native_trampoline.h"

#include <dlfcn.h>
#include <jni.h>

#include <cstddef>
#include <cstdint>

#include "znn_zygisk_bridge.h"

namespace znn::zygisk {
namespace {

struct NativeTarget {
  void* trampoline;
  void* host_method = nullptr;
};

NativeTarget* targets();
void* finishHostUnload();

// The direct return lets the compiler tail-call dlclose after the host exits.

using AppForkC = jint (*)(JNIEnv*, jclass, jint, jint, jint, jintArray, jint,
                          jobjectArray, jint, jstring, jstring, jintArray,
                          jintArray, jboolean, jstring, jstring, jboolean,
                          jboolean, jobjectArray, jobjectArray, jboolean,
                          jboolean, jboolean);
using AppForkB = jint (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                          jobjectArray, jint, jstring, jstring, jintArray,
                          jintArray, jboolean, jstring, jstring, jboolean,
                          jboolean, jobjectArray, jobjectArray, jboolean,
                          jboolean, jboolean);
using AppForkU = jint (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                          jobjectArray, jint, jstring, jstring, jintArray,
                          jintArray, jboolean, jstring, jstring, jboolean,
                          jobjectArray, jobjectArray, jboolean, jboolean,
                          jboolean);
using AppForkR = jint (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                          jobjectArray, jint, jstring, jstring, jintArray,
                          jintArray, jboolean, jstring, jstring, jboolean,
                          jobjectArray, jobjectArray, jboolean, jboolean);
using AppForkQAlt = jint (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                             jobjectArray, jint, jstring, jstring, jintArray,
                             jintArray, jboolean, jstring, jstring, jboolean);
using AppForkP = jint (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                          jobjectArray, jint, jstring, jstring, jintArray,
                          jintArray, jboolean, jstring, jstring);
using AppForkO = jint (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                          jobjectArray, jint, jstring, jstring, jintArray,
                          jintArray, jstring, jstring);
using AppForkL = jint (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                          jobjectArray, jint, jstring, jstring, jintArray,
                          jstring, jstring);
using SpecializeC = void (*)(JNIEnv*, jclass, jint, jint, jint, jintArray, jint,
                             jobjectArray, jint, jstring, jstring, jboolean,
                             jstring, jstring, jboolean, jobjectArray,
                             jobjectArray, jboolean, jboolean, jboolean);
using SpecializeU = void (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                             jobjectArray, jint, jstring, jstring, jboolean,
                             jstring, jstring, jboolean, jobjectArray,
                             jobjectArray, jboolean, jboolean, jboolean);
using SpecializeR = void (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                             jobjectArray, jint, jstring, jstring, jboolean,
                             jstring, jstring, jboolean, jobjectArray,
                             jobjectArray, jboolean, jboolean);
using SpecializeQ = void (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                             jobjectArray, jint, jstring, jstring, jboolean,
                             jstring, jstring);
using SpecializeQAlt = void (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                                jobjectArray, jint, jstring, jstring, jboolean,
                                jstring, jstring, jboolean);
using ServerForkL = jint (*)(JNIEnv*, jclass, jint, jint, jintArray, jint,
                             jobjectArray, jlong, jlong);
using ServerForkSamsungQ = jint (*)(JNIEnv*, jclass, jint, jint, jintArray,
                                    jint, jint, jint, jobjectArray, jlong,
                                    jlong);

jint app_fork_c_trampoline(
    JNIEnv* env, jclass clazz, jint uid, jint cgroup_uid, jint gid,
    jintArray gids, jint runtime_flags, jobjectArray rlimits,
    jint mount_external, jstring se_info, jstring nice_name,
    jintArray fds_to_close, jintArray fds_to_ignore, jboolean is_child_zygote,
    jstring instruction_set, jstring app_data_dir, jboolean is_top_app,
    jboolean use_fifo_ui, jobjectArray pkg_data_info_list,
    jobjectArray whitelisted_data_info_list, jboolean mount_data_dirs,
    jboolean mount_storage_dirs, jboolean mount_sysprop_overrides) {
  auto method = reinterpret_cast<AppForkC>(targets()[0].host_method);
  if (!method) return -1;
  const jint result =
      method(env, clazz, uid, cgroup_uid, gid, gids, runtime_flags, rlimits,
             mount_external, se_info, nice_name, fds_to_close, fds_to_ignore,
             is_child_zygote, instruction_set, app_data_dir, is_top_app,
             use_fifo_ui, pkg_data_info_list, whitelisted_data_info_list,
             mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return result;
}

jint app_fork_b_trampoline(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jintArray fds_to_close,
    jintArray fds_to_ignore, jboolean is_child_zygote, jstring instruction_set,
    jstring app_data_dir, jboolean is_top_app, jboolean use_fifo_ui,
    jobjectArray pkg_data_info_list, jobjectArray whitelisted_data_info_list,
    jboolean mount_data_dirs, jboolean mount_storage_dirs,
    jboolean mount_sysprop_overrides) {
  auto method = reinterpret_cast<AppForkB>(targets()[1].host_method);
  if (!method) return -1;
  const jint result =
      method(env, clazz, uid, gid, gids, runtime_flags, rlimits, mount_external,
             se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote,
             instruction_set, app_data_dir, is_top_app, use_fifo_ui,
             pkg_data_info_list, whitelisted_data_info_list, mount_data_dirs,
             mount_storage_dirs, mount_sysprop_overrides);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return result;
}

jint app_fork_u_trampoline(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jintArray fds_to_close,
    jintArray fds_to_ignore, jboolean is_child_zygote, jstring instruction_set,
    jstring app_data_dir, jboolean is_top_app, jobjectArray pkg_data_info_list,
    jobjectArray whitelisted_data_info_list, jboolean mount_data_dirs,
    jboolean mount_storage_dirs, jboolean mount_sysprop_overrides) {
  auto method = reinterpret_cast<AppForkU>(targets()[2].host_method);
  if (!method) return -1;
  const jint result =
      method(env, clazz, uid, gid, gids, runtime_flags, rlimits, mount_external,
             se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote,
             instruction_set, app_data_dir, is_top_app, pkg_data_info_list,
             whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs,
             mount_sysprop_overrides);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return result;
}

jint app_fork_r_trampoline(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jintArray fds_to_close,
    jintArray fds_to_ignore, jboolean is_child_zygote, jstring instruction_set,
    jstring app_data_dir, jboolean is_top_app, jobjectArray pkg_data_info_list,
    jobjectArray whitelisted_data_info_list, jboolean mount_data_dirs,
    jboolean mount_storage_dirs) {
  auto method = reinterpret_cast<AppForkR>(targets()[3].host_method);
  if (!method) return -1;
  const jint result =
      method(env, clazz, uid, gid, gids, runtime_flags, rlimits, mount_external,
             se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote,
             instruction_set, app_data_dir, is_top_app, pkg_data_info_list,
             whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return result;
}

jint app_fork_q_alt_trampoline(JNIEnv* env, jclass clazz, jint uid, jint gid,
                               jintArray gids, jint runtime_flags,
                               jobjectArray rlimits, jint mount_external,
                               jstring se_info, jstring nice_name,
                               jintArray fds_to_close, jintArray fds_to_ignore,
                               jboolean is_child_zygote,
                               jstring instruction_set, jstring app_data_dir,
                               jboolean is_top_app) {
  auto method = reinterpret_cast<AppForkQAlt>(targets()[4].host_method);
  if (!method) return -1;
  const jint result =
      method(env, clazz, uid, gid, gids, runtime_flags, rlimits, mount_external,
             se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote,
             instruction_set, app_data_dir, is_top_app);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return result;
}

jint app_fork_p_trampoline(JNIEnv* env, jclass clazz, jint uid, jint gid,
                           jintArray gids, jint runtime_flags,
                           jobjectArray rlimits, jint mount_external,
                           jstring se_info, jstring nice_name,
                           jintArray fds_to_close, jintArray fds_to_ignore,
                           jboolean is_child_zygote, jstring instruction_set,
                           jstring app_data_dir) {
  auto method = reinterpret_cast<AppForkP>(targets()[5].host_method);
  if (!method) return -1;
  const jint result =
      method(env, clazz, uid, gid, gids, runtime_flags, rlimits, mount_external,
             se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote,
             instruction_set, app_data_dir);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return result;
}

jint app_fork_o_trampoline(JNIEnv* env, jclass clazz, jint uid, jint gid,
                           jintArray gids, jint runtime_flags,
                           jobjectArray rlimits, jint mount_external,
                           jstring se_info, jstring nice_name,
                           jintArray fds_to_close, jintArray fds_to_ignore,
                           jstring instruction_set, jstring app_data_dir) {
  auto method = reinterpret_cast<AppForkO>(targets()[6].host_method);
  if (!method) return -1;
  const jint result = method(env, clazz, uid, gid, gids, runtime_flags, rlimits,
                             mount_external, se_info, nice_name, fds_to_close,
                             fds_to_ignore, instruction_set, app_data_dir);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return result;
}

jint app_fork_l_trampoline(JNIEnv* env, jclass clazz, jint uid, jint gid,
                           jintArray gids, jint runtime_flags,
                           jobjectArray rlimits, jint mount_external,
                           jstring se_info, jstring nice_name,
                           jintArray fds_to_close, jstring instruction_set,
                           jstring app_data_dir) {
  auto method = reinterpret_cast<AppForkL>(targets()[7].host_method);
  if (!method) return -1;
  const jint result =
      method(env, clazz, uid, gid, gids, runtime_flags, rlimits, mount_external,
             se_info, nice_name, fds_to_close, instruction_set, app_data_dir);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return result;
}

jint specialize_c_trampoline(
    JNIEnv* env, jclass clazz, jint uid, jint cgroup_uid, jint gid,
    jintArray gids, jint runtime_flags, jobjectArray rlimits,
    jint mount_external, jstring se_info, jstring nice_name,
    jboolean is_child_zygote, jstring instruction_set, jstring app_data_dir,
    jboolean is_top_app, jobjectArray pkg_data_info_list,
    jobjectArray whitelisted_data_info_list, jboolean mount_data_dirs,
    jboolean mount_storage_dirs, jboolean mount_sysprop_overrides) {
  auto method = reinterpret_cast<SpecializeC>(targets()[8].host_method);
  if (!method) return 0;
  method(env, clazz, uid, cgroup_uid, gid, gids, runtime_flags, rlimits,
         mount_external, se_info, nice_name, is_child_zygote, instruction_set,
         app_data_dir, is_top_app, pkg_data_info_list,
         whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs,
         mount_sysprop_overrides);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return 0;
}

jint specialize_u_trampoline(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jboolean is_child_zygote,
    jstring instruction_set, jstring app_data_dir, jboolean is_top_app,
    jobjectArray pkg_data_info_list, jobjectArray whitelisted_data_info_list,
    jboolean mount_data_dirs, jboolean mount_storage_dirs,
    jboolean mount_sysprop_overrides) {
  auto method = reinterpret_cast<SpecializeU>(targets()[9].host_method);
  if (!method) return 0;
  method(env, clazz, uid, gid, gids, runtime_flags, rlimits, mount_external,
         se_info, nice_name, is_child_zygote, instruction_set, app_data_dir,
         is_top_app, pkg_data_info_list, whitelisted_data_info_list,
         mount_data_dirs, mount_storage_dirs, mount_sysprop_overrides);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return 0;
}

jint specialize_r_trampoline(
    JNIEnv* env, jclass clazz, jint uid, jint gid, jintArray gids,
    jint runtime_flags, jobjectArray rlimits, jint mount_external,
    jstring se_info, jstring nice_name, jboolean is_child_zygote,
    jstring instruction_set, jstring app_data_dir, jboolean is_top_app,
    jobjectArray pkg_data_info_list, jobjectArray whitelisted_data_info_list,
    jboolean mount_data_dirs, jboolean mount_storage_dirs) {
  auto method = reinterpret_cast<SpecializeR>(targets()[10].host_method);
  if (!method) return 0;
  method(env, clazz, uid, gid, gids, runtime_flags, rlimits, mount_external,
         se_info, nice_name, is_child_zygote, instruction_set, app_data_dir,
         is_top_app, pkg_data_info_list, whitelisted_data_info_list,
         mount_data_dirs, mount_storage_dirs);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return 0;
}

jint specialize_q_trampoline(JNIEnv* env, jclass clazz, jint uid, jint gid,
                             jintArray gids, jint runtime_flags,
                             jobjectArray rlimits, jint mount_external,
                             jstring se_info, jstring nice_name,
                             jboolean is_child_zygote, jstring instruction_set,
                             jstring app_data_dir) {
  auto method = reinterpret_cast<SpecializeQ>(targets()[11].host_method);
  if (!method) return 0;
  method(env, clazz, uid, gid, gids, runtime_flags, rlimits, mount_external,
         se_info, nice_name, is_child_zygote, instruction_set, app_data_dir);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return 0;
}

jint specialize_q_alt_trampoline(JNIEnv* env, jclass clazz, jint uid, jint gid,
                                 jintArray gids, jint runtime_flags,
                                 jobjectArray rlimits, jint mount_external,
                                 jstring se_info, jstring nice_name,
                                 jboolean is_child_zygote,
                                 jstring instruction_set, jstring app_data_dir,
                                 jboolean is_top_app) {
  auto method = reinterpret_cast<SpecializeQAlt>(targets()[12].host_method);
  if (!method) return 0;
  method(env, clazz, uid, gid, gids, runtime_flags, rlimits, mount_external,
         se_info, nice_name, is_child_zygote, instruction_set, app_data_dir,
         is_top_app);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return 0;
}

jint server_fork_l_trampoline(JNIEnv* env, jclass clazz, jint uid, jint gid,
                              jintArray gids, jint runtime_flags,
                              jobjectArray rlimits,
                              jlong permitted_capabilities,
                              jlong effective_capabilities) {
  auto method = reinterpret_cast<ServerForkL>(targets()[13].host_method);
  if (!method) return -1;
  const jint result = method(env, clazz, uid, gid, gids, runtime_flags, rlimits,
                             permitted_capabilities, effective_capabilities);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return result;
}

jint server_fork_samsung_q_trampoline(JNIEnv* env, jclass clazz, jint uid,
                                      jint gid, jintArray gids,
                                      jint runtime_flags, jint extra1,
                                      jint extra2, jobjectArray rlimits,
                                      jlong permitted_capabilities,
                                      jlong effective_capabilities) {
  auto method = reinterpret_cast<ServerForkSamsungQ>(targets()[14].host_method);
  if (!method) return -1;
  const jint result =
      method(env, clazz, uid, gid, gids, runtime_flags, extra1, extra2, rlimits,
             permitted_capabilities, effective_capabilities);
  if (void* loader_handle = finishHostUnload()) return dlclose(loader_handle);
  return result;
}

NativeTarget* targets() {
  static NativeTarget values[] = {
      {reinterpret_cast<void*>(&app_fork_c_trampoline)},
      {reinterpret_cast<void*>(&app_fork_b_trampoline)},
      {reinterpret_cast<void*>(&app_fork_u_trampoline)},
      {reinterpret_cast<void*>(&app_fork_r_trampoline)},
      {reinterpret_cast<void*>(&app_fork_q_alt_trampoline)},
      {reinterpret_cast<void*>(&app_fork_p_trampoline)},
      {reinterpret_cast<void*>(&app_fork_o_trampoline)},
      {reinterpret_cast<void*>(&app_fork_l_trampoline)},
      {reinterpret_cast<void*>(&specialize_c_trampoline)},
      {reinterpret_cast<void*>(&specialize_u_trampoline)},
      {reinterpret_cast<void*>(&specialize_r_trampoline)},
      {reinterpret_cast<void*>(&specialize_q_trampoline)},
      {reinterpret_cast<void*>(&specialize_q_alt_trampoline)},
      {reinterpret_cast<void*>(&server_fork_l_trampoline)},
      {reinterpret_cast<void*>(&server_fork_samsung_q_trampoline)},
  };
  static_assert(sizeof(values) / sizeof(values[0]) ==
                ZNN_ZYGOTE_NATIVE_METHOD_COUNT);
  return values;
}

void* finishHostUnload() { return finishHostUnloadFromTrampoline(); }

}  // namespace

void* wrapNativeMethod(void*, uint32_t method_id, void* method) {
  if (method_id >= ZNN_ZYGOTE_NATIVE_METHOD_COUNT || !method) return nullptr;
  NativeTarget* values = targets();
  values[method_id].host_method = method;
  return values[method_id].trampoline;
}

void clearNativeMethodTrampolines() {
  NativeTarget* values = targets();
  for (size_t index = 0; index < ZNN_ZYGOTE_NATIVE_METHOD_COUNT; ++index) {
    values[index].host_method = nullptr;
  }
}

}  // namespace znn::zygisk
