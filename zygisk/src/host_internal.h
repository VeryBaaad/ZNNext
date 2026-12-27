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

#include <jni.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <vector>

#include "api_abi.hpp"

namespace znn::zygisk {

constexpr size_t kMaxModules = 64;

struct RuntimeCallbacks {
  const char* (*getMethodShorty)(JNIEnv*, jmethodID);
  uint32_t (*getNativeMethodCount)(JNIEnv*, jclass);
  uint32_t (*getNativeMethods)(JNIEnv*, jclass, JNINativeMethod*, uint32_t);
};

struct ModuleRecord {
  uint32_t index = 0;
  long api_version = 0;
  void* impl = nullptr;
  ModuleAbi abi{};
  ApiTable table{};
  bool valid = false;
  bool unload = false;
  bool force_unmount = false;
};

struct CompanionFd {
  int fd = -1;
  dev_t device = 0;
  ino_t inode = 0;
  mode_t mode = 0;
  uint32_t module_index = 0;
};

struct HostState {
  HostDeps deps{};
  ModuleRecord modules[kMaxModules]{};
  size_t module_count = 0;
  bool modules_loaded = false;
  bool skip_zygisk_modules = false;
  bool hide_zygisk_mounts = false;
  bool hooks_installed = false;
  bool specialization_complete = false;
  bool bootstrap_cleanup_done = false;
  bool plt_hooks_requested = false;
  uint32_t state_flags = 0;
  int exempt_fds[256]{};
  size_t exempt_count = 0;
  std::vector<CompanionFd> companion_fds;
};

void clear_exempt_fds();
void record_companion_fd(int fd, uint32_t module_index);
void close_leaked_companion_fds();

HostState& state();

void init(const HostDeps* deps);
void ensure_modules_loaded(JNIEnv* env);
void dispatch_pre_app(JNIEnv* env, AppArgsV5* args,
                      bool fd_exemption_available);
void dispatch_post_app(JNIEnv* env, const AppArgsV5* args);
void dispatch_pre_server(JNIEnv* env, ServerArgs* args);
void dispatch_post_server(JNIEnv* env, const ServerArgs* args);
void install_create_vm_hook();
const RuntimeCallbacks* runtime_callbacks();

bool fill_api_table(ModuleRecord* record, ApiTable* table, ModuleAbi* abi);
bool register_module(ApiTable* table, ModuleAbi* abi);
bool patchJniRegisterNatives(void* slot, void* replacement, void** original);

struct AppFrame {
  jint uid = 0;
  jint gid = 0;
  jintArray gids = nullptr;
  jint runtime_flags = 0;
  jobjectArray rlimits = nullptr;
  jint mount_external = 0;
  jstring se_info = nullptr;
  jstring nice_name = nullptr;
  jstring instruction_set = nullptr;
  jstring app_data_dir = nullptr;
  jintArray fds_to_ignore = nullptr;
  jboolean is_child_zygote = 0;
  jboolean is_top_app = 0;
  jobjectArray pkg_data_info_list = nullptr;
  jobjectArray whitelisted_data_info_list = nullptr;
  jboolean mount_data_dirs = 0;
  jboolean mount_storage_dirs = 0;
  jboolean mount_sysprop_overrides = 0;

  bool has_rlimits = true;
  bool has_fds_to_ignore = false;
  bool has_is_child_zygote = false;
  bool has_is_top_app = false;
  bool has_pkg_data_info_list = false;
  bool has_whitelisted_data_info_list = false;
  bool has_mount_data_dirs = false;
  bool has_mount_storage_dirs = false;
  bool has_mount_sysprop_overrides = false;

  AppArgsV5 make_v5();
  AppArgsV1 make_v1(const AppArgsV5& args);
};

struct ServerFrame {
  jint uid = 0;
  jint gid = 0;
  jintArray gids = nullptr;
  jint runtime_flags = 0;
  jlong permitted_capabilities = 0;
  jlong effective_capabilities = 0;

  ServerArgs make();
};

extern thread_local JNIEnv* t_env;
extern thread_local AppArgsV5* t_pre_app_args;
extern thread_local bool t_fd_exemption_available;

// JNI native-method bookkeeping.
void install_jni_hooks(JNIEnv* env);
void native_registry_hook(JNIEnv* env, const char* class_name,
                          JNINativeMethod* methods, int count);
bool restore_jni_bootstrap_hooks(JNIEnv* env);

}  // namespace znn::zygisk
