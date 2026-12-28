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
#include <sys/types.h>

#include "znn_zygisk_bridge.h"
#include "zygisk.hpp"

namespace znn::zygisk {

constexpr long kMinApiVersion = 1;
constexpr long kMaxApiVersion = ZYGISK_API_VERSION;

// The public header expresses these as references. References and pointers
// have identical storage at the ABI level, so the host uses pointers.
struct AppArgsV1 {
  jint* uid;
  jint* gid;
  jintArray* gids;
  jint* runtime_flags;
  jint* mount_external;
  jstring* se_info;
  jstring* nice_name;
  jstring* instruction_set;
  jstring* app_data_dir;

  jboolean* is_child_zygote;
  jboolean* is_top_app;
  jobjectArray* pkg_data_info_list;
  jobjectArray* whitelisted_data_info_list;
  jboolean* mount_data_dirs;
  jboolean* mount_storage_dirs;
};

struct AppArgsV3 {
  jint* uid;
  jint* gid;
  jintArray* gids;
  jint* runtime_flags;
  jobjectArray* rlimits;
  jint* mount_external;
  jstring* se_info;
  jstring* nice_name;
  jstring* instruction_set;
  jstring* app_data_dir;

  jintArray* fds_to_ignore;
  jboolean* is_child_zygote;
  jboolean* is_top_app;
  jobjectArray* pkg_data_info_list;
  jobjectArray* whitelisted_data_info_list;
  jboolean* mount_data_dirs;
  jboolean* mount_storage_dirs;
};

struct AppArgsV5 : AppArgsV3 {
  jboolean* mount_sysprop_overrides;
};

struct ServerArgs {
  jint* uid;
  jint* gid;
  jintArray* gids;
  jint* runtime_flags;
  jlong* permitted_capabilities;
  jlong* effective_capabilities;
};

struct ModuleAbi {
  long api_version;
  void* impl;
  void (*preAppSpecialize)(void*, void*);
  void (*postAppSpecialize)(void*, const void*);
  void (*preServerSpecialize)(void*, void*);
  void (*postServerSpecialize)(void*, const void*);
};

struct ApiTableBase;
struct ApiTableV1;
struct ApiTableV2;
struct ApiTableV4;
union ApiTable;

using RegisterModuleFn = bool (*)(ApiTable*, ModuleAbi*);
using HookJniFn = void (*)(JNIEnv*, const char*, JNINativeMethod*, int);
using PltRegisterRegexFn = void (*)(const char*, const char*, void*, void**);
using PltRegisterInodeFn = void (*)(dev_t, ino_t, const char*, void*, void**);
using PltExcludeFn = void (*)(const char*, const char*);
using PltCommitFn = bool (*)();
using ConnectCompanionFn = int (*)(void*);
using SetOptionFn = void (*)(void*, ::zygisk::Option);
using GetModuleDirFn = int (*)(void*);
using GetFlagsFn = uint32_t (*)(void*);
using ExemptFdFn = bool (*)(int);

struct ApiTableBase {
  void* impl;
  RegisterModuleFn registerModule;
};

struct ApiTableV1 : ApiTableBase {
  HookJniFn hookJniNativeMethods;
  PltRegisterRegexFn pltHookRegister;
  PltExcludeFn pltHookExclude;
  PltCommitFn pltHookCommit;
  ConnectCompanionFn connectCompanion;
  SetOptionFn setOption;
};

struct ApiTableV2 : ApiTableV1 {
  GetModuleDirFn getModuleDir;
  GetFlagsFn getFlags;
};

struct ApiTableV4 : ApiTableBase {
  HookJniFn hookJniNativeMethods;
  PltRegisterInodeFn pltHookRegister;
  ExemptFdFn exemptFd;
  PltCommitFn pltHookCommit;
  ConnectCompanionFn connectCompanion;
  SetOptionFn setOption;
  GetModuleDirFn getModuleDir;
  GetFlagsFn getFlags;
};

union ApiTable {
  ApiTableBase base;
  ApiTableV1 v1;
  ApiTableV2 v2;
  ApiTableV4 v4;
};

using EntryFn = void (*)(ApiTable*, JNIEnv*);

using HostDeps = ZnnZygiskDeps;

void init(const HostDeps* deps);

}  // namespace znn::zygisk
