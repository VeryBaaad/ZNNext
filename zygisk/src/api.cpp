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

#include "host_internal.h"

namespace znn::zygisk {
namespace {

ModuleRecord* record_from(void* impl) {
  return static_cast<ModuleRecord*>(impl);
}

void hook_jni(JNIEnv* env, const char* class_name, JNINativeMethod* methods,
              int count) {
  native_registry_hook(env, class_name, methods, count);
}

void plt_register_regex(const char* regex, const char* symbol,
                        void* replacement, void** original) {
  HostState& host = state();
  if (host.specialization_complete) return;
  if (host.deps.plt_register_regex) {
    if (host.deps.plt_register_regex(host.deps.context, regex, symbol,
                                     replacement, original)) {
      host.plt_hooks_requested = true;
    }
  }
}

void plt_register_inode(dev_t dev, ino_t inode, const char* symbol,
                        void* replacement, void** original) {
  HostState& host = state();
  if (host.specialization_complete) return;
  if (host.deps.plt_register_inode) {
    if (host.deps.plt_register_inode(host.deps.context, dev, inode, symbol,
                                     replacement, original)) {
      host.plt_hooks_requested = true;
    }
  }
}

void plt_exclude(const char* regex, const char* symbol) {
  HostState& host = state();
  if (host.specialization_complete) return;
  if (host.deps.plt_exclude) {
    host.deps.plt_exclude(host.deps.context, regex, symbol);
  }
}

bool plt_commit() {
  HostState& host = state();
  if (host.specialization_complete) return false;
  return host.deps.plt_commit && host.deps.plt_commit(host.deps.context);
}

int connect_companion(void* impl) {
  auto* record = record_from(impl);
  HostState& host = state();
  if (host.specialization_complete) return -1;
  if (!record || !host.deps.connect_companion) return -1;
  const int fd = host.deps.connect_companion(host.deps.context, record->index);
  return track_module_fd(fd, record->index);
}

int get_module_dir(void* impl) {
  auto* record = record_from(impl);
  HostState& host = state();
  if (host.specialization_complete) return -1;
  if (!record || !host.deps.get_module_dir) return -1;
  const int fd = host.deps.get_module_dir(host.deps.context, record->index);
  return track_module_fd(fd, record->index);
}

void set_option(void* impl, ::zygisk::Option option) {
  auto* record = record_from(impl);
  if (!record || state().specialization_complete) return;
  if (option == ::zygisk::FORCE_DENYLIST_UNMOUNT) {
    if (t_pre_app_args) record->force_unmount = true;
  } else if (option == ::zygisk::DLCLOSE_MODULE_LIBRARY) {
    record->unload = true;
  }
}

uint32_t get_flags(void*) { return state().state_flags; }

bool exempt_fd(int fd) {
  if (state().specialization_complete) return true;
  if (!t_pre_app_args) return true;
  if (fd < 0 || (t_fd_exemption_available && !t_pre_app_args->fds_to_ignore))
    return false;
  HostState& host = state();
  for (size_t i = 0; i < host.exempt_count; ++i) {
    if (host.exempt_fds[i] == fd) return true;
  }
  if (host.exempt_count >= sizeof(host.exempt_fds) / sizeof(host.exempt_fds[0]))
    return false;
  host.exempt_fds[host.exempt_count++] = fd;
  return true;
}

}  // namespace

bool fill_api_table(ModuleRecord* record, ApiTable* table, ModuleAbi* abi) {
  if (!record || !table || !abi) return false;
  if (abi->api_version < kMinApiVersion || abi->api_version > kMaxApiVersion ||
      !abi->impl || !abi->preAppSpecialize || !abi->postAppSpecialize ||
      !abi->preServerSpecialize || !abi->postServerSpecialize) {
    return false;
  }
  record->api_version = abi->api_version;
  record->impl = abi->impl;
  record->abi = *abi;

  if (abi->api_version <= 3) {
    table->v1.hookJniNativeMethods = &hook_jni;
    table->v1.pltHookRegister = &plt_register_regex;
    table->v1.pltHookExclude = &plt_exclude;
    table->v1.pltHookCommit = &plt_commit;
    table->v1.connectCompanion = &connect_companion;
    table->v1.setOption = &set_option;
    if (abi->api_version >= 2) {
      table->v2.getModuleDir = &get_module_dir;
      table->v2.getFlags = &get_flags;
    }
  } else {
    table->v4.hookJniNativeMethods = &hook_jni;
    table->v4.pltHookRegister = &plt_register_inode;
    table->v4.exemptFd = &exempt_fd;
    table->v4.pltHookCommit = &plt_commit;
    table->v4.connectCompanion = &connect_companion;
    table->v4.setOption = &set_option;
    table->v4.getModuleDir = &get_module_dir;
    table->v4.getFlags = &get_flags;
  }
  return true;
}

bool register_module(ApiTable* table, ModuleAbi* abi) {
  if (!table || !abi) return false;
  auto* record = record_from(table->base.impl);
  if (!record || record->valid) return false;
  if (!fill_api_table(record, table, abi)) {
    __android_log_print(ANDROID_LOG_WARN, "ZNNextZygisk",
                        "rejected a Zygisk module with API version %ld",
                        abi->api_version);
    return false;
  }
  record->valid = true;
  return true;
}

}  // namespace znn::zygisk
