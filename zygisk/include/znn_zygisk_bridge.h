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
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZNN_ZYGOTE_NATIVE_METHOD_COUNT 15

struct ZnnZygiskDeps {
  void* context;
  void (*load_modules)(void*, JNIEnv*);
  void (*unload_module)(void*, uint32_t);
  int (*connect_companion)(void*, uint32_t);
  int (*get_module_dir)(void*, uint32_t);
  bool (*plt_register_inode)(void*, dev_t, ino_t, const char*, void*, void**);
  bool (*plt_register_regex)(void*, const char*, const char*, void*, void**);
  void (*plt_exclude)(void*, const char*, const char*);
  bool (*plt_commit)(void*);
  bool (*inline_hook)(void*, void*, void**);
  bool (*inline_unhook)(void*);
  void (*clean_process_code)(void*);
  uint32_t (*process_flags)(void*, uint32_t);
  void (*release_process_flags)(void*);
  bool (*hide_denied_mounts)(void*);
  void (*release_engines)(void*);
  bool (*plt_restore)(void*, void*);
  void (*request_unload)(void*);
  void* (*native_method_trampoline)(void*, uint32_t, void*);
};

void znn_zygisk_init(const struct ZnnZygiskDeps* deps);
bool znn_zygisk_module_loaded(void* entry, uint32_t index, JNIEnv* env);

#ifdef __cplusplus
}
#endif
