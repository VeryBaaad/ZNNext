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

#pragma once

#include <sys/types.h>

#include <cstddef>
#include <cstdint>

namespace znn::hook::backend {

constexpr uint32_t kBackendAbiVersion = 4;
constexpr uint32_t kPluginMetadataAbiVersion = 1;

struct PluginMetadata {
  uint32_t abi_version;
  uint32_t struct_size;
  uint64_t version_code;
  const char* name;
  const char* id;
  const char* kind;
  const char* android_abi;
  const char* repository;
  const char* update_url;
  const char* license;
};

using PluginMetadataQueryFn = const PluginMetadata* (*)();
constexpr char kPluginMetadataQuerySymbol[] = "znn_plugin_query";

enum BackendCaps : uint32_t {
  kCapNone = 0,
  kCapSupportsUnhook = 1u << 0,
  kCapRequiresSingleThread = 1u << 1,
  kCapSupportsChaining = 1u << 2,
  kCapUnhookRequiresSingleThread = 1u << 3,
};

struct HostServices {
  uint32_t abi_version;
  bool (*make_code_pages_writable)(uintptr_t code_addr, size_t span,
                                   int orig_prot, bool keep_exec);
  bool (*apply_code_page_protection)(uintptr_t code_addr, size_t span,
                                     int orig_prot, bool is_unhook,
                                     bool release_writer);
  bool (*find_memory_protection)(uintptr_t addr, size_t len, int* out_prot,
                                 bool* out_exec, bool require_uniform);
  size_t (*query_executable_span)(uintptr_t addr, size_t max_len,
                                  int* out_prot);
  const void* (*current_caller_owner)();
  bool (*record_code_entry_bti)(uintptr_t code_addr);
  bool (*patch_got_slots)(const uintptr_t* slots, size_t count, void* value,
                          bool require_expected, void* expected_value,
                          bool allow_compat_exec, void** out_first_old);
  bool (*write_code_bytes)(uintptr_t code_addr, const void* data, size_t len,
                           int orig_prot, bool is_unhook);
  bool (*check_arm64_relocated_bti_safety)(uintptr_t code_addr,
                                           size_t patch_bytes);
};

struct PltTarget {
  const char* maps_path;
  const char* linker_path;
  dev_t dev;
  uint64_t inode;
  uintptr_t caller_base;
  uintptr_t base;
  uintptr_t load_bias;
  uintptr_t vma_start;
  uintptr_t vma_end;
  uint64_t file_offset;
  size_t file_size;
};

struct InlineBackendVtable {
  uint32_t abi_version;
  uint32_t caps;
  const char* name;
  bool (*init)();
  // original may be nullptr.
  bool (*hook)(void* target, void* replacement, void** original);
  bool (*unhook)(void* target);
};

struct PltBackendVtable {
  uint32_t abi_version;
  uint32_t caps;
  const char* name;
  bool (*init)();
  // replacement is never nullptr; original may be nullptr.
  bool (*hook)(const PltTarget* target, const char* symbol, void* replacement,
               void** original);
};

constexpr char kInlineBackendQuerySymbol[] = "znn_inline_backend_query";
constexpr char kPltBackendQuerySymbol[] = "znn_plt_backend_query";
constexpr char kBackendBindHostSymbol[] = "znn_backend_bind_host";

using InlineBackendQueryFn = const InlineBackendVtable* (*)();
using PltBackendQueryFn = const PltBackendVtable* (*)();
using BackendBindHostFn = void (*)(const HostServices* host);

}  // namespace znn::hook::backend
