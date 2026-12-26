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

#include <array>
#include <atomic>
#include <chrono>
#include <thread>

#include "hook/backend.h"

#ifndef FIXTURE_ID
#define FIXTURE_ID "fixture"
#endif

namespace {
using namespace znn::hook::backend;

std::atomic<unsigned> init_count{0};
std::atomic<unsigned> bind_count{0};
std::atomic<bool> init_success{true};
std::atomic<unsigned> init_delay_ms{0};
const HostServices* host = nullptr;
const auto kOversizedLicense = [] {
  std::array<char, 514> text{};
  text.fill('L');
  text.back() = 0;
  return text;
}();
PluginMetadata metadata;

bool initialize() {
  init_count.fetch_add(1);
  std::this_thread::sleep_for(std::chrono::milliseconds(init_delay_ms.load()));
  return host && init_success.load();
}

bool hook(void*, void*, void** original) {
  if (original) *original = reinterpret_cast<void*>(0x1234);
  return host && host->abi_version == kBackendAbiVersion;
}

const InlineBackendVtable backend = {
    kBackendAbiVersion, kCapNone, FIXTURE_ID, initialize, hook, nullptr,
};
}  // namespace

extern "C" void fixture_reset() {
  metadata = {
      kPluginMetadataAbiVersion,
      sizeof(PluginMetadata),
      9,
      "Independent contract fixture",
      FIXTURE_ID,
      "inline",
      ZNN_ANDROID_ABI,
      "https://example.com/fixture.git",
      nullptr,
      "Custom fixture license text",
  };
  init_count.store(0);
  bind_count.store(0);
  init_success.store(true);
  init_delay_ms.store(0);
  host = nullptr;
}

extern "C" void fixture_case(unsigned fault) {
  switch (fault) {
    case 1:
      metadata.abi_version++;
      break;
    case 2:
      metadata.struct_size = sizeof(PluginMetadata) - 1;
      break;
    case 3:
      metadata.version_code = 0;
      break;
    case 4:
      metadata.id = "unrelated";
      break;
    case 5:
      metadata.kind = "plt";
      break;
    case 6:
      metadata.android_abi = "not-an-abi";
      break;
    case 7:
      metadata.license = nullptr;
      break;
    case 8:
      metadata.license = "";
      break;
    case 9:
      metadata.license = "line\nbreak";
      break;
    case 10:
      metadata.repository = "http://example.com/fixture";
      break;
    case 11:
      metadata.update_url = "file:///update.zip";
      break;
    case 12:
      metadata.name = nullptr;
      break;
    case 13:
      metadata.id = nullptr;
      break;
    case 14:
      metadata.kind = nullptr;
      break;
    case 15:
      metadata.android_abi = nullptr;
      break;
    case 16:
      metadata.repository = nullptr;
      break;
    case 17:
      metadata.name = "";
      break;
    case 18:
      metadata.license = kOversizedLicense.data();
      break;
    default:
      break;
  }
}

extern "C" void fixture_initialization(bool succeeds, unsigned delay_ms) {
  init_success.store(succeeds);
  init_delay_ms.store(delay_ms);
}

extern "C" unsigned fixture_init_count() { return init_count.load(); }
extern "C" unsigned fixture_bind_count() { return bind_count.load(); }

#ifndef FIXTURE_NO_METADATA
extern "C" const znn::hook::backend::PluginMetadata* znn_plugin_query() {
  return &metadata;
}
#endif

#ifndef FIXTURE_NO_BACKEND
extern "C" const znn::hook::backend::InlineBackendVtable*
znn_inline_backend_query() {
  return &backend;
}
#endif

#ifndef FIXTURE_NO_BIND
extern "C" void znn_backend_bind_host(
    const znn::hook::backend::HostServices* services) {
  host = services;
  bind_count.fetch_add(1);
}
#endif
