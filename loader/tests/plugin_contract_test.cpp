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
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <thread>
#include <vector>

#include "hook/engine.h"
#include "hook/plugin_loader.h"

namespace {
using namespace znn::hook;

void require(bool condition, const char* message) {
  if (!condition) throw std::runtime_error(message);
}

struct InlineTraits {
  using Engine = std::string;
  using Vtable = backend::InlineBackendVtable;
  using QueryFn = backend::InlineBackendQueryFn;
  static Engine disabled() { return "disable"; }
  static bool isSupported(const Engine& engine) {
    return validEngineName(engine);
  }
  static const char* engineName(const Engine& engine) { return engine.c_str(); }
  static const char* kindName() { return "inline"; }
  static const char* kindLabel() { return "inline"; }
  static const char* sonamePrefix() { return "libinline_"; }
  static const char* querySymbol() {
    return backend::kInlineBackendQuerySymbol;
  }
};

using Slot = detail::BackendSlot<InlineTraits>;

class Fixture {
 public:
  explicit Fixture(const char* path)
      : path_(path), handle_(dlopen(path, RTLD_NOW | RTLD_LOCAL)) {
    require(handle_, "cannot open fixture");
    reset = symbol<void (*)()>("fixture_reset");
    fault = symbol<void (*)(unsigned)>("fixture_case");
    initialization = symbol<void (*)(bool, unsigned)>("fixture_initialization");
    initCount = symbol<unsigned (*)()>("fixture_init_count");
    bindCount = symbol<unsigned (*)()>("fixture_bind_count");
    reset();
  }
  ~Fixture() { dlclose(handle_); }
  Fixture(const Fixture&) = delete;
  Fixture& operator=(const Fixture&) = delete;
  void* handle() const { return handle_; }
  int descriptor() const {
    const int fd = open(path_, O_RDONLY | O_CLOEXEC);
    require(fd >= 0, "cannot open fixture descriptor");
    return fd;
  }
  void (*reset)();
  void (*fault)(unsigned);
  void (*initialization)(bool, unsigned);
  unsigned (*initCount)();
  unsigned (*bindCount)();

 private:
  template <class Function>
  Function symbol(const char* name) {
    auto function = reinterpret_cast<Function>(dlsym(handle_, name));
    require(function, "fixture is missing a test control symbol");
    return function;
  }
  const char* path_;
  void* handle_;
};

void metadataContract(Fixture& fixture) {
  require(
      detail::pluginMetadataValid<InlineTraits>(fixture.handle(), "fixture"),
      "valid exported metadata was rejected");
  require(!detail::pluginMetadataValid<InlineTraits>(fixture.handle(), "other"),
          "metadata accepted an unrelated requested engine");
  for (unsigned fault = 1; fault <= 18; ++fault) {
    fixture.reset();
    fixture.fault(fault);
    require(
        !detail::pluginMetadataValid<InlineTraits>(fixture.handle(), "fixture"),
        "invalid exported metadata was accepted");
  }
  fixture.reset();
}

void descriptorLoading(Fixture& fixture) {
  int fd = fixture.descriptor();
  const int original_fd = fd;
  auto staged = detail::adoptStagedFd(&fd);
  require(fd == -1 && staged.fd >= 0,
          "descriptor ownership was not transferred");
  if (original_fd != staged.fd)
    require(fcntl(original_fd, F_GETFD) < 0, "original descriptor leaked");
  const int staged_fd = staged.fd;
  auto loaded = detail::openPlugin<InlineTraits>("fixture", &staged);
  require(loaded.dl_handle && loaded.vtable,
          "valid descriptor-backed plugin did not load");
  require(staged.fd == -1 && fcntl(staged_fd, F_GETFD) < 0,
          "loaded descriptor leaked");
  require(fixture.bindCount() == 1,
          "host services were not bound exactly once");
  require(loaded.vtable->init(), "valid plugin initialization failed");
  void* original = nullptr;
  require(loaded.vtable->hook(nullptr, nullptr, &original) &&
              original == reinterpret_cast<void*>(0x1234),
          "loaded backend vtable was not callable");
  dlclose(loaded.dl_handle);

  fixture.reset();
  fixture.fault(4);
  fd = fixture.descriptor();
  staged = detail::adoptStagedFd(&fd);
  loaded = detail::openPlugin<InlineTraits>("fixture", &staged);
  require(!loaded.dl_handle && !loaded.vtable && staged.fd == -1,
          "invalid metadata reached backend initialization");
  require(fixture.bindCount() == 0 && fixture.initCount() == 0,
          "rejected metadata executed backend callbacks");
  fixture.reset();
}

void missingExports(Fixture& fixture, bool missing_metadata) {
  require(detail::pluginMetadataValid<InlineTraits>(
              fixture.handle(), "fixture") != missing_metadata,
          "metadata query presence was ignored");
  int fd = fixture.descriptor();
  auto staged = detail::adoptStagedFd(&fd);
  auto loaded = detail::openPlugin<InlineTraits>("fixture", &staged);
  require(!loaded.dl_handle && !loaded.vtable && staged.fd == -1,
          "plugin missing an exported contract symbol was accepted");
}

void fallbackInitialization(Fixture& primary, Fixture& fallback) {
  primary.reset();
  fallback.reset();
  primary.initialization(false, 0);
  Slot slot;
  slot.configure("fixture", primary.descriptor(), "fallback",
                 fallback.descriptor());
  bool acquiring = false;
  const auto* active = slot.acquire(acquiring);
  require(active && std::string(active->name) == "fallback",
          "failed primary did not choose the fallback");
  require(primary.initCount() == 1 && fallback.initCount() == 1,
          "fallback initialization did not attempt each backend exactly once");
  require(slot.activeVtable() == active && slot.acquire(acquiring) == active,
          "chosen fallback was not cached");
}

void concurrentInitialization(Fixture& fixture) {
  fixture.reset();
  fixture.initialization(true, 20);
  Slot slot;
  slot.configure("fixture", fixture.descriptor(), "disable", -1);
  constexpr size_t count = 16;
  std::array<const backend::InlineBackendVtable*, count> results{};
  std::atomic<bool> begin{false};
  std::vector<std::thread> threads;
  for (size_t index = 0; index < count; ++index) {
    threads.emplace_back([&, index] {
      while (!begin.load(std::memory_order_acquire)) std::this_thread::yield();
      bool acquiring = false;
      results[index] = slot.acquire(acquiring);
    });
  }
  begin.store(true, std::memory_order_release);
  for (auto& thread : threads) thread.join();
  require(results.front(), "concurrent backend acquisition failed");
  for (const auto* result : results)
    require(result == results.front(),
            "concurrent callers observed different backends");
  require(fixture.initCount() == 1 && fixture.bindCount() == 1,
          "concurrent acquisition initialized the backend more than once");
}

bool codeWritable(uintptr_t, size_t, int, bool) { return true; }
bool codeProtection(uintptr_t, size_t, int, bool, bool) { return true; }
bool memoryProtection(uintptr_t, size_t, int*, bool*, bool) { return true; }
size_t executableSpan(uintptr_t, size_t, int*) { return 0; }
const void* owner() { return nullptr; }
bool entryBti(uintptr_t) { return true; }
bool gotSlots(const uintptr_t*, size_t, void*, bool, void*, bool, void**) {
  return true;
}
bool codeBytes(uintptr_t, const void*, size_t, int, bool) { return true; }
bool relocatedBti(uintptr_t, size_t) { return true; }
}  // namespace

extern "C" int __android_log_print(int, const char*, const char*, ...) {
  return 0;
}

namespace znn {
bool clearElfNodeleteFlag(int) { return true; }

void* dlopenFd(int fd, const char*, int flags) {
  std::array<char, 4096> path{};
  const std::string descriptor = "/proc/self/fd/" + std::to_string(fd);
  const ssize_t length =
      readlink(descriptor.c_str(), path.data(), path.size() - 1);
  return length > 0 ? dlopen(path.data(), flags) : nullptr;
}
}  // namespace znn

namespace znn::process {
const hook::backend::HostServices* hostServices() {
  static const hook::backend::HostServices services = {
      hook::backend::kBackendAbiVersion,
      codeWritable,
      codeProtection,
      memoryProtection,
      executableSpan,
      owner,
      entryBti,
      gotSlots,
      codeBytes,
      relocatedBti,
  };
  return &services;
}
}  // namespace znn::process

namespace znn::hook::plugin_atfork {
ArmResult arm(void*) { return {}; }
void disarm(uintptr_t) {}
}  // namespace znn::hook::plugin_atfork

int main(int argc, char** argv) {
  try {
    require(argc == 6,
            "usage: plugin_contract_test <valid.so> <fallback.so> "
            "<no-metadata.so> <no-backend.so> <no-bind.so>");
    Fixture valid(argv[1]);
    Fixture fallback(argv[2]);
    Fixture no_metadata(argv[3]);
    Fixture no_backend(argv[4]);
    Fixture no_bind(argv[5]);
    require(validEngineName("custom42") && !validEngineName("../bad") &&
                !validEngineName(std::string(49, 'a')),
            "dynamic engine name validation is inconsistent");
    metadataContract(valid);
    descriptorLoading(valid);
    missingExports(no_metadata, true);
    missingExports(no_backend, false);
    missingExports(no_bind, false);
    fallbackInitialization(valid, fallback);
    concurrentInitialization(valid);
    std::puts("plugin contract tests passed");
    return 0;
  } catch (const std::exception& error) {
    std::fprintf(stderr, "plugin contract test failed: %s\n", error.what());
    return 1;
  }
}
