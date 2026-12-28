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

#include "hook/plugin_atfork.h"

#include <dlfcn.h>
#include <link.h>

#include <mutex>
#include <unordered_map>

#include "hook/plt_elf_scan.h"
#include "log.h"
#include "process/self.h"

extern "C" void __cxa_finalize(void* dso);

namespace znn::hook::plugin_atfork {
namespace {

struct Cookie {
  uint64_t tag = 0;
};

struct ImageLocation {
  uintptr_t header = 0;
  uintptr_t load_bias = 0;
};

std::mutex& cookieMutex() {
  static auto* mutex = new std::mutex();
  return *mutex;
}

std::unordered_map<uintptr_t, Cookie*>& cookies() {
  static auto* map = new std::unordered_map<uintptr_t, Cookie*>();
  return *map;
}

int findImage(struct dl_phdr_info* info, size_t, void* data) {
  auto* context = static_cast<std::pair<void*, ImageLocation*>*>(data);
  ImageLocation* location = context->second;
  const uintptr_t reference = reinterpret_cast<uintptr_t>(context->first);
  uintptr_t first_load = 0;
  bool have_first = false;
  for (int i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & phdr = info->dlpi_phdr[i];
    if (phdr.p_type != PT_LOAD) continue;
    if (!have_first) {
      first_load = static_cast<uintptr_t>(phdr.p_vaddr);
      have_first = true;
    }
    const uintptr_t start = static_cast<uintptr_t>(info->dlpi_addr) +
                            static_cast<uintptr_t>(phdr.p_vaddr);
    uintptr_t end = 0;
    if (__builtin_add_overflow(start, static_cast<uintptr_t>(phdr.p_memsz),
                               &end)) {
      continue;
    }
    if (reference >= start && reference < end) {
      location->load_bias = static_cast<uintptr_t>(info->dlpi_addr);
      location->header = static_cast<uintptr_t>(info->dlpi_addr) + first_load;
      return 1;
    }
  }
  return 0;
}

ImageLocation locateImage(void* reference) {
  ImageLocation location{};
  std::pair<void*, ImageLocation*> context{reference, &location};
  (void)dl_iterate_phdr(findImage, &context);
  return location;
}

int interceptPthreadAtfork(void (*prepare)(void), void (*parent)(void),
                           void (*child)(void)) {
  Dl_info info{};
  const void* caller = __builtin_return_address(0);
  Cookie* cookie = nullptr;
  if (dladdr(caller, &info) != 0 && info.dli_fbase) {
    const uintptr_t base = reinterpret_cast<uintptr_t>(info.dli_fbase);
    std::lock_guard<std::mutex> lock(cookieMutex());
    auto it = cookies().find(base);
    if (it != cookies().end()) cookie = it->second;
  }
  if (!cookie) {
    LOGW("plugin atfork: ignoring an unowned pthread_atfork registration");
    return -1;
  }
  using RegisterAtforkFn =
      int (*)(void (*)(void), void (*)(void), void (*)(void), void*);
  static const RegisterAtforkFn register_atfork =
      reinterpret_cast<RegisterAtforkFn>(
          dlsym(RTLD_DEFAULT, "__register_atfork"));
  if (!register_atfork) {
    LOGW("plugin atfork: __register_atfork is unavailable");
    return -1;
  }
  return register_atfork(prepare, parent, child, cookie);
}

}  // namespace

ArmResult arm(void* image_reference) {
  ArmResult result{};
  if (!image_reference) {
    result.unload_safe = false;
    return result;
  }
  const ImageLocation location = locateImage(image_reference);
  result.base = location.load_bias;
  if (!location.load_bias || !location.header) {
    result.unload_safe = false;
    return result;
  }

  const elfscan::ImageScanResult scan = elfscan::inspectSymbolSlots(
      location.header, location.load_bias, "pthread_atfork");
  if (!scan.valid_elf) {
    LOGW("plugin atfork: cannot inspect image at %p",
         reinterpret_cast<void*>(location.header));
    result.unload_safe = false;
    return result;
  }
  if (scan.slots.empty()) {
    return result;
  }

  auto* cookie = new Cookie();
  {
    std::lock_guard<std::mutex> lock(cookieMutex());
    auto& map = cookies();
    if (map.find(location.load_bias) != map.end()) {
      delete cookie;
      result.unload_safe = false;
      return result;
    }
    map.emplace(location.load_bias, cookie);
  }

  if (!process::patchGotSlots(scan.slots.data(), scan.slots.size(),
                              reinterpret_cast<void*>(&interceptPthreadAtfork),
                              false, nullptr, true, nullptr)) {
    std::lock_guard<std::mutex> lock(cookieMutex());
    cookies().erase(location.load_bias);
    delete cookie;
    result.unload_safe = false;
    return result;
  }

  result.armed = true;
  return result;
}

void disarm(uintptr_t base) {
  if (!base) return;
  Cookie* cookie = nullptr;
  {
    std::lock_guard<std::mutex> lock(cookieMutex());
    auto& map = cookies();
    auto it = map.find(base);
    if (it == map.end()) return;
    cookie = it->second;
    map.erase(it);
  }
  __cxa_finalize(cookie);
  delete cookie;
}

}  // namespace znn::hook::plugin_atfork
