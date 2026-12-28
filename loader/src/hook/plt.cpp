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

#include "hook/plt.h"

#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "hook/backend.h"
#include "hook/engine.h"
#include "hook/plt_elf_scan.h"
#include "log.h"
#include "process/self.h"

namespace znn::hook {
namespace {

const process::MapEntry* findMapping(const std::vector<process::MapEntry>& maps,
                                     uintptr_t base) {
  for (const auto& m : maps) {
    if (base >= m.start && base < m.end) return &m;
  }
  return nullptr;
}

class DlopenPin {
 public:
  explicit DlopenPin(const std::string& path) {
    if (!path.empty()) {
      (void)dlerror();
      handle_ = dlopen(path.c_str(), RTLD_NOW | RTLD_NOLOAD);
      if (!handle_) (void)dlerror();
    }
  }
  ~DlopenPin() {
    if (handle_) dlclose(handle_);
  }
  bool valid() const { return handle_ != nullptr; }

 private:
  void* handle_ = nullptr;
};

struct ElfTarget {
  uintptr_t header = 0;
  uintptr_t load_bias = 0;
  uintptr_t vma_start = 0;
  uintptr_t vma_end = 0;
  std::string name;
  std::vector<ElfW(Phdr)> phdrs;
  const process::MapEntry* mapping = nullptr;
};

struct ElfTargetContext {
  uintptr_t reference;
  ElfTarget* target;
  bool found;
};

int findElfTarget(struct dl_phdr_info* info, size_t, void* data) {
  auto* context = static_cast<ElfTargetContext*>(data);
  if (!info->dlpi_phdr) return 0;

  const long raw_ps = sysconf(_SC_PAGESIZE);
  const uintptr_t page_mask = (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
                                  ? (static_cast<uintptr_t>(raw_ps) - 1)
                                  : static_cast<uintptr_t>(4095);

  for (int i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & phdr = info->dlpi_phdr[i];
    if (phdr.p_type != PT_LOAD) continue;
    const uintptr_t start = static_cast<uintptr_t>(info->dlpi_addr) +
                            static_cast<uintptr_t>(phdr.p_vaddr);
    uintptr_t end = 0;
    if (__builtin_add_overflow(start, static_cast<uintptr_t>(phdr.p_memsz),
                               &end)) {
      continue;
    }
    const uintptr_t aligned_ref_start = start & ~page_mask;
    uintptr_t padded_ref_end = end;
    if (!__builtin_add_overflow(end, page_mask, &padded_ref_end)) {
      padded_ref_end &= ~page_mask;
    }
    if (context->reference < aligned_ref_start ||
        context->reference >= padded_ref_end) {
      continue;
    }

    context->target->load_bias = static_cast<uintptr_t>(info->dlpi_addr);
    context->target->phdrs.assign(info->dlpi_phdr,
                                  info->dlpi_phdr + info->dlpi_phnum);
    if (info->dlpi_name) context->target->name = info->dlpi_name;

    uintptr_t first_vaddr = 0;
    uintptr_t min_vma = UINTPTR_MAX;
    uintptr_t max_vma = 0;
    bool have_first = false;
    for (int j = 0; j < info->dlpi_phnum; ++j) {
      const ElfW(Phdr) & load = info->dlpi_phdr[j];
      if (load.p_type != PT_LOAD) continue;
      if (!have_first) {
        first_vaddr = static_cast<uintptr_t>(load.p_vaddr);
        have_first = true;
      }
      const uintptr_t seg_start = static_cast<uintptr_t>(info->dlpi_addr) +
                                  static_cast<uintptr_t>(load.p_vaddr);
      uintptr_t seg_end = 0;
      if (!__builtin_add_overflow(
              seg_start, static_cast<uintptr_t>(load.p_memsz), &seg_end)) {
        const uintptr_t aligned_start = seg_start & ~page_mask;
        uintptr_t padded_end = seg_end;
        if (!__builtin_add_overflow(seg_end, page_mask, &padded_end)) {
          padded_end &= ~page_mask;
        }
        if (aligned_start < min_vma) min_vma = aligned_start;
        if (padded_end > max_vma) max_vma = padded_end;
      }
      if (load.p_offset == 0 && context->target->header == 0) {
        context->target->header = static_cast<uintptr_t>(info->dlpi_addr) +
                                  static_cast<uintptr_t>(load.p_vaddr);
      }
    }
    if (context->target->header == 0 && have_first) {
      context->target->header =
          static_cast<uintptr_t>(info->dlpi_addr) + first_vaddr;
    }
    if (min_vma < max_vma) {
      context->target->vma_start = min_vma;
      context->target->vma_end = max_vma;
    }
    context->found = context->target->header != 0;
    return 1;
  }
  return 0;
}

bool resolveElfTarget(const std::vector<process::MapEntry>& maps,
                      const process::MapEntry& hit, uintptr_t caller_ref,
                      ElfTarget* target) {
  ElfTargetContext context{caller_ref, target, false};
  dl_iterate_phdr(findElfTarget, &context);
  if (!context.found && caller_ref != hit.start) {
    *target = ElfTarget{};
    context = ElfTargetContext{hit.start, target, false};
    dl_iterate_phdr(findElfTarget, &context);
  }
  if (!context.found || !target->header) return false;

  for (const auto& m : maps) {
    if (target->header < m.start || target->header >= m.end) continue;
    target->mapping = &m;
    break;
  }
  return target->mapping != nullptr;
}

struct NameCountContext {
  const char* name;
  size_t count;
};

int countImagesByName(struct dl_phdr_info* info, size_t, void* data) {
  auto* ctx = static_cast<NameCountContext*>(data);
  if (!info->dlpi_name || !info->dlpi_name[0]) return 0;
  if (strcmp(info->dlpi_name, ctx->name) == 0) {
    ++ctx->count;
    return 0;
  }
  const char* slash_info = strrchr(info->dlpi_name, '/');
  const char* slash_name = strrchr(ctx->name, '/');
  const char* base_info = slash_info ? slash_info + 1 : info->dlpi_name;
  const char* base_name = slash_name ? slash_name + 1 : ctx->name;
  if (strcmp(base_info, base_name) == 0) ++ctx->count;
  return 0;
}

bool canSafelyPinByName(const ElfTarget& elf, const std::string& pin_path) {
  if (pin_path.empty() || pin_path[0] != '/') return false;
  if (pin_path.rfind("/memfd:", 0) == 0 ||
      pin_path.rfind("/data/adb/", 0) == 0 ||
      (pin_path.size() > 10 &&
       pin_path.compare(pin_path.size() - 10, 10, " (deleted)") == 0)) {
    return false;
  }
  if (pin_path == process::exePath()) return false;

  if (elf.mapping && elf.mapping->is_private &&
      (elf.mapping->perms & PROT_READ) != 0 &&
      elf.header >= elf.mapping->start && elf.header < elf.mapping->end &&
      elf.header % alignof(ElfW(Ehdr)) == 0 &&
      elf.mapping->end - elf.header >= sizeof(ElfW(Ehdr))) {
    const auto* ehdr = reinterpret_cast<const ElfW(Ehdr)*>(elf.header);
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) == 0 &&
        ehdr->e_type == ET_EXEC) {
      return false;
    }
  }

  NameCountContext ctx{pin_path.c_str(), 0};
  dl_iterate_phdr(countImagesByName, &ctx);
  return ctx.count == 1;
}

void fileRangeForTarget(const std::vector<process::MapEntry>& maps,
                        const ElfTarget& target, dev_t* out_dev,
                        uint64_t* out_inode, std::string* io_maps_path,
                        uint64_t* file_offset, size_t* file_size) {
  auto overlapsAnyLoad = [&](const process::MapEntry& m) -> bool {
    for (const ElfW(Phdr) & phdr : target.phdrs) {
      if (phdr.p_type != PT_LOAD) continue;
      const uintptr_t start = target.load_bias + phdr.p_vaddr;
      uintptr_t end = 0;
      if (__builtin_add_overflow(start, phdr.p_memsz, &end)) continue;
      if (m.start < end && m.end > start) return true;
    }
    return false;
  };

  const process::MapEntry* backing = target.mapping;
  if (backing->inode == 0 && target.vma_end > target.vma_start) {
    const process::MapEntry* name_match = nullptr;
    const process::MapEntry* any_load_match = nullptr;
    for (const auto& m : maps) {
      if (m.inode == 0 || m.perms == 0) continue;
      if (m.start < target.vma_start || m.end > target.vma_end) continue;
      if (!overlapsAnyLoad(m)) continue;
      if (!target.name.empty() && m.path == target.name) {
        name_match = &m;
        break;
      }
      if (!any_load_match) any_load_match = &m;
    }
    if (name_match) {
      backing = name_match;
    } else if (any_load_match) {
      backing = any_load_match;
    } else if (!target.name.empty()) {
      for (const auto& m : maps) {
        if (m.inode != 0 && m.perms == 0 && m.path == target.name &&
            m.start >= target.vma_start && m.end <= target.vma_end) {
          backing = &m;
          break;
        }
      }
    }
  }

  *out_dev = backing->dev;
  *out_inode = backing->inode;
  if (io_maps_path->empty() || (*io_maps_path)[0] == '[') {
    if (!backing->path.empty() && backing->path[0] != '[') {
      *io_maps_path = backing->path;
    }
  }

  *file_offset = 0;
  if (backing == target.mapping) {
    if (!elfscan::deriveElfFileOffsetForMapping(target.phdrs, target.load_bias,
                                                target.header, *backing, true,
                                                file_offset)) {
      *file_offset = backing->offset +
                     static_cast<uint64_t>(target.header - backing->start);
    }
  } else if (backing->inode != 0) {
    if (!elfscan::deriveElfFileOffsetForMapping(target.phdrs, target.load_bias,
                                                target.header, *backing, false,
                                                file_offset)) {
      *file_offset = backing->offset;
    }
  }
  if (backing->inode == 0) {
    *file_size = 0;
    return;
  }
  uint64_t file_end = 0;
  for (const auto& m : maps) {
    if (m.dev != backing->dev || m.inode != backing->inode) continue;
    const uint64_t span = static_cast<uint64_t>(m.end - m.start);
    uint64_t m_end_offset = 0;
    if (__builtin_add_overflow(m.offset, span, &m_end_offset)) continue;
    if (m_end_offset <= *file_offset) continue;

    bool overlaps_load = (m.perms == 0 && m.path == backing->path &&
                          target.vma_end > target.vma_start &&
                          m.start < target.vma_end && m.end > target.vma_start);
    if (!overlaps_load) {
      overlaps_load = overlapsAnyLoad(m);
    }
    if (!overlaps_load) continue;

    const uint64_t mapping_end = m_end_offset - *file_offset;
    if (mapping_end > file_end) {
      file_end = mapping_end;
    }
  }
  *file_size = file_end > static_cast<uint64_t>(SIZE_MAX)
                   ? SIZE_MAX
                   : static_cast<size_t>(file_end);
}

}  // namespace

bool pltHook(void* base, const char* symbol, void* replacement,
             void** original) {
  if (!base || !symbol || !symbol[0] || !replacement) return false;
  if (original &&
      (reinterpret_cast<uintptr_t>(original) % alignof(void*)) != 0) {
    LOGE("pltHook %s: unaligned original output pointer %p", symbol,
         static_cast<void*>(original));
    return false;
  }

  const backend::PltBackendVtable* vtable = acquirePltBackend();
  if (!vtable) return false;

  if ((vtable->caps & backend::kCapRequiresSingleThread) != 0 &&
      !process::isSingleThreadedSelf()) {
    LOGE("%s: pltHook requires a single-threaded process", vtable->name);
    return false;
  }

  const uintptr_t b = reinterpret_cast<uintptr_t>(base);
  auto maps = process::parseMaps("self");
  const process::MapEntry* hit = findMapping(maps, b);
  ElfTarget elf;
  if (!hit || !resolveElfTarget(maps, *hit, b, &elf)) {
    // Allow backends to drop hook records if the target image was unloaded
    // (dlclose) before the caller invoked pltHook(base, sym, original, ...).
    backend::PltTarget unloaded{};
    unloaded.maps_path = "";
    unloaded.linker_path = "";
    unloaded.caller_base = b;
    unloaded.base = b;
    if (vtable->hook(&unloaded, symbol, replacement, original)) {
      return true;
    }
    LOGE("pltHook %s: base %p is not a mapped ELF image", symbol, base);
    return false;
  }

  const std::string pin_candidate =
      (!elf.name.empty() && elf.name[0] == '/') ? elf.name : elf.mapping->path;
  DlopenPin pin(canSafelyPinByName(elf, pin_candidate) ? pin_candidate
                                                       : std::string());
  if (pin.valid()) {
    maps = process::parseMaps("self");
    hit = findMapping(maps, b);
    ElfTarget refreshed;
    if (!hit || !resolveElfTarget(maps, *hit, b, &refreshed)) {
      backend::PltTarget unloaded{};
      unloaded.maps_path = "";
      unloaded.linker_path = "";
      unloaded.caller_base = b;
      unloaded.base = b;
      if (vtable->hook(&unloaded, symbol, replacement, original)) {
        return true;
      }
      LOGE("pltHook %s: base %p disappeared while pinning", symbol, base);
      return false;
    }
    elf = std::move(refreshed);
  }

  std::string maps_path = elf.mapping->path;
  backend::PltTarget target{};
  fileRangeForTarget(maps, elf, &target.dev, &target.inode, &maps_path,
                     &target.file_offset, &target.file_size);
  const std::string linker_path = elf.name.empty() ? maps_path : elf.name;

  target.maps_path = maps_path.c_str();
  target.linker_path = linker_path.c_str();
  target.caller_base = b;
  target.base = elf.header;
  target.load_bias = elf.load_bias;
  target.vma_start = elf.vma_start;
  target.vma_end = elf.vma_end;

  LOGI("pltHook base=%p symbol=%s path=%s linker=%s dev=%llu inode=%llu", base,
       symbol, target.maps_path, target.linker_path,
       static_cast<unsigned long long>(target.dev),
       static_cast<unsigned long long>(target.inode));

  return vtable->hook(&target, symbol, replacement, original);
}

bool gotRestore(void* base, const char* symbol, void* expected,
                void* original) {
  if (!base || !symbol || !symbol[0] || !expected || !original) return false;
  const uintptr_t b = reinterpret_cast<uintptr_t>(base);
  const auto maps = process::parseMaps("self");
  const process::MapEntry* hit = findMapping(maps, b);
  ElfTarget elf;
  if (!hit || !resolveElfTarget(maps, *hit, b, &elf)) return false;
  const elfscan::ImageScanResult scan =
      elfscan::inspectSymbolSlots(elf.header, elf.load_bias, symbol);
  if (!scan.valid_elf || scan.slots.size() != scan.values.size()) return false;

  std::vector<uintptr_t> slots;
  slots.reserve(scan.slots.size());
  for (size_t i = 0; i < scan.slots.size(); ++i) {
    if (scan.values[i] == expected) slots.push_back(scan.slots[i]);
  }
  if (slots.empty()) return false;
  return process::patchGotSlots(slots.data(), slots.size(), original, true,
                                expected, true, nullptr);
}

}  // namespace znn::hook
