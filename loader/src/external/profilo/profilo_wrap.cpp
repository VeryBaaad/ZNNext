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

#include <abort_with_reason.h>
#include <build/build.h>
#include <cjni/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <fb/Build.h>
#include <fb/log.h>
#include <link.h>
#include <linker/bionic_linker.h>
#include <linker/linker.h>
#include <linker/locks.h>
#include <linker/log_assert.h>
#include <linker/sharedlibs.h>
#include <plthooks/hooks.h>
#include <plthooks/plthooks.h>
#include <plthooks/trampoline.h>
#include <sig_safe_write/sig_safe_write.h>
#include <sigmux.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

extern "C" void abortWithReasonImpl(const char* reason) {
  const char* msg = reason ? reason : "profilo abort";
  FBLOGE("%s", msg);
  throw std::runtime_error(msg);
}

#define abort() abortWithReason("mprotect restore failed")
#include "src/deps/plthooks/plthooks.cpp"
#undef abort

namespace facebook {
namespace linker {
namespace {

pthread_rwlock_t g_shared_libs_mutex = PTHREAD_RWLOCK_INITIALIZER;

struct CachedSharedLib {
  std::string full_path;
  ElfW(Addr) addr = 0;
  const ElfW(Phdr) * phdr = nullptr;
  ElfW(Half) phnum = 0;
  std::string soname;
  elfSharedLibData data;
};

std::unordered_map<std::string, CachedSharedLib>& sharedLibCacheMap() {
  static auto* map = new std::unordered_map<std::string, CachedSharedLib>();
  return *map;
}

std::string makeCacheKey(const char* full_path, ElfW(Addr) addr,
                         const ElfW(Phdr) * phdr, ElfW(Half) phnum) {
  char suffix[96];
  std::snprintf(
      suffix, sizeof(suffix), "\x1f%llx:%llx:%u",
      static_cast<unsigned long long>(addr),
      static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(phdr)),
      static_cast<unsigned>(phnum));
  std::string key = full_path ? full_path : "";
  key += suffix;
  return key;
}

bool sameInstanceIdentity(const CachedSharedLib& a, ElfW(Addr) addr,
                          const ElfW(Phdr) * phdr, ElfW(Half) phnum) {
  return a.addr == addr && a.phdr == phdr && a.phnum == phnum;
}

const char* baseNameOf(const char* path) {
  if (!path) return "";
  const char* slash = strrchr(path, '/');
  return slash ? (slash + 1) : path;
}

bool isVdsoName(const char* name) {
  if (!name || !name[0]) return true;
  if (name[0] == '[') return true;
  const char* base = baseNameOf(name);
  return strncmp(base, "linux-vdso", 10) == 0;
}

struct SonameProbeCtx {
  ElfW(Addr) addr;
  const ElfW(Phdr) * phdr;
  ElfW(Half) phnum;
  const char* fallback;
  const char* result;
};

void resolveDynamicSonameSafe(void* raw) {
  auto* ctx = static_cast<SonameProbeCtx*>(raw);
  ctx->result = ctx->fallback;
  if (!ctx->phdr || ctx->phnum == 0) return;

  const ElfW(Dyn)* dynamic = nullptr;
  size_t dyn_bytes = 0;
  for (ElfW(Half) i = 0; i < ctx->phnum; ++i) {
    if (ctx->phdr[i].p_type == PT_DYNAMIC) {
      dynamic =
          reinterpret_cast<const ElfW(Dyn)*>(ctx->addr + ctx->phdr[i].p_vaddr);
      dyn_bytes = static_cast<size_t>(ctx->phdr[i].p_memsz);
      break;
    }
  }
  if (!dynamic || dyn_bytes < sizeof(ElfW(Dyn))) return;

  auto inLoadVaddr = [&](uintptr_t vaddr) -> bool {
    for (ElfW(Half) i = 0; i < ctx->phnum; ++i) {
      if (ctx->phdr[i].p_type != PT_LOAD) continue;
      uintptr_t seg_end = 0;
      if (!__builtin_add_overflow(static_cast<uintptr_t>(ctx->phdr[i].p_vaddr),
                                  static_cast<uintptr_t>(ctx->phdr[i].p_memsz),
                                  &seg_end) &&
          vaddr >= ctx->phdr[i].p_vaddr && vaddr < seg_end) {
        return true;
      }
    }
    return false;
  };

  const char* strtab = nullptr;
  size_t strsz = 0;
  ElfW(Word) soname_offset = 0;
  bool has_soname = false;
  const size_t max_dyn = dyn_bytes / sizeof(ElfW(Dyn));
  for (size_t i = 0; i < max_dyn; ++i) {
    const ElfW(Dyn) & d = dynamic[i];
    if (d.d_tag == DT_NULL) break;
    if (d.d_tag == DT_STRTAB) {
      const uintptr_t raw_ptr = static_cast<uintptr_t>(d.d_un.d_ptr);
      const uintptr_t resolved =
          (ctx->addr != 0 && inLoadVaddr(raw_ptr))
              ? (static_cast<uintptr_t>(ctx->addr) + raw_ptr)
              : raw_ptr;
      strtab = reinterpret_cast<const char*>(resolved);
    } else if (d.d_tag == DT_STRSZ) {
      strsz = static_cast<size_t>(d.d_un.d_val);
    } else if (d.d_tag == DT_SONAME) {
      soname_offset = static_cast<ElfW(Word)>(d.d_un.d_val);
      has_soname = true;
    }
  }
  if (!strtab) return;
  if (!has_soname) {
    ctx->result = "";
    return;
  }
  if (strsz == 0 || soname_offset >= strsz) return;
  const char* cand = strtab + soname_offset;
  if (!memchr(cand, '\0', strsz - soname_offset)) return;
  ctx->result = cand;
}

const char* resolveDynamicSoname(ElfW(Addr) addr, const ElfW(Phdr) * phdr,
                                 ElfW(Half) phnum, const char* fallback) {
  SonameProbeCtx ctx{addr, phdr, phnum, fallback, fallback};
  if (sig_safe_op(&resolveDynamicSonameSafe, &ctx) != 0) {
    return fallback;
  }
  return ctx.result ? ctx.result : fallback;
}

void pruneConflictingInstancesLocked(ElfW(Addr) addr, const char* name,
                                     const ElfW(Phdr) * phdr,
                                     ElfW(Half) phnum) {
  auto& map = sharedLibCacheMap();
  for (auto it = map.begin(); it != map.end();) {
    const CachedSharedLib& entry = it->second;
    const bool same_slot = sameInstanceIdentity(entry, addr, phdr, phnum);
    const bool addr_conflict = entry.addr == addr && !same_slot;
    const bool phdr_conflict = entry.phdr == phdr && !same_slot;
    const bool path_addr_conflict =
        name && entry.full_path == name && entry.addr == addr && !same_slot;
    if (addr_conflict || phdr_conflict || path_addr_conflict) {
      it = map.erase(it);
    } else {
      ++it;
    }
  }
}

void upsertSharedLib(ElfW(Addr) addr, const char* name, const ElfW(Phdr) * phdr,
                     ElfW(Half) phnum, bool force_rebuild = false) {
  if (!name || !name[0] || !phdr || phnum == 0) return;
  const char* base_name = baseNameOf(name);
  if (!base_name[0]) return;
  const char* expected_soname =
      resolveDynamicSoname(addr, phdr, phnum, base_name);
  const std::string exact_key = makeCacheKey(name, addr, phdr, phnum);

  if (!force_rebuild) {
    ReaderLock rl(&g_shared_libs_mutex);
    const auto& map = sharedLibCacheMap();
    const auto it = map.find(exact_key);
    if (it != map.end() && it->second.soname == expected_soname) {
      bool has_conflict = false;
      for (const auto& kv : map) {
        const CachedSharedLib& entry = kv.second;
        if ((entry.addr == addr || entry.phdr == phdr) &&
            !sameInstanceIdentity(entry, addr, phdr, phnum)) {
          has_conflict = true;
          break;
        }
      }
      if (!has_conflict) {
        return;
      }
    }
  }

  WriterLock wl(&g_shared_libs_mutex);
  pruneConflictingInstancesLocked(addr, name, phdr, phnum);
  auto& map = sharedLibCacheMap();
  elfSharedLibData parsed(addr, expected_soname, phdr, phnum);
  auto it = map.find(exact_key);
  if (it == map.end()) {
    map.emplace(exact_key, CachedSharedLib{name, addr, phdr, phnum,
                                           expected_soname, std::move(parsed)});
  } else {
    it->second.full_path = name;
    it->second.addr = addr;
    it->second.phdr = phdr;
    it->second.phnum = phnum;
    it->second.soname = expected_soname;
    it->second.data = std::move(parsed);
  }
}

uintptr_t imageHeaderFromPhdr(const dl_phdr_info* info) {
  if (!info || !info->dlpi_phdr) return 0;
  for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & ph = info->dlpi_phdr[i];
    if (ph.p_type == PT_LOAD && ph.p_offset == 0) {
      return static_cast<uintptr_t>(info->dlpi_addr + ph.p_vaddr);
    }
  }
  return static_cast<uintptr_t>(info->dlpi_addr);
}

}  // namespace

LibLookupResult sharedLib(char const* libname) {
  if (!libname || !libname[0]) return LibLookupResult{.success = false};

  std::string matched_key;
  auto result = [&]() -> LibLookupResult {
    ReaderLock rl(&g_shared_libs_mutex);
    const auto& map = sharedLibCacheMap();

    if (strchr(libname, '\x1f') != nullptr) {
      const auto iter = map.find(libname);
      if (iter == map.end()) {
        return LibLookupResult{.success = false};
      }
      matched_key = iter->first;
      return LibLookupResult{.success = true, .data = iter->second.data};
    }

    if (const char* sep = strchr(libname, '\x1e')) {
      const std::string query_path(libname, static_cast<size_t>(sep - libname));
      char* endp = nullptr;
      const unsigned long long raw_addr = std::strtoull(sep + 1, &endp, 16);
      if (!endp || *endp != '\0') {
        return LibLookupResult{.success = false};
      }
      const auto target_addr = static_cast<ElfW(Addr)>(raw_addr);
      const CachedSharedLib* exact_match = nullptr;
      for (const auto& kv : map) {
        const CachedSharedLib& entry = kv.second;
        if (entry.addr == target_addr && entry.full_path == query_path) {
          matched_key = kv.first;
          exact_match = &entry;
          break;
        }
      }
      if (exact_match) {
        return LibLookupResult{.success = true, .data = exact_match->data};
      }
      const CachedSharedLib* addr_match = nullptr;
      for (const auto& kv : map) {
        const CachedSharedLib& entry = kv.second;
        if (entry.addr != target_addr) continue;
        if (addr_match && !sameInstanceIdentity(*addr_match, entry.addr,
                                                entry.phdr, entry.phnum)) {
          return LibLookupResult{.success = false};
        }
        matched_key = kv.first;
        addr_match = &entry;
      }
      if (addr_match) {
        return LibLookupResult{.success = true, .data = addr_match->data};
      }
      return LibLookupResult{.success = false};
    }

    const CachedSharedLib* path_match = nullptr;
    for (const auto& kv : map) {
      const CachedSharedLib& entry = kv.second;
      if (entry.full_path != libname) continue;
      if (path_match && !sameInstanceIdentity(*path_match, entry.addr,
                                              entry.phdr, entry.phnum)) {
        return LibLookupResult{.success = false};
      }
      if (!path_match) {
        matched_key = kv.first;
        path_match = &entry;
      }
    }
    if (path_match) {
      return LibLookupResult{.success = true, .data = path_match->data};
    }

    if (strchr(libname, '/') != nullptr) {
      return LibLookupResult{.success = false};
    }

    const char* libbasename = baseNameOf(libname);
    if (!libbasename[0]) return LibLookupResult{.success = false};
    const CachedSharedLib* base_match = nullptr;
    for (const auto& kv : map) {
      const CachedSharedLib& entry = kv.second;
      const char* entry_base = baseNameOf(entry.full_path.c_str());
      if (strcmp(entry_base, libbasename) != 0 && entry.soname != libbasename) {
        continue;
      }
      if (base_match && !sameInstanceIdentity(*base_match, entry.addr,
                                              entry.phdr, entry.phnum)) {
        return LibLookupResult{.success = false};
      }
      if (!base_match) {
        matched_key = kv.first;
        base_match = &entry;
      }
    }
    if (base_match) {
      return LibLookupResult{.success = true, .data = base_match->data};
    }
    return LibLookupResult{.success = false};
  }();

  if (!result.success) {
    return LibLookupResult{.success = false};
  }
  if (!result.data.valid()) {
    if (!matched_key.empty()) {
      WriterLock wl(&g_shared_libs_mutex);
      sharedLibCacheMap().erase(matched_key);
    }
    return LibLookupResult{.success = false};
  }
  return result;
}

std::vector<std::pair<std::string, elfSharedLibData>> allSharedLibs() {
  ReaderLock rl(&g_shared_libs_mutex);
  const auto& map = sharedLibCacheMap();
  std::vector<std::pair<std::string, elfSharedLibData>> libs;
  libs.reserve(map.size());
  for (const auto& kv : map) {
    libs.emplace_back(kv.first, kv.second.data);
  }
  return libs;
}

void clearSharedLibs() {
  WriterLock wl(&g_shared_libs_mutex);
  sharedLibCacheMap().clear();
}

}  // namespace linker
}  // namespace facebook

extern "C" int refresh_shared_libs() {
  struct LivePhdrEntry {
    ElfW(Addr) addr;
    std::string name;
    const ElfW(Phdr) * phdr;
    ElfW(Half) phnum;
  };
  std::vector<LivePhdrEntry> live_entries;
  dl_iterate_phdr(
      +[](dl_phdr_info* info, size_t, void* raw) -> int {
        if (!info || !info->dlpi_phdr || info->dlpi_phnum == 0) return 0;
        if (facebook::linker::isVdsoName(info->dlpi_name)) return 0;
        auto* out = static_cast<std::vector<LivePhdrEntry>*>(raw);
        out->push_back(LivePhdrEntry{info->dlpi_addr, info->dlpi_name,
                                     info->dlpi_phdr, info->dlpi_phnum});
        return 0;
      },
      &live_entries);

  {
    WriterLock wl(&facebook::linker::g_shared_libs_mutex);
    auto& map = facebook::linker::sharedLibCacheMap();
    for (auto it = map.begin(); it != map.end();) {
      bool still_live = false;
      for (const auto& live : live_entries) {
        if (facebook::linker::sameInstanceIdentity(it->second, live.addr,
                                                   live.phdr, live.phnum)) {
          still_live = true;
          break;
        }
      }
      if (!still_live) {
        it = map.erase(it);
      } else {
        ++it;
      }
    }
  }

  for (const auto& live : live_entries) {
    facebook::linker::upsertSharedLib(live.addr, live.name.c_str(), live.phdr,
                                      live.phnum);
  }
  return 0;
}

extern "C" bool znn_profilo_register_image(uintptr_t base, uintptr_t load_bias,
                                           const char* name) {
  if (!name || !name[0] || (base == 0 && load_bias == 0)) return false;

  struct RegisterCtx {
    uintptr_t base;
    uintptr_t load_bias;
    const char* name;
    bool registered;
  } ctx{base, load_bias, name, false};

  dl_iterate_phdr(
      +[](dl_phdr_info* info, size_t, void* raw) -> int {
        auto* c = static_cast<RegisterCtx*>(raw);
        if (!info || !info->dlpi_phdr || info->dlpi_phnum == 0) return 0;
        const uintptr_t header = facebook::linker::imageHeaderFromPhdr(info);
        const uintptr_t bias = static_cast<uintptr_t>(info->dlpi_addr);
        if (c->base != 0 && header != c->base) return 0;
        if (c->load_bias != 0 && bias != c->load_bias) return 0;
        facebook::linker::upsertSharedLib(
            info->dlpi_addr, c->name, info->dlpi_phdr, info->dlpi_phnum, true);
        c->registered = true;
        return 1;
      },
      &ctx);
  return ctx.registered;
}
