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

#include "hook/engine.h"

#include <string.h>

#include "hook/plugin_loader.h"

namespace znn::hook {
namespace {

template <typename Engine>
struct EngineDescriptor {
  Engine engine;
  const char* name;
  bool supported;
};

constexpr EngineDescriptor<InlineEngine> kInlineEngines[] = {
    {InlineEngine::kDobby, "dobby",
#ifdef ZNN_HAS_INLINE_DOBBY
     true
#else
     false
#endif
    },
    {InlineEngine::kShadowHook, "shadowhook",
#ifdef ZNN_HAS_INLINE_SHADOWHOOK
     true
#else
     false
#endif
    },
    {InlineEngine::kSandHook, "sandhook",
#ifdef ZNN_HAS_INLINE_SANDHOOK
     true
#else
     false
#endif
    },
    {InlineEngine::kAnd64InlineHook, "and64inlinehook",
#ifdef ZNN_HAS_INLINE_AND64INLINEHOOK
     true
#else
     false
#endif
    },
    {InlineEngine::kFridaGum, "frida-gum",
#ifdef ZNN_HAS_INLINE_FRIDA_GUM
     true
#else
     false
#endif
    },
    {InlineEngine::kRv64Hook, "rv64hook",
#ifdef ZNN_HAS_INLINE_RV64HOOK
     true
#else
     false
#endif
    },
    {InlineEngine::kHookZz, "hookzz",
#ifdef ZNN_HAS_INLINE_HOOKZZ
     true
#else
     false
#endif
    },
    {InlineEngine::kUrHook, "urhook",
#ifdef ZNN_HAS_INLINE_URHOOK
     true
#else
     false
#endif
    },
    {InlineEngine::kWhale, "whale",
#ifdef ZNN_HAS_INLINE_WHALE
     true
#else
     false
#endif
    },
    {InlineEngine::kBaaadHook, "baaadhook",
#ifdef ZNN_HAS_INLINE_BAAADHOOK
     true
#else
     false
#endif
    },
    {InlineEngine::kYukiIhook, "yukiihook",
#ifdef ZNN_HAS_INLINE_YUKIIHOOK
     true
#else
     false
#endif
    },
    {InlineEngine::kSrxInlineHook, "srxinlinehook",
#ifdef ZNN_HAS_INLINE_SRXINLINEHOOK
     true
#else
     false
#endif
    },
    {InlineEngine::kDisable, "disable", true},
};

constexpr EngineDescriptor<PltEngine> kPltEngines[] = {
    {PltEngine::kLsplt, "lsplt",
#ifdef ZNN_HAS_PLT_LSPLT
     true
#else
     false
#endif
    },
    {PltEngine::kByteHook, "bytehook",
#ifdef ZNN_HAS_PLT_BYTEHOOK
     true
#else
     false
#endif
    },
    {PltEngine::kXHook, "xhook",
#ifdef ZNN_HAS_PLT_XHOOK
     true
#else
     false
#endif
    },
    {PltEngine::kPlti, "plti",
#ifdef ZNN_HAS_PLT_PLTI
     true
#else
     false
#endif
    },
    {PltEngine::kPltHook, "plthook",
#ifdef ZNN_HAS_PLT_PLTHOOK
     true
#else
     false
#endif
    },
    {PltEngine::kUrHook, "urhook",
#ifdef ZNN_HAS_PLT_URHOOK
     true
#else
     false
#endif
    },
    {PltEngine::kBaaadHook, "baaadhook",
#ifdef ZNN_HAS_PLT_BAAADHOOK
     true
#else
     false
#endif
    },
    {PltEngine::kYukiPlt, "yukiplt",
#ifdef ZNN_HAS_PLT_YUKIPLT
     true
#else
     false
#endif
    },
    {PltEngine::kProfilo, "profilo",
#ifdef ZNN_HAS_PLT_PROFILO
     true
#else
     false
#endif
    },
    {PltEngine::kSrxHook, "srxhook",
#ifdef ZNN_HAS_PLT_SRXHOOK
     true
#else
     false
#endif
    },
    {PltEngine::kDisable, "disable", true},
};

struct InlineTraits {
  using Engine = InlineEngine;
  using Vtable = backend::InlineBackendVtable;
  using QueryFn = backend::InlineBackendQueryFn;
  static constexpr Engine kDisable = InlineEngine::kDisable;

  static Engine defaultEngine() { return defaultInlineEngine(); }
  static bool isSupported(Engine e) { return inlineEngineSupported(e); }
  static const char* engineName(Engine e) { return inlineEngineName(e); }
  static const char* kindName() { return "inline"; }
  static const char* kindLabel() { return "inline"; }
  static const char* sonamePrefix() { return "libzn_inline_"; }
  static const char* querySymbol() {
    return backend::kInlineBackendQuerySymbol;
  }
};

struct PltTraits {
  using Engine = PltEngine;
  using Vtable = backend::PltBackendVtable;
  using QueryFn = backend::PltBackendQueryFn;
  static constexpr Engine kDisable = PltEngine::kDisable;

  static Engine defaultEngine() { return defaultPltEngine(); }
  static bool isSupported(Engine e) { return pltEngineSupported(e); }
  static const char* engineName(Engine e) { return pltEngineName(e); }
  static const char* kindName() { return "plt"; }
  static const char* kindLabel() { return "PLT"; }
  static const char* sonamePrefix() { return "libzn_plt_"; }
  static const char* querySymbol() { return backend::kPltBackendQuerySymbol; }
};

using InlineSlot = detail::BackendSlot<InlineTraits>;
using PltSlot = detail::BackendSlot<PltTraits>;

InlineSlot& inlineSlot() {
  static auto* slot = new InlineSlot();
  return *slot;
}

PltSlot& pltSlot() {
  static auto* slot = new PltSlot();
  return *slot;
}

thread_local bool t_acquiring_inline = false;
thread_local bool t_acquiring_plt = false;

}  // namespace

const char* inlineEngineName(InlineEngine e) {
  for (const auto& entry : kInlineEngines) {
    if (entry.engine == e) return entry.name;
  }
  return "unknown";
}

const char* pltEngineName(PltEngine e) {
  for (const auto& entry : kPltEngines) {
    if (entry.engine == e) return entry.name;
  }
  return "unknown";
}

bool inlineEngineSupported(InlineEngine e) {
  for (const auto& entry : kInlineEngines) {
    if (entry.engine == e) return entry.supported;
  }
  return false;
}

bool pltEngineSupported(PltEngine e) {
  for (const auto& entry : kPltEngines) {
    if (entry.engine == e) return entry.supported;
  }
  return false;
}

InlineEngine defaultInlineEngine() {
#ifdef ZNN_HAS_INLINE_RV64HOOK
  return InlineEngine::kRv64Hook;
#elif defined(ZNN_HAS_INLINE_DOBBY)
  return InlineEngine::kDobby;
#elif defined(ZNN_HAS_INLINE_FRIDA_GUM)
  return InlineEngine::kFridaGum;
#elif defined(ZNN_HAS_INLINE_SANDHOOK)
  return InlineEngine::kSandHook;
#else
  return InlineEngine::kDisable;
#endif
}

PltEngine defaultPltEngine() {
#ifdef ZNN_HAS_PLT_LSPLT
  return PltEngine::kLsplt;
#elif defined(ZNN_HAS_PLT_XHOOK)
  return PltEngine::kXHook;
#else
  return PltEngine::kDisable;
#endif
}

bool parseInlineEngine(const char* name, InlineEngine* out) {
  if (!name || !out) return false;
  for (const auto& entry : kInlineEngines) {
    if (strcmp(name, entry.name) == 0) {
      if (!entry.supported) return false;
      *out = entry.engine;
      return true;
    }
  }
  return false;
}

bool parsePltEngine(const char* name, PltEngine* out) {
  if (!name || !out) return false;
  for (const auto& entry : kPltEngines) {
    if (strcmp(name, entry.name) == 0) {
      if (!entry.supported) return false;
      *out = entry.engine;
      return true;
    }
  }
  return false;
}

InlineEngine inlineEngine() { return inlineSlot().currentEngine(); }

PltEngine pltEngine() { return pltSlot().currentEngine(); }

void configureHookEngines(InlineEngine inline_engine, int inline_fd,
                          InlineEngine inline_fallback, int inline_fallback_fd,
                          PltEngine plt_engine, int plt_fd,
                          PltEngine plt_fallback, int plt_fallback_fd) {
  inlineSlot().configure(inline_engine, inline_fd, inline_fallback,
                         inline_fallback_fd);
  pltSlot().configure(plt_engine, plt_fd, plt_fallback, plt_fallback_fd);
}

void releaseUnusedStagedFds() {
  inlineSlot().releaseUnusedStagedFds();
  pltSlot().releaseUnusedStagedFds();
}

void engineAtforkPrepare() {
  inlineSlot().atforkPrepare();
  pltSlot().atforkPrepare();
}

void engineAtforkParent() {
  pltSlot().atforkParent();
  inlineSlot().atforkParent();
}

void engineAtforkChild() {
  pltSlot().atforkChild();
  inlineSlot().atforkChild();
}

const backend::InlineBackendVtable* acquireInlineBackend() {
  return inlineSlot().acquire(t_acquiring_inline);
}

const backend::InlineBackendVtable* activeInlineBackend() {
  return inlineSlot().activeVtable();
}

const backend::PltBackendVtable* acquirePltBackend() {
  return pltSlot().acquire(t_acquiring_plt);
}

}  // namespace znn::hook
