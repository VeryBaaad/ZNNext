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

#include <atomic>

#include "hook/plugin_loader.h"

namespace znn::hook {
namespace {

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

struct PltTraits {
  using Engine = std::string;
  using Vtable = backend::PltBackendVtable;
  using QueryFn = backend::PltBackendQueryFn;
  static Engine disabled() { return "disable"; }
  static bool isSupported(const Engine& engine) {
    return validEngineName(engine);
  }
  static const char* engineName(const Engine& engine) { return engine.c_str(); }
  static const char* kindName() { return "plt"; }
  static const char* kindLabel() { return "PLT"; }
  static const char* sonamePrefix() { return "libplt_"; }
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
std::atomic<bool> g_inline_chaining_enabled{false};

}  // namespace

bool validEngineName(const std::string& name) {
  if (name.empty() || name.size() > 48) return false;
  for (const unsigned char ch : name) {
    if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'))) return false;
  }
  return true;
}

void configureHookEngines(const std::string& inline_engine, int inline_fd,
                          const std::string& inline_fallback,
                          int inline_fallback_fd, const std::string& plt_engine,
                          int plt_fd, const std::string& plt_fallback,
                          int plt_fallback_fd) {
  inlineSlot().configure(inline_engine, inline_fd, inline_fallback,
                         inline_fallback_fd);
  pltSlot().configure(plt_engine, plt_fd, plt_fallback, plt_fallback_fd);
}

void setInlineHookChainingEnabled(bool enabled) {
  g_inline_chaining_enabled.store(enabled, std::memory_order_release);
}

bool inlineHookChainingEnabled() {
  return g_inline_chaining_enabled.load(std::memory_order_acquire);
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

void releaseHookEngines() {
  inlineSlot().release();
  pltSlot().release();
}

}  // namespace znn::hook
