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

#include "hook/backend.h"

namespace znn::hook {

enum class InlineEngine {
  kDobby,
  kShadowHook,
  kAnd64InlineHook,
  kFridaGum,
  kRv64Hook,
  kHookZz,
  kUrHook,
  kWhale,
  kBaaadHook,
  kYukiIhook,
  kSandHook,
  kSrxInlineHook,
  kDisable
};

enum class PltEngine {
  kLsplt,
  kByteHook,
  kXHook,
  kPlti,
  kPltHook,
  kUrHook,
  kBaaadHook,
  kYukiPlt,
  kProfilo,
  kSrxHook,
  kDisable
};

const char* inlineEngineName(InlineEngine e);
const char* pltEngineName(PltEngine e);

bool inlineEngineSupported(InlineEngine e);
bool pltEngineSupported(PltEngine e);

InlineEngine defaultInlineEngine();
PltEngine defaultPltEngine();

bool parseInlineEngine(const char* name, InlineEngine* out);
bool parsePltEngine(const char* name, PltEngine* out);

InlineEngine inlineEngine();
PltEngine pltEngine();

void configureHookEngines(InlineEngine inline_engine, int inline_fd,
                          InlineEngine inline_fallback, int inline_fallback_fd,
                          PltEngine plt_engine, int plt_fd,
                          PltEngine plt_fallback, int plt_fallback_fd);

void releaseUnusedStagedFds();

void engineAtforkPrepare();
void engineAtforkParent();
void engineAtforkChild();

const backend::InlineBackendVtable* acquireInlineBackend();
const backend::InlineBackendVtable* activeInlineBackend();

const backend::PltBackendVtable* acquirePltBackend();

}  // namespace znn::hook
