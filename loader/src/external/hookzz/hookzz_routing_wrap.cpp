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

#include "ExecMemory/CodeBuffer/CodeBufferBase.h"
#if defined(__aarch64__)
#include "ExecMemory/CodeBuffer/code-buffer-arm64.h"
#elif defined(__arm__)
#include "ExecMemory/CodeBuffer/code-buffer-arm.h"
#elif defined(__x86_64__)
#include "ExecMemory/CodeBuffer/code-buffer-x64.h"
#endif
#include "InterceptRouting/InterceptRouting.h"
#include "hookzz_internal.h"
#include "logging/logging.h"
#include "stdcxx/LiteMemOpt.h"
#if defined(__arm__)
#include "stdcxx/LiteMutableArray.h"
extern LiteMutableArray* labels;
extern LiteMutableArray* thumb_labels;
#endif

namespace {

void destroyCodeBuffer(CodeBufferBase* buf) {
  if (!buf) return;
  if (void* raw = buf->getRawBuffer()) {
    LiteMemOpt::free(raw, buf->getCapacity());
  }
  delete static_cast<CodeBuffer*>(buf);
}

}  // namespace

using namespace zz;

void InterceptRouting::Prepare() {
  int relocate_size = 0;
  AssemblyCode* relocatedCode = NULL;
  CodeBufferBase* trampolineCodeBuffer = NULL;

  trampolineCodeBuffer =
      (CodeBufferBase*)GenTrampoline((void*)entry_->target_address, NULL);
  if (!trampolineCodeBuffer) {
    entry_->relocated_origin_function = NULL;
    return;
  }
  relocate_size = trampolineCodeBuffer->getSize();
  destroyCodeBuffer(trampolineCodeBuffer);
  trampolineCodeBuffer = NULL;
  if (relocate_size <= 0 || static_cast<size_t>(relocate_size) >
                                sizeof(entry_->origin_instructions.data)) {
    entry_->relocated_origin_function = NULL;
    return;
  }

#if defined(__arm__)
  if (!labels) {
    labels = new LiteMutableArray(8);
  } else {
    labels->count = 0;
  }
  if (!thumb_labels) {
    thumb_labels = new LiteMutableArray(8);
  } else {
    thumb_labels->count = 0;
  }
#endif

  relocatedCode =
      GenRelocateCode((void*)entry_->target_address, &relocate_size, 0, 0);
  if (!relocatedCode || relocate_size <= 0 ||
      static_cast<size_t>(relocate_size) >
          sizeof(entry_->origin_instructions.data)) {
    entry_->relocated_origin_function = NULL;
    return;
  }

  entry_->relocated_origin_function =
      (void*)relocatedCode->raw_instruction_start();

#ifndef MACHO_STATIC_PATCHER
  _memcpy(entry_->origin_instructions.data, entry_->target_address,
          relocate_size);
  entry_->origin_instructions.size = relocate_size;
  entry_->origin_instructions.address = entry_->target_address;
#endif
}

void InterceptRouting::Active() {
  if (!entry_->relocated_origin_function) return;
  CodeBufferBase* trampolineCodeBuffer = (CodeBufferBase*)GenTrampoline(
      entry_->target_address, GetTrampolineTarget());
  if (!trampolineCodeBuffer) {
    entry_->relocated_origin_function = NULL;
    return;
  }
  AssemblyCode* code = AssemblyCode::FinalizeFromCodeBuffer(
      entry_->target_address, trampolineCodeBuffer);
  delete code;
  destroyCodeBuffer(trampolineCodeBuffer);
}

void InterceptRouting::Commit() { Active(); }

HookEntry* InterceptRouting::GetHookEntry() { return entry_; }
