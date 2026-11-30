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

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunknown-pragmas"

#include <pthread.h>

#include <cstddef>
#include <cstdint>
#include <map>

#include "arch/common/instruction_relocator.h"
#include "arch/common/trampoline.h"
#include "config.h"
#include "core/function_record.h"
#include "core/hook_handle.h"
#include "core/hook_locker.h"
#include "core/logger.h"
#include "core/memory.h"
#include "core/rv64hook_internal.h"
#include "process/self.h"
#include "rv64hook.h"
#include "rv64hook_internal.h"

namespace rv64hook {

namespace {
TrampolineAllocator g_trampoline_allocator(TrampolineType::kDefault);
std::map<func_t, FunctionRecord> g_function_records;
}  // namespace

HookHandle* DoHook(func_t address, func_t hook, RegisterHandler pre_handler,
                   RegisterHandler post_handler, void* data,
                   func_t* user_backup_addr) {
  HookLocker locker;
  ClearError();

  auto* info = HookInfo::Lookup(address);
  if (info) {
    if (info->handle_count == 0xFFFF) [[unlikely]] {
      SET_ERROR("Too many hooks");
      return nullptr;
    }
    return info->NewHookHandle(hook, pre_handler, post_handler, data,
                               user_backup_addr);
  }

  const size_t avail_exec = znn::process::queryExecutableSpan(
      reinterpret_cast<uintptr_t>(address), 32);
  if (avail_exec < 4) [[unlikely]] {
    SET_ERROR("Function is not readable");
    return nullptr;
  }
  uint8_t read_test[32] = {};
  if (!Memory::Copy(read_test, address, avail_exec)) [[unlikely]] {
    SET_ERROR("Function is not readable");
    return nullptr;
  }

  if (!znn::process::probeAnonymousExecmem()) [[unlikely]] {
    SET_ERROR("Executable trampoline allocation denied");
    return nullptr;
  }

  auto [trampoline, is_user_alloc] = Trampoline::AllocSecondTrampoline(address);
  if (!trampoline) {
    return nullptr;
  }
  auto type = Trampoline::GetSuggestedTrampolineType(address, trampoline);
  const size_t min_patch_bytes =
      static_cast<size_t>(Trampoline::GetFirstTrampolineSize(type));
  if (min_patch_bytes == 0 || min_patch_bytes > avail_exec ||
      !detail::isSafeRv64Prologue(address, read_test, min_patch_bytes,
                                  avail_exec)) [[unlikely]] {
    if (is_user_alloc) {
      auto* ta = GetTrampolineAllocator();
      if (ta->custom_free) ta->custom_free(trampoline, ta->data);
    } else {
      Memory::Free(trampoline);
    }
    SET_ERROR("Unsupported prologue instruction");
    return nullptr;
  }

  void* relocated = nullptr;
  auto overwrite_size = InstructionRelocator::Relocate(
      address, Trampoline::GetFirstTrampolineSize(type), &relocated);
  if (overwrite_size == 0) [[unlikely]] {
    if (is_user_alloc) {
      auto* ta = GetTrampolineAllocator();
      if (ta->custom_free) ta->custom_free(trampoline, ta->data);
    } else {
      Memory::Free(trampoline);
    }
    return nullptr;
  }

  func_t prior_backup =
      user_backup_addr ? __atomic_load_n(user_backup_addr, __ATOMIC_ACQUIRE)
                       : nullptr;

  const size_t actual_patch = detail::actualFirstTrampolineSize(address, type);
  const uint8_t backup_bytes = static_cast<uint8_t>(
      actual_patch > 0 && actual_patch <= overwrite_size ? actual_patch
                                                         : overwrite_size);
  info = HookInfo::Create(address, trampoline, is_user_alloc, relocated,
                          backup_bytes);
  detail::t_memory_protect_failed = false;
  auto* handle = info->NewHookHandle(hook, pre_handler, post_handler, data,
                                     user_backup_addr);
  if (!handle || detail::t_memory_protect_failed) [[unlikely]] {
    if (user_backup_addr) {
      __atomic_store_n(user_backup_addr, prior_backup, __ATOMIC_RELEASE);
    }
    delete handle;
    info->root_handle = nullptr;
    info->handle_count = 0;
    info->Unhook(false);
    delete info;
    SET_ERROR("Failed to initialize trampoline memory");
    return nullptr;
  }

  if (!Trampoline::WriteFirstTrampoline(address, trampoline, type))
      [[unlikely]] {
    if (user_backup_addr) {
      __atomic_store_n(user_backup_addr, prior_backup, __ATOMIC_RELEASE);
    }
    delete handle;
    info->root_handle = nullptr;
    info->handle_count = 0;
    info->Unhook(false);
    delete info;
    SET_ERROR("Function is not writable");
    return nullptr;
  }
  return handle;
}

[[gnu::visibility("default"), maybe_unused]] HookHandle* InlineHook(
    func_t address, func_t hook, func_t* backup) {
  if (!address || !hook) [[unlikely]] {
    SET_ERROR("Invalid argument");
    return nullptr;
  }
  return DoHook(address, hook, nullptr, nullptr, nullptr, backup);
}

extern "C" void znn_rv64hook_discard(void* address) {
  if (!address) return;
  HookLocker locker;
  auto* info = HookInfo::Lookup(address);
  if (!info) return;
  info->function_backup_size = 0;
  if (info->root_handle) {
    info->root_handle->UnhookAllExt();
  } else {
    info->Unhook(true);
    delete info;
  }
}

extern "C" size_t znn_rv64hook_patched_size(void* address) {
  if (!address) return 0;
  HookLocker locker;
  auto* info = HookInfo::Lookup(address);
  return info ? static_cast<size_t>(info->function_backup_size) : 0;
}

[[gnu::visibility("default"), maybe_unused]] HookHandle* InlineInstrument(
    func_t address, RegisterHandler pre_handler, RegisterHandler post_handler,
    void* data, func_t* backup) {
  if (!address || (!pre_handler && !post_handler)) [[unlikely]] {
    SET_ERROR("Invalid argument");
    return nullptr;
  }
  if (STORE_RETURN_ADDRESS_BY_TLS &&
      (address == pthread_getspecific || address == pthread_setspecific)) {
    SET_ERROR("Unsupported function");
    return nullptr;
  }
  return DoHook(address, nullptr, pre_handler, post_handler, data, backup);
}

[[gnu::visibility("default"), maybe_unused]] bool InlineUnhook(func_t address) {
  if (!address) [[unlikely]] {
    return false;
  }

  HookLocker locker;
  ClearError();

  if (auto* info = HookInfo::Lookup(address); info && info->root_handle)
      [[likely]] {
    return info->root_handle->UnhookAllExt();
  }

  if (auto it = g_function_records.find(address);
      it != g_function_records.end()) {
    it->second.Unhook();
    g_function_records.erase(address);
    return true;
  }

  return false;
}

[[gnu::visibility("default"), maybe_unused]] int WriteTrampoline(
    func_t address, func_t hook, func_t* backup) {
  if (!address || !hook) [[unlikely]] {
    SET_ERROR("Invalid argument");
    return 0;
  }

  HookLocker locker;
  ClearError();

  FunctionRecord* record = nullptr;
  if (auto it = g_function_records.find(address);
      it != g_function_records.end()) {
    record = &it->second;
    if (!record->IsModified()) [[unlikely]] {
      SET_ERROR("Too many hooks");
      return 0;
    }
  } else {
    record = &g_function_records.emplace(address, address).first->second;
  }

  return record->WriteTrampoline(hook, backup);
}

TrampolineAllocator* GetTrampolineAllocator() {
  return &g_trampoline_allocator;
}

[[gnu::visibility("default"), maybe_unused]] bool SetTrampolineAllocator(
    TrampolineAllocator allocator) {
  HookLocker locker;
  if (allocator.type == TrampolineType::kCustom) {
    if (allocator.custom_alloc && allocator.custom_free) {
      g_trampoline_allocator.type = allocator.type;
      g_trampoline_allocator.custom_alloc = allocator.custom_alloc;
      g_trampoline_allocator.custom_free = allocator.custom_free;
      g_trampoline_allocator.data = allocator.data;
      return true;
    }
  } else if (Trampoline::IsValid(allocator.type)) {
    g_trampoline_allocator.type = allocator.type;
    g_trampoline_allocator.custom_alloc = nullptr;
    g_trampoline_allocator.custom_free = nullptr;
    g_trampoline_allocator.data = nullptr;
    return true;
  }
  return false;
}

}  // namespace rv64hook

#pragma clang diagnostic pop
