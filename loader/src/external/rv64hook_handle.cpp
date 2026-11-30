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
#include <sys/mman.h>

#include <cstddef>
#include <cstdint>
#include <map>

#include "arch/common/trampoline.h"
#include "config.h"
#include "core/hook_handle.h"
#include "core/hook_locker.h"
#include "core/logger.h"
#include "core/memory.h"
#include "core/rv64hook_internal.h"
#include "process/self.h"
#include "rv64hook.h"
#include "rv64hook_internal.h"

namespace rv64hook {

namespace detail {
std::map<func_t, int> g_hook_orig_prot;
}  // namespace detail

std::map<func_t, HookInfo*> HookInfo::hooks_;

HookInfo* HookInfo::Lookup(func_t func) {
  auto p = hooks_.find(func);
  return p != hooks_.end() ? p->second : nullptr;
}

HookInfo* HookInfo::Create(func_t address, void* trampoline, bool is_user_alloc,
                           void* relocated, uint8_t function_backup_size) {
  auto* info = new HookInfo;
  info->address = address;
  info->root_handle = nullptr;
  info->trampoline = trampoline;
  if (is_user_alloc) {
    auto* ta = GetTrampolineAllocator();
    info->custom_free = ta->custom_free;
    info->custom_data = ta->data;
  } else {
    info->custom_free = nullptr;
  }
  info->relocated = relocated;
  info->handle_count = 0;
  info->function_backup_size = function_backup_size;
  int orig_prot = PROT_READ | PROT_EXEC;
  bool exec = false;
  if (znn::process::findMemoryProtection(reinterpret_cast<uintptr_t>(address),
                                         function_backup_size, &orig_prot,
                                         &exec) &&
      exec) {
    detail::g_hook_orig_prot[address] = orig_prot;
  }
  Memory::Copy(info->function_backup, address, function_backup_size);
  hooks_.emplace(address, info);
  return info;
}

HookHandleExt* HookInfo::NewHookHandle(func_t hook, RegisterHandler pre_handler,
                                       RegisterHandler post_handler, void* data,
                                       func_t* user_backup_addr) {
  detail::t_memory_protect_failed = false;
  ScopedWritableAllocatedMemory unused(custom_free ? nullptr : trampoline);
  if (detail::t_memory_protect_failed) {
    SET_ERROR("Failed to make trampoline writable");
    return nullptr;
  }

  auto* td = GetTrampolineData();
  auto* new_handle = new HookHandleExt(this, address, hook, pre_handler,
                                       post_handler, data, user_backup_addr);

  handle_count++;

  if (root_handle) {
    auto backup = relocated;
    for (auto* handle = root_handle; handle; handle = handle->next_) {
      if (handle->hook_) {
        backup = handle->hook_;
      }
      if (!handle->next_) {
        handle->next_ = new_handle;
        new_handle->previous_ = handle;
        break;
      }
    }

    new_handle->backup_ = backup;

    if (user_backup_addr) {
      __atomic_store_n(user_backup_addr, backup, __ATOMIC_RELEASE);
    }

    if (hook) {
      if (td->hook)
        td->hook = hook;
      else
        td->backup = hook;
    } else {
      td->hook = nullptr;
      td->backup = backup;
      if (post_handler) td->post_handlers++;
    }
  } else {
    root_handle = new_handle;
    td->root_handle = new_handle;
    new_handle->backup_ = relocated;

    if (STORE_RETURN_ADDRESS_BY_TLS && post_handler != nullptr &&
        pthread_key_create(&td->tls_key, nullptr) == 0) {
      td->getspecific = pthread_getspecific;
      td->setspecific = pthread_setspecific;
    }

    if (user_backup_addr) {
      __atomic_store_n(user_backup_addr, relocated, __ATOMIC_RELEASE);
    }

    td->backup = relocated;
    if (hook) {
      td->hook = hook;
    } else if (post_handler) {
      td->post_handlers = 1;
    }

    __atomic_store_n(&td->enabled, true, __ATOMIC_RELEASE);
  }

  __atomic_thread_fence(__ATOMIC_RELEASE);
  return new_handle;
}

TrampolineData* HookInfo::GetTrampolineData() const {
  return Trampoline::GetTrampolineData(trampoline);
}

void HookInfo::Unhook(bool initialized) {
  if (initialized && function_backup_size > 0) {
    (void)detail::writeTargetCode(address, function_backup,
                                  function_backup_size, true);
  }

  if (auto* td = GetTrampolineData(); td && td->getspecific) {
    pthread_key_delete(td->tls_key);
  }

  if (!initialized || znn::process::isSingleThreadedSelf()) {
    if (custom_free) {
      custom_free(trampoline, custom_data);
    } else {
      Memory::Free(trampoline);
    }
    Memory::Free(relocated);
  }
  detail::g_hook_orig_prot.erase(address);
  hooks_.erase(address);
}

HookHandleExt::HookHandleExt(HookInfo* info, func_t address, func_t hook,
                             RegisterHandler pre_handler,
                             RegisterHandler post_handler, void* data,
                             func_t* user_backup_addr)
    : HookHandle(),
      info_(info),
      previous_(nullptr),
      next_(nullptr),
      hook_(hook),
      pre_handler_(pre_handler),
      post_handler_(post_handler),
      data_(data),
      user_backup_addr_(user_backup_addr),
      enabled_(true) {
  address_ = address;
}

bool HookHandleExt::SetEnabledExt(bool enabled) {
  auto old = enabled_;
  enabled_ = enabled;
  return old;
}

bool HookHandleExt::SetEnabledAllExt(bool enabled) {
  auto* info = info_;
  if (!info) [[unlikely]]
    return false;

  detail::t_memory_protect_failed = false;
  ScopedWritableAllocatedMemory unused(info->custom_free ? nullptr
                                                         : info->trampoline);
  if (detail::t_memory_protect_failed) return false;
  auto* td = info->GetTrampolineData();
  auto old = td->enabled;
  __atomic_store_n(&td->enabled, enabled, __ATOMIC_RELEASE);
  return old;
}

void HookHandleExt::UpdateBackup(func_t new_backup) {
  if (user_backup_addr_) [[likely]] {
    if (__atomic_load_n(user_backup_addr_, __ATOMIC_ACQUIRE) == backup_)
        [[likely]] {
      __atomic_store_n(user_backup_addr_, new_backup, __ATOMIC_RELEASE);
    } else {
      user_backup_addr_ = nullptr;
    }
  }
  backup_ = new_backup;
}

bool HookHandleExt::UnhookExt() {
  auto* info = info_;
  if (!info) [[unlikely]] {
    return false;
  }

  if (info->handle_count == 1) {
    if (info->function_backup_size > 0) {
      if (!detail::writeTargetCode(info->address, info->function_backup,
                                   info->function_backup_size, true)) {
        SET_ERROR("Failed to restore function prologue");
        return false;
      }
      info->function_backup_size = 0;
    }
    {
      detail::t_memory_protect_failed = false;
      ScopedWritableAllocatedMemory unused(
          info->custom_free ? nullptr : info->trampoline);
      if (!detail::t_memory_protect_failed) {
        auto* td = info->GetTrampolineData();
        __atomic_store_n(&td->enabled, false, __ATOMIC_RELEASE);
        __atomic_store_n(&td->root_handle, static_cast<HookHandleExt*>(nullptr),
                         __ATOMIC_RELEASE);
      }
    }
    info->Unhook();
    delete this;
    delete info;
    return true;
  }

  detail::t_memory_protect_failed = false;
  ScopedWritableAllocatedMemory unused(info->custom_free ? nullptr
                                                         : info->trampoline);
  if (detail::t_memory_protect_failed) {
    SET_ERROR("Failed to make trampoline writable for unhook");
    return false;
  }
  info->handle_count--;
  auto* td = info->GetTrampolineData();

  if (post_handler_) {
    td->post_handlers--;
  }
  if (info->root_handle == this) {
    info->root_handle = next_;
    td->root_handle = next_;
  }
  func_t previous_hook = nullptr;
  for (auto* handle = previous_; handle; handle = handle->previous_) {
    if (!handle->hook_) continue;
    previous_hook = handle->hook_;
    break;
  }
  auto new_backup = previous_hook ? previous_hook : info->relocated;
  for (auto* handle = next_; handle; handle = handle->next_) {
    handle->UpdateBackup(new_backup);
    if (handle->hook_) break;
  }
  if (hook_) {
    if (td->hook == hook_) {
      td->hook = previous_hook;
    }
    if (td->backup == hook_) {
      td->backup = new_backup;
    }
  }
  if (previous_) {
    previous_->next_ = next_;
  }
  if (next_) {
    next_->previous_ = previous_;
  }
  info_ = nullptr;
  delete this;
  return true;
}

bool HookHandleExt::UnhookAllExt() {
  auto* info = info_;
  if (!info) [[unlikely]] {
    return false;
  }

  if (info->function_backup_size > 0) {
    if (!detail::writeTargetCode(info->address, info->function_backup,
                                 info->function_backup_size, true)) {
      SET_ERROR("Failed to restore function prologue");
      return false;
    }
    info->function_backup_size = 0;
    detail::t_memory_protect_failed = false;
    ScopedWritableAllocatedMemory unused(info->custom_free ? nullptr
                                                           : info->trampoline);
    if (!detail::t_memory_protect_failed) {
      auto* td = info->GetTrampolineData();
      __atomic_store_n(&td->enabled, false, __ATOMIC_RELEASE);
      __atomic_store_n(&td->root_handle, static_cast<HookHandleExt*>(nullptr),
                       __ATOMIC_RELEASE);
    }
  }
  info->Unhook();
  for (auto* handle = info->root_handle; handle;) {
    auto* next = handle->next_;
    delete handle;
    handle = next;
  }
  delete info;
  return true;
}

[[gnu::visibility("default"), maybe_unused]] bool HookHandle::SetEnabled(
    bool enabled) {
  return reinterpret_cast<HookHandleExt*>(this)->SetEnabledExt(enabled);
}

[[gnu::visibility("default"), maybe_unused]] bool HookHandle::SetEnabledAll(
    bool enabled) {
  return reinterpret_cast<HookHandleExt*>(this)->SetEnabledAllExt(enabled);
}

[[gnu::visibility("default"), maybe_unused]] bool HookHandle::Unhook() {
  HookLocker locker;
  ClearError();
  return reinterpret_cast<HookHandleExt*>(this)->UnhookExt();
}

[[gnu::visibility("default"), maybe_unused]] bool HookHandle::UnhookAll() {
  HookLocker locker;
  ClearError();
  return reinterpret_cast<HookHandleExt*>(this)->UnhookAllExt();
}

}  // namespace rv64hook

#pragma clang diagnostic pop
