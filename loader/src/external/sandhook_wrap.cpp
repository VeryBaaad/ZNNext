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

#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <list>
#include <mutex>
#include <new>

#include "code_buffer.h"
#include "hook.h"
#include "lock.h"
#include "platform.h"
#include "sandhook_native.h"

#if defined(__aarch64__)
#include "assembler_arm64.h"
#include "code_relocate_arm64.h"
#elif defined(__arm__)
#include "assembler_arm32.h"
#include "code_relocate_arm32.h"
#endif

using ZnnSandHookWriteCodeFn = bool (*)(uintptr_t code_addr, const void* data,
                                        size_t len, void* ctx);

namespace {

constexpr U32 kMinBackupBufferBytes = 256u;

struct FallbackRxPage {
  void* ptr = nullptr;
  size_t len = 0;
};

thread_local std::atomic<uintptr_t>* t_active_backup_slot = nullptr;
thread_local uintptr_t t_active_thumb_bit = 0;
thread_local FallbackRxPage t_fallback_rx_page{};

size_t osPageSize() {
  const long raw_ps = sysconf(_SC_PAGESIZE);
  return (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
             ? static_cast<size_t>(raw_ps)
             : 4096u;
}

class InterceptingBackupBuffer : public SandHook::Assembler::CodeBuffer {
 public:
  explicit InterceptingBackupBuffer(SandHook::Assembler::CodeBuffer* inner)
      : inner_(inner) {}

  void* GetBuffer(U32 bufferSize) override {
    const U32 clamped_size = std::max<U32>(bufferSize, kMinBackupBufferBytes);
    void* buf = inner_ ? inner_->GetBuffer(clamped_size) : nullptr;
    if (!buf) {
      const size_t ps = osPageSize();
      const size_t map_len =
          (static_cast<size_t>(clamped_size) + ps - 1u) & ~(ps - 1u);
      void* page = mmap(nullptr, map_len, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (page != MAP_FAILED) {
        std::memset(page, 0, map_len);
        t_fallback_rx_page = FallbackRxPage{page, map_len};
        buf = page;
      }
    }
    if (buf && t_active_backup_slot) {
      uintptr_t expected = 0;
      const uintptr_t candidate =
          reinterpret_cast<uintptr_t>(buf) | t_active_thumb_bit;
      (void)t_active_backup_slot->compare_exchange_strong(
          expected, candidate, std::memory_order_release,
          std::memory_order_relaxed);
    }
    return buf;
  }

  void ResetLastBufferSize(U32 size) override {
    if (inner_ && !t_fallback_rx_page.ptr) {
      inner_->ResetLastBufferSize(std::max<U32>(size, kMinBackupBufferBytes));
    }
  }

 private:
  SandHook::Assembler::CodeBuffer* inner_;
};

class StagingOriginBuffer : public SandHook::Assembler::CodeBuffer {
 public:
  void* GetBuffer(U32 bufferSize) override {
    if (bufferSize == 0 || bufferSize > sizeof(storage_)) return nullptr;
    committed_size_ = bufferSize;
    return storage_;
  }

  const uint8_t* data() const { return storage_; }
  size_t size() const { return committed_size_; }

 private:
  alignas(16) uint8_t storage_[64]{};
  size_t committed_size_ = 0;
};

bool finalizeFallbackBackupRx() {
  if (!t_fallback_rx_page.ptr) return true;
  FlushCache(reinterpret_cast<Addr>(t_fallback_rx_page.ptr),
             static_cast<Off>(t_fallback_rx_page.len));
  if (mprotect(t_fallback_rx_page.ptr, t_fallback_rx_page.len,
               PROT_READ | PROT_EXEC) != 0) {
    munmap(t_fallback_rx_page.ptr, t_fallback_rx_page.len);
    t_fallback_rx_page = FallbackRxPage{};
    return false;
  }
  return true;
}

void discardFallbackBackupPage() {
  if (!t_fallback_rx_page.ptr) return;
  munmap(t_fallback_rx_page.ptr, t_fallback_rx_page.len);
  t_fallback_rx_page = FallbackRxPage{};
}

class SandHookBridge : public SandHook::Hook::InlineHook {
 public:
  void* Hook(void*, void*) override { return nullptr; }

  static void installOnce() {
    static std::once_flag once;
    std::call_once(once, [] {
      if (backup_buffer) {
        auto* wrapped =
            new (std::nothrow) InterceptingBackupBuffer(backup_buffer);
        if (wrapped) backup_buffer = wrapped;
      }
    });
  }

  static void* hookStaged(void* origin, void* replace,
                          std::atomic<uintptr_t>* backup_slot,
                          ZnnSandHookWriteCodeFn write_code_fn,
                          void* write_ctx) {
    if (!origin || !replace || !backup_buffer || !write_code_fn) return nullptr;
    static std::mutex s_staged_lock;
    SandHook::Utils::AutoLock lock(s_staged_lock);

#if defined(__aarch64__)
    using namespace SandHook::Assembler;
    using namespace SandHook::Asm;
    using namespace SandHook::RegistersA64;

    StagingOriginBuffer inline_buffer;
    AssemblerA64 assembler_inline(&inline_buffer);
    auto* target_addr_label = new Label();
    assembler_inline.Ldr(IP1, target_addr_label);
    assembler_inline.Br(IP1);
    assembler_inline.Emit(target_addr_label);
    assembler_inline.Emit(reinterpret_cast<Addr>(replace));
    const Addr inline_size = assembler_inline.code_container.Size();
    assembler_inline.Finish();
    if (inline_buffer.size() == 0 || inline_buffer.size() != inline_size) {
      return nullptr;
    }

    AssemblerA64 assembler_backup(backup_buffer);
    CodeRelocateA64 relocate(assembler_backup);
    void* backup = relocate.Relocate(origin, inline_size, nullptr);
    if (!backup) {
      discardFallbackBackupPage();
      return nullptr;
    }

    auto* origin_addr_label = new Label();
    assembler_backup.Ldr(IP1, origin_addr_label);
    assembler_backup.Br(IP1);
    assembler_backup.Emit(origin_addr_label);
    assembler_backup.Emit(reinterpret_cast<Addr>(origin) + inline_size);
    if (assembler_backup.code_container.Size() > kMinBackupBufferBytes) {
      discardFallbackBackupPage();
      return nullptr;
    }
    assembler_backup.Finish();

    if (!finalizeFallbackBackupRx()) {
      if (backup_slot) backup_slot->store(0, std::memory_order_release);
      return nullptr;
    }
    if (backup_slot) {
      backup_slot->store(reinterpret_cast<uintptr_t>(backup),
                         std::memory_order_release);
    }
    if (!write_code_fn(reinterpret_cast<uintptr_t>(origin),
                       inline_buffer.data(), inline_buffer.size(), write_ctx)) {
      discardFallbackBackupPage();
      if (backup_slot) backup_slot->store(0, std::memory_order_release);
      return nullptr;
    }
    t_fallback_rx_page = FallbackRxPage{};
    return backup;
#elif defined(__arm__)
    using namespace SandHook::Assembler;
    using namespace SandHook::Asm;
    using namespace SandHook::RegistersA32;

    if (!IsThumbCode(reinterpret_cast<Addr>(origin))) {
      return nullptr;
    }
    void* origin_code = GetThumbCodeAddress(origin);
    const bool change_mode = IsThumbCode(reinterpret_cast<Addr>(origin)) !=
                             IsThumbCode(reinterpret_cast<Addr>(replace));

    StagingOriginBuffer inline_buffer;
    AssemblerA32 assembler_inline(&inline_buffer);
    if (!change_mode) {
      if ((reinterpret_cast<Addr>(origin_code) & 3u) != 0) {
        assembler_inline.Nop16();
      }
      auto* target_addr_label = new Label();
      assembler_inline.Ldr(PC, target_addr_label);
      assembler_inline.Emit(target_addr_label);
      assembler_inline.Emit(reinterpret_cast<Addr>(replace));
    } else {
      assembler_inline.Mov(IP, reinterpret_cast<Addr>(replace));
      assembler_inline.Bx(IP);
    }
    const Addr inline_size = assembler_inline.code_container.Size();
    assembler_inline.Finish();
    if (inline_buffer.size() == 0 || inline_buffer.size() != inline_size) {
      return nullptr;
    }

    AssemblerA32 assembler_backup(backup_buffer);
    CodeRelocateA32 relocate(assembler_backup);
    void* backup = nullptr;
    try {
      backup = relocate.Relocate(origin, inline_size, nullptr);
    } catch (ErrorCodeException) {
      discardFallbackBackupPage();
      return nullptr;
    }
    if (!backup) {
      discardFallbackBackupPage();
      return nullptr;
    }

    auto* origin_addr_label = new Label();
    if ((reinterpret_cast<Addr>(assembler_backup.GetPC()) % 4u) != 0) {
      assembler_backup.Nop16();
    }
    assembler_backup.Ldr(PC, origin_addr_label);
    assembler_backup.Emit(origin_addr_label);
    assembler_backup.Emit(
        reinterpret_cast<Addr>(GetThumbPC(reinterpret_cast<void*>(
            reinterpret_cast<Addr>(origin_code) + relocate.cur_offset))));
    if (assembler_backup.code_container.Size() > kMinBackupBufferBytes) {
      discardFallbackBackupPage();
      return nullptr;
    }
    assembler_backup.Finish();

    void* thumb_backup = GetThumbPC(backup);
    if (!finalizeFallbackBackupRx()) {
      if (backup_slot) backup_slot->store(0, std::memory_order_release);
      return nullptr;
    }
    if (backup_slot) {
      backup_slot->store(reinterpret_cast<uintptr_t>(thumb_backup),
                         std::memory_order_release);
    }
    if (!write_code_fn(reinterpret_cast<uintptr_t>(origin_code),
                       inline_buffer.data(), inline_buffer.size(), write_ctx)) {
      discardFallbackBackupPage();
      if (backup_slot) backup_slot->store(0, std::memory_order_release);
      return nullptr;
    }
    t_fallback_rx_page = FallbackRxPage{};
    return thumb_backup;
#else
    (void)origin;
    (void)replace;
    (void)backup_slot;
    (void)write_code_fn;
    (void)write_ctx;
    return nullptr;
#endif
  }
};

}  // namespace

extern "C" void znn_sandhook_install_backup_interceptor() {
  SandHookBridge::installOnce();
}

extern "C" void* znn_sandhook_inline_hook_capturing_backup(
    void* origin, void* replace, std::atomic<uintptr_t>* backup_slot,
    uintptr_t thumb_bit, ZnnSandHookWriteCodeFn write_code_fn,
    void* write_ctx) {
  SandHookBridge::installOnce();
  struct Scope {
    Scope(std::atomic<uintptr_t>* slot, uintptr_t bit) {
      t_active_backup_slot = slot;
      t_active_thumb_bit = bit;
      t_fallback_rx_page = FallbackRxPage{};
    }
    ~Scope() {
      t_active_backup_slot = nullptr;
      t_active_thumb_bit = 0;
      t_fallback_rx_page = FallbackRxPage{};
    }
  } scope(backup_slot, thumb_bit);
  return SandHookBridge::hookStaged(origin, replace, backup_slot, write_code_fn,
                                    write_ctx);
}
