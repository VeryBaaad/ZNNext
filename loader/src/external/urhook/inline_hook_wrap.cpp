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

// clang-format off
#include <sys/mman.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>
#include <vector>

#include <ur/assembler.h>
#include <ur/disassembler.h>
#include <ur/inline_hook.h>
#include <ur/memory.h>

#include "hook/prologue_checks.h"
#include "process/self.h"
#include "urhook_exception_compat.h"

namespace {
std::mutex g_znn_urhook_alloc_mutex;
std::map<void*, size_t> g_znn_urhook_allocs;
std::set<void*> g_znn_urhook_pinned;
thread_local uintptr_t t_znn_urhook_disasm_floor = 0;

class BoundedDisassembler : public ur::disassembler::Disassembler {
 public:
  explicit BoundedDisassembler(
      std::unique_ptr<ur::disassembler::Disassembler> inner)
      : inner_(std::move(inner)) {}

  std::vector<ur::disassembler::Instruction> Disassemble(
      uint64_t address, const uint8_t* code, size_t size,
      size_t count) override {
    if (!inner_ || !code || size == 0) return {};
    if (t_znn_urhook_disasm_floor != 0 &&
        static_cast<uintptr_t>(address) < t_znn_urhook_disasm_floor) {
      return {};
    }
    const size_t safe_span = znn::process::queryExecutableSpan(
        static_cast<uintptr_t>(address), size);
    const size_t bounded = safe_span & ~static_cast<size_t>(3);
    if (bounded == 0) return {};
    return inner_->Disassemble(address, code, bounded, count);
  }

 private:
  std::unique_ptr<ur::disassembler::Disassembler> inner_;
};
}  // namespace

namespace ur::disassembler {
static inline std::unique_ptr<Disassembler>
CreateBoundedAArch64Disassembler() {
  return std::unique_ptr<Disassembler>(
      new BoundedDisassembler(CreateAArch64Disassembler()));
}
}  // namespace ur::disassembler

static inline void* znn_urhook_mmap(void* addr, size_t length, int prot,
                                    int flags, int fd, off_t offset) {
  if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
    prot &= ~PROT_EXEC;
  }
  void* mapped = ::mmap(addr, length, prot, flags, fd, offset);
  if (mapped != MAP_FAILED) {
    std::lock_guard<std::mutex> lk(g_znn_urhook_alloc_mutex);
    g_znn_urhook_allocs[mapped] = length;
  }
  return mapped;
}

static inline int znn_urhook_munmap(void* addr, size_t length) {
  {
    std::lock_guard<std::mutex> lk(g_znn_urhook_alloc_mutex);
    if (g_znn_urhook_pinned.find(addr) != g_znn_urhook_pinned.end()) {
      return 0;
    }
    g_znn_urhook_allocs.erase(addr);
  }
  return ::munmap(addr, length);
}

namespace {
bool znnUrhookWriteCode(uintptr_t address, const uint8_t* patch_code,
                        size_t patch_size, bool is_unhook) {
  if (address == 0 || !patch_code || patch_size == 0) return false;
  int orig_prot = PROT_READ | PROT_EXEC;
  bool exec = false;
  if (!znn::process::findMemoryProtection(address, patch_size, &orig_prot,
                                          &exec) ||
      !exec) {
    return false;
  }
  return znn::process::writeCodeBytes(address, patch_code, patch_size,
                                      orig_prot, is_unhook);
}
}  // namespace

namespace ur::memory {
static inline bool znn_urhook_atomic_patch(uintptr_t address,
                                           const uint8_t* patch_code,
                                           size_t patch_size) {
  return znnUrhookWriteCode(address, patch_code, patch_size, false);
}
}  // namespace ur::memory

#define mmap znn_urhook_mmap
#define munmap znn_urhook_munmap
#define atomic_patch znn_urhook_atomic_patch
#define CreateAArch64Disassembler CreateBoundedAArch64Disassembler
#include "src/src/inline_hook.cpp"
#undef CreateAArch64Disassembler
#undef atomic_patch
#undef munmap
#undef mmap
// clang-format on

namespace {

bool protectAligned(void* addr, size_t size, int prot) {
  if (!addr || size == 0) return false;
  uintptr_t start = 0;
  size_t len = 0;
  if (!znn::process::computePageRange(reinterpret_cast<uintptr_t>(addr), size,
                                      &start, &len)) {
    return false;
  }
  return mprotect(reinterpret_cast<void*>(start), len, prot) == 0;
}

void pinAllocation(void* addr) {
  if (!addr) return;
  std::lock_guard<std::mutex> lk(g_znn_urhook_alloc_mutex);
  g_znn_urhook_pinned.insert(addr);
}

size_t lookupAllocSize(void* addr, size_t fallback) {
  if (!addr) return fallback;
  std::lock_guard<std::mutex> lk(g_znn_urhook_alloc_mutex);
  const auto it = g_znn_urhook_allocs.find(addr);
  if (it != g_znn_urhook_allocs.end() && it->second >= fallback) {
    return it->second;
  }
  return fallback;
}

size_t trampolineRegionSize(const ur::inline_hook::HookInfo& info) {
  const size_t min_size =
      info.backup_size + ur::assembler::Assembler::ABS_JUMP_SIZE;
  return lookupAllocSize(info.trampoline, min_size);
}

size_t detourStubRegionSize(const ur::inline_hook::HookInfo& info) {
  const size_t min_size = info.detour_stub_size
                              ? info.detour_stub_size
                              : ur::assembler::Assembler::ABS_JUMP_SIZE;
  return lookupAllocSize(info.detour_stub, min_size);
}

bool hasEnabledEntry(const ur::inline_hook::HookInfo& info) {
  for (const auto& entry : info.entries) {
    if (entry.is_enabled) return true;
  }
  return false;
}

bool validateTargetPrologue(uintptr_t target) {
  if ((target & 3u) != 0) return false;
  // Cover 20B patch + 4B ADRP pair lookahead at +16.
  constexpr size_t kValidateBytes = ur::assembler::Assembler::ABS_JUMP_SIZE + 4;
  const size_t span = znn::process::queryExecutableSpan(target, kValidateBytes);
  const size_t aligned_span = span & ~static_cast<size_t>(3);
  if (aligned_span < kValidateBytes) return false;

  const auto* words = reinterpret_cast<const uint32_t*>(target);
  const size_t patch_words =
      ur::assembler::Assembler::ABS_JUMP_SIZE / sizeof(uint32_t);
  for (size_t i = 0; i < patch_words; ++i) {
    const uint32_t w = words[i];
    // Conditional branches (B.cond, CBZ/CBNZ, TBZ/TBNZ) are mis-relocated by
    // urhook's trampoline builder; reject them safely before patching.
    if ((w & 0xFE000000u) == 0x54000000u || (w & 0x7E000000u) == 0x34000000u ||
        (w & 0x7E000000u) == 0x36000000u) {
      return false;
    }
    // Reject B / BL jumping back into the stolen [0, 20) window.
    if ((w & 0x7C000000u) == 0x14000000u) {
      int32_t imm26 = static_cast<int32_t>(w << 6) >> 4;
      const intptr_t dst_off = static_cast<intptr_t>(i * 4) + imm26;
      if (dst_off >= 0 && dst_off < static_cast<intptr_t>(patch_words * 4)) {
        return false;
      }
    }
    // PC-relative load-literal encodings other than 32/64-bit GPR LDR.
    if ((w & 0x3B000000u) == 0x18000000u && (w & 0xBF000000u) != 0x18000000u) {
      return false;
    }
    // Screen ADRP + next instruction (`words[i + 1]`): urhook's ADRP+LDR/STR
    // fusion only handles unsigned 32/64-bit GPR LDR (load, not store) where
    // Rt == Rd_adrp and Rn == Rd_adrp; reject register-offset LDR/STR
    // (0x38200800) and STR Xn, [Xn, #off] as well.
    if ((w & 0x9F000000u) == 0x90000000u) {
      const uint32_t rd_adrp = w & 0x1Fu;
      const uint32_t next = words[i + 1];
      const uint32_t rn_next = (next >> 5) & 0x1Fu;
      const uint32_t rt_next = next & 0x1Fu;
      const bool is_add_imm = (next & 0x7F800000u) == 0x11000000u;
      const bool is_ls_uimm = (next & 0x3B000000u) == 0x39000000u;
      const bool is_ls_reg = (next & 0x3B200800u) == 0x38200800u;
      if (is_ls_reg && rn_next == rd_adrp) {
        return false;
      }
      if (is_ls_uimm && rn_next == rd_adrp) {
        const uint32_t opc = (next >> 22) & 3u;
        const bool is_gpr_load_32_64 =
            (next & 0x04000000u) == 0 &&
            ((next >> 30) == 2u || (next >> 30) == 3u) && opc == 1u;
        if (!is_gpr_load_32_64 || rt_next != rd_adrp) return false;
      } else if (is_add_imm && rn_next == rd_adrp) {
        if (rt_next != rd_adrp) return false;
      }
    }
    // urhook's trampoline tail jump and literal/ADRP relocations clobber X16;
    // reject any prologue instruction that reads or writes X16.
    if (znn::hook::prologue::isArm64InsnTouchingGpr(w, 16u)) {
      return false;
    }
    if (znn::hook::prologue::isArm64Trap(w)) {
      return false;
    }
    // Do not allow patching past an early RET/RETAA/RETAB, unconditional B, or
    // indirect tail-call BR/BRAA*/BRAB*.
    if (i + 1 < patch_words &&
        znn::hook::prologue::isArm64EarlyTerminatorOrTrap(w)) {
      return false;
    }
  }
  if (!znn::process::checkArm64RelocatedBtiSafety(
          target, patch_words * sizeof(uint32_t))) {
    return false;
  }
  const long raw_ps = sysconf(_SC_PAGESIZE);
  const uintptr_t ps = (raw_ps > 0 && (raw_ps & (raw_ps - 1)) == 0)
                           ? static_cast<uintptr_t>(raw_ps)
                           : 4096u;
  const uintptr_t first_page = target & ~(ps - 1);
  for (size_t cand_bytes : {4u, 8u, 12u, 16u}) {
    if (((target + cand_bytes) & ~(ps - 1)) != first_page &&
        !znn::process::checkArm64RelocatedBtiSafety(target, cand_bytes)) {
      return false;
    }
  }
  if ((words[patch_words - 1] & 0x9F000000u) == 0x90000000u &&
      aligned_span >= 24u &&
      !znn::process::checkArm64RelocatedBtiSafety(target, 24u)) {
    return false;
  }
  return true;
}

}  // namespace

extern "C" void znn_urhook_evict_target(uintptr_t target) {
  using namespace ur::inline_hook;
  std::lock_guard<std::mutex> lock(g_hooks_mutex);
  const auto it = g_hooks.find(target);
  if (it == g_hooks.end()) return;
  {
    HookInfo& info = *it->second;
    std::lock_guard<std::mutex> info_lock(info.info_mutex);
    pinAllocation(info.trampoline);
    pinAllocation(info.detour_stub);
    info.entries.clear();
    std::vector<uint8_t>().swap(info.original_code);
    info.backup_size = 0;
    info.patch_size_at_target = 0;
  }
  g_hooks.erase(it);
}

extern "C" bool znn_urhook_prepare_create(uintptr_t target) {
  using namespace ur::inline_hook;
  if (!validateTargetPrologue(target)) return false;
  t_znn_urhook_disasm_floor = target;

  std::lock_guard<std::mutex> lock(g_hooks_mutex);
  const auto it = g_hooks.find(target);
  if (it == g_hooks.end()) return true;

  bool need_evict = false;
  {
    HookInfo& info = *it->second;
    std::lock_guard<std::mutex> info_lock(info.info_mutex);
    if (hasEnabledEntry(info)) return false;
    if (!znn::process::isSingleThreadedSelf()) return false;

    if (info.backup_size == 0 || info.original_code.size() < info.backup_size ||
        memcmp(reinterpret_cast<const void*>(target), info.original_code.data(),
               info.backup_size) != 0) {
      if (info.backup_size != 0) {
        pinAllocation(info.trampoline);
        pinAllocation(info.detour_stub);
      } else {
        if (info.trampoline) {
          znn_urhook_munmap(info.trampoline, trampolineRegionSize(info));
          info.trampoline = nullptr;
        }
        if (info.detour_stub) {
          znn_urhook_munmap(info.detour_stub, detourStubRegionSize(info));
          info.detour_stub = nullptr;
        }
      }
      info.entries.clear();
      std::vector<uint8_t>().swap(info.original_code);
      info.backup_size = 0;
      info.patch_size_at_target = 0;
      need_evict = true;
    } else {
      info.entries.clear();
      if (info.detour_stub) {
        if (!protectAligned(info.detour_stub, detourStubRegionSize(info),
                            PROT_READ | PROT_WRITE)) {
          return false;
        }
      }
    }
  }
  if (need_evict) {
    g_hooks.erase(it);
  }
  return true;
}

extern "C" void znn_urhook_clear_disasm_floor() {
  t_znn_urhook_disasm_floor = 0;
}

extern "C" void znn_urhook_restore_stub_rx(uintptr_t target) {
  using namespace ur::inline_hook;
  t_znn_urhook_disasm_floor = 0;
  std::lock_guard<std::mutex> lock(g_hooks_mutex);
  const auto it = g_hooks.find(target);
  if (it == g_hooks.end()) return;

  HookInfo& info = *it->second;
  std::lock_guard<std::mutex> info_lock(info.info_mutex);
  if (info.detour_stub) {
    const size_t stub_size = detourStubRegionSize(info);
    __builtin___clear_cache(
        reinterpret_cast<char*>(info.detour_stub),
        reinterpret_cast<char*>(info.detour_stub) + stub_size);
    protectAligned(info.detour_stub, stub_size, PROT_READ | PROT_EXEC);
  }
}

extern "C" void znn_urhook_abort_unactivated(uintptr_t target) {
  using namespace ur::inline_hook;
  t_znn_urhook_disasm_floor = 0;
  std::lock_guard<std::mutex> lock(g_hooks_mutex);
  const auto it = g_hooks.find(target);
  if (it == g_hooks.end()) return;

  bool should_erase = false;
  {
    HookInfo& info = *it->second;
    std::lock_guard<std::mutex> info_lock(info.info_mutex);
    if (hasEnabledEntry(info)) return;
    if (info.trampoline) {
      znn_urhook_munmap(info.trampoline, trampolineRegionSize(info));
      info.trampoline = nullptr;
    }
    if (info.detour_stub) {
      znn_urhook_munmap(info.detour_stub, detourStubRegionSize(info));
      info.detour_stub = nullptr;
    }
    info.entries.clear();
    std::vector<uint8_t>().swap(info.original_code);
    info.backup_size = 0;
    info.patch_size_at_target = 0;
    should_erase = true;
  }
  if (should_erase) {
    g_hooks.erase(it);
  }
}

extern "C" bool znn_urhook_activate_wx(uintptr_t target, void* callback,
                                       bool enable_now) {
  using namespace ur::inline_hook;
  std::lock_guard<std::mutex> lock(g_hooks_mutex);
  const auto it = g_hooks.find(target);
  if (it == g_hooks.end()) return false;

  HookInfo& info = *it->second;
  std::lock_guard<std::mutex> info_lock(info.info_mutex);
  const bool already_active = hasEnabledEntry(info);
  auto clearUnpatchedBackup = [&]() {
    if (!already_active && enable_now) {
      std::vector<uint8_t>().swap(info.original_code);
      info.backup_size = 0;
      info.patch_size_at_target = 0;
    }
  };
  if (!info.trampoline || info.backup_size == 0 ||
      info.original_code.size() < info.backup_size) {
    clearUnpatchedBackup();
    return false;
  }

  const size_t required_patch = info.patch_size_at_target > 0
                                    ? info.patch_size_at_target
                                    : info.backup_size;
  if (required_patch > 4 && !znn::process::isSingleThreadedSelf()) {
    clearUnpatchedBackup();
    return false;
  }

  if (already_active && !znn::process::isSingleThreadedSelf()) {
    return false;
  }

  if (info.detour_stub) {
    const size_t stub_size = detourStubRegionSize(info);
    if (!protectAligned(info.detour_stub, stub_size, PROT_READ | PROT_WRITE)) {
      clearUnpatchedBackup();
      return false;
    }
    const uintptr_t detour_target =
        enable_now ? reinterpret_cast<uintptr_t>(callback)
                   : reinterpret_cast<uintptr_t>(info.trampoline);
    const bool updated = update_detour_stub(info, detour_target);
    const size_t final_stub_size = detourStubRegionSize(info);
    __builtin___clear_cache(
        reinterpret_cast<char*>(info.detour_stub),
        reinterpret_cast<char*>(info.detour_stub) + final_stub_size);
    const bool restored_rx = protectAligned(info.detour_stub, final_stub_size,
                                            PROT_READ | PROT_EXEC);
    if (!updated || !restored_rx) {
      clearUnpatchedBackup();
      return false;
    }
  }

  const size_t tramp_size = trampolineRegionSize(info);
  __builtin___clear_cache(
      reinterpret_cast<char*>(info.trampoline),
      reinterpret_cast<char*>(info.trampoline) + tramp_size);
  if (!protectAligned(info.trampoline, tramp_size, PROT_READ | PROT_EXEC)) {
    clearUnpatchedBackup();
    return false;
  }

  if (!enable_now) return true;

#if defined(__aarch64__)
  // urhook's trampoline jumps back to `target + info.backup_size` via BR X16.
  // Clear PROT_BTI across the continuation landing page BEFORE patching target
  // so concurrent threads cannot hit SIGILL during the activation window.
  const size_t cont_span =
      std::max(info.patch_size_at_target, info.backup_size) + 4;
  int cont_prot = 0;
  bool cont_exec = false;
  bool cleared_cont_bti = false;
  if (znn::process::findMemoryProtection(target, cont_span, &cont_prot,
                                         &cont_exec, false) &&
      cont_exec) {
    (void)znn::process::recordCodeEntryBti(target);
    cleared_cont_bti = znn::process::applyCodePageProtection(
        target, cont_span, cont_prot, false, false);
  }
#endif

  bool patched = false;
  if (info.detour_stub && !info.target_patch_code.empty()) {
    patched = patch_target_with_code(target, info.target_patch_code);
  } else {
    patched = patch_target(target, reinterpret_cast<uintptr_t>(callback));
  }
  if (!patched) {
#if defined(__aarch64__)
    if (cleared_cont_bti) {
      (void)znn::process::applyCodePageProtection(target, cont_span, cont_prot,
                                                  true, false);
    }
#endif
    // Target was never patched; clear backup metadata so Hook::~Hook() will
    // not execute restore_target() over an untouched function prologue.
    clearUnpatchedBackup();
    return false;
  }

  const size_t verify_len =
      info.patch_size_at_target > 0
          ? std::min(info.patch_size_at_target, info.original_code.size())
          : info.original_code.size();
  if (verify_len == 0 || memcmp(reinterpret_cast<const void*>(target),
                                info.original_code.data(), verify_len) == 0) {
#if defined(__aarch64__)
    if (cleared_cont_bti) {
      (void)znn::process::applyCodePageProtection(target, cont_span, cont_prot,
                                                  true, false);
    }
#endif
    clearUnpatchedBackup();
    return false;
  }

  pinAllocation(info.trampoline);
  pinAllocation(info.detour_stub);

  bool matched = false;
  for (auto& entry : info.entries) {
    if (entry.callback == reinterpret_cast<Hook::Callback>(callback)) {
      entry.is_enabled = true;
      matched = true;
      break;
    }
  }
  if (!matched && !info.entries.empty()) {
    info.entries.front().callback = reinterpret_cast<Hook::Callback>(callback);
    info.entries.front().is_enabled = true;
  }
  return true;
}

extern "C" bool znn_urhook_disable_wx(uintptr_t target) {
  using namespace ur::inline_hook;
  if (!znn::process::isSingleThreadedSelf()) return false;

  std::lock_guard<std::mutex> lock(g_hooks_mutex);
  const auto it = g_hooks.find(target);
  if (it == g_hooks.end()) return false;

  HookInfo& info = *it->second;
  std::lock_guard<std::mutex> info_lock(info.info_mutex);
  if (info.backup_size == 0 || info.original_code.size() < info.backup_size) {
    return false;
  }
  const size_t restore_size =
      info.patch_size_at_target > 0
          ? std::min(info.patch_size_at_target, info.original_code.size())
          : info.backup_size;
  if (restore_size == 0) return false;
  if (!znnUrhookWriteCode(info.target_address, info.original_code.data(),
                          restore_size, true)) {
    return false;
  }
  if (memcmp(reinterpret_cast<const void*>(target), info.original_code.data(),
             restore_size) != 0) {
    return false;
  }
  for (auto& entry : info.entries) {
    entry.is_enabled = false;
  }
  return true;
}
