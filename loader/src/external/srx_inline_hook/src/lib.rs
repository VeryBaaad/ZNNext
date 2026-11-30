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

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering, fence};

use srx_inline_hook::{Errno, HookMode, HookStub, hook_with_orig, init, unhook};

mod libc {
    use std::ffi::{c_int, c_long, c_void};

    pub const PROT_READ: c_int = 0x1;
    pub const PROT_WRITE: c_int = 0x2;
    pub const PROT_EXEC: c_int = 0x4;
    pub const MAP_PRIVATE: c_int = 0x02;
    pub const MAP_ANONYMOUS: c_int = 0x20;
    pub const MAP_FAILED: *mut c_void = usize::MAX as *mut c_void;

    unsafe extern "C" {
        pub fn getpagesize() -> c_int;
        pub fn mmap(
            addr: *mut c_void,
            length: usize,
            prot: c_int,
            flags: c_int,
            fd: c_int,
            offset: c_long,
        ) -> *mut c_void;
        pub fn mprotect(addr: *mut c_void, len: usize, prot: c_int) -> c_int;
        pub fn munmap(addr: *mut c_void, len: usize) -> c_int;
    }
}

#[repr(C)]
struct GateControl {
    ready_repl: AtomicUsize,
    orig_cell: *const c_void,
}

struct GatePage {
    ptr: *mut c_void,
    len: usize,
}

impl GatePage {
    fn alloc_for(ctrl: *const GateControl) -> Option<Self> {
        let raw_ps = unsafe { libc::getpagesize() };
        let len = if raw_ps > 0 {
            raw_ps as usize
        } else {
            4096usize
        };
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return None;
        }
        if !unsafe { emit_gate_stub(mapped.cast::<u8>(), ctrl as usize) } {
            unsafe { libc::munmap(mapped, len) };
            return None;
        }
        if unsafe { libc::mprotect(mapped, len, libc::PROT_READ | libc::PROT_EXEC) } != 0 {
            unsafe { libc::munmap(mapped, len) };
            return None;
        }
        Some(Self { ptr: mapped, len })
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn emit_gate_stub(dst: *mut u8, ctrl_addr: usize) -> bool {
    unsafe extern "C" {
        fn __clear_cache(start: *mut c_void, end: *mut c_void);
    }
    let words: [u32; 6] = [
        0xD503_245F, // bti c
        0x5800_00B0, // ldr x16, #20
        0xC8DF_FE11, // ldar x17, [x16]
        0xB500_0051, // cbnz x17, #8
        0xF940_0611, // ldr x17, [x16, #8]
        0xD61F_0220, // br x17
    ];
    unsafe {
        ptr::copy_nonoverlapping(words.as_ptr().cast::<u8>(), dst, 24);
        let ctrl_u64 = ctrl_addr as u64;
        ptr::copy_nonoverlapping(
            (&raw const ctrl_u64).cast::<u8>(),
            dst.add(24),
            size_of::<u64>(),
        );
        __clear_cache(dst.cast::<c_void>(), dst.add(32).cast::<c_void>());
    }
    true
}

#[cfg(target_arch = "x86_64")]
unsafe fn emit_gate_stub(dst: *mut u8, ctrl_addr: usize) -> bool {
    let mut code = [0u8; 29];
    code[0..4].copy_from_slice(&[0xF3, 0x0F, 0x1E, 0xFA]); // endbr64
    code[4] = 0x49;
    code[5] = 0xBA;
    code[6..14].copy_from_slice(&(ctrl_addr as u64).to_le_bytes()); // movabs r10, ctrl_addr
    code[14..17].copy_from_slice(&[0x4D, 0x8B, 0x1A]); // mov r11, [r10]
    code[17..20].copy_from_slice(&[0x4D, 0x85, 0xDB]); // test r11, r11
    code[20..22].copy_from_slice(&[0x75, 0x04]); // jnz +4
    code[22..26].copy_from_slice(&[0x4D, 0x8B, 0x5A, 0x08]); // mov r11, [r10 + 8]
    code[26..29].copy_from_slice(&[0x41, 0xFF, 0xE3]); // jmp r11
    unsafe {
        ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());
    }
    true
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
unsafe fn emit_gate_stub(_dst: *mut u8, _ctrl_addr: usize) -> bool {
    false
}

struct StubHandle {
    stub: HookStub,
    ctrl_ptr: *mut GateControl,
    gate_page: Option<GatePage>,
}

impl Drop for StubHandle {
    fn drop(&mut self) {
        if let Some(gate) = self.gate_page.take() {
            unsafe { libc::munmap(gate.ptr, gate.len) };
        }
        if !self.ctrl_ptr.is_null() {
            drop(unsafe { Box::from_raw(self.ctrl_ptr) });
            self.ctrl_ptr = ptr::null_mut();
        }
    }
}

unsafe fn read_caller_original(slot: *mut *mut c_void) -> *mut c_void {
    if slot.is_null() {
        return ptr::null_mut();
    }
    if (slot as usize).is_multiple_of(align_of::<*mut c_void>()) {
        unsafe { AtomicPtr::from_ptr(slot) }.load(Ordering::Acquire)
    } else {
        let val = unsafe { ptr::read_unaligned(slot) };
        fence(Ordering::Acquire);
        val
    }
}

unsafe fn write_caller_original(slot: *mut *mut c_void, value: *mut c_void) {
    if slot.is_null() {
        return;
    }
    if (slot as usize).is_multiple_of(align_of::<*mut c_void>()) {
        unsafe { AtomicPtr::from_ptr(slot) }.store(value, Ordering::Release);
    } else {
        fence(Ordering::Release);
        unsafe { ptr::write_unaligned(slot, value) };
    }
}

#[cfg(target_arch = "aarch64")]
fn is_arm64_insn_touching_gpr(w: u32, reg: u32) -> bool {
    if (w & 0xFFFF_F01F) == 0xD503_201F {
        let crm_op2 = (w >> 5) & 0x7F;
        if matches!(crm_op2, 8 | 10 | 12 | 14) {
            return reg == 16 || reg == 17;
        }
        if crm_op2 == 7 || (24..=31).contains(&crm_op2) {
            return reg == 30;
        }
        return false;
    }
    if (w & 0xFFFF_F000) == 0xD503_3000 {
        return false;
    }
    if (w & 0xFC00_0000) == 0x1400_0000 {
        return false;
    }
    if (w & 0xFC00_0000) == 0x9400_0000 {
        return reg == 30;
    }
    if (w & 0xFF00_0010) == 0x5400_0000 {
        return false;
    }
    let op0 = (w >> 25) & 0xF;
    let rt = w & 0x1F;
    let rn = (w >> 5) & 0x1F;
    let rt2 = (w >> 10) & 0x1F;
    let rm = (w >> 16) & 0x1F;
    if op0 == 0x2 {
        return rt == reg || rn == reg || rm == reg;
    }
    if (op0 & 0xE) == 0x8 {
        if rt == reg {
            return true;
        }
        if (w & 0x1F00_0000) == 0x1000_0000 {
            return false;
        }
        if (w & 0x1F80_0000) == 0x1280_0000 {
            return false;
        }
        if (w & 0x7F80_0000) == 0x1380_0000 && rm == reg {
            return true;
        }
        return rn == reg;
    }
    if (op0 & 0xE) == 0xA {
        if (w & 0x7E00_0000) == 0x3400_0000 || (w & 0x7E00_0000) == 0x3600_0000 {
            return rt == reg;
        }
        if (w & 0xFE00_0000) == 0xD600_0000 {
            if ((w & 0xFFFF_FC1F) == 0xD63F_0000
                || (w & 0xFFFF_F800) == 0xD73F_0800
                || (w & 0xFFFF_F81F) == 0xD63F_081F)
                && reg == 30
            {
                return true;
            }
            return rn == reg || rt == reg;
        }
        if (w & 0xFFC0_0000) == 0xD500_0000 {
            return rt == reg;
        }
        return false;
    }
    if (op0 & 0x5) == 0x4 {
        if rn == reg {
            return true;
        }
        if (w & 0x0400_0000) != 0 {
            if (w & 0x3B20_0C00) == 0x3820_0800 && rm == reg {
                return true;
            }
            if ((w & 0xBF80_0000) == 0x0C80_0000 || (w & 0xBF80_0000) == 0x0D80_0000)
                && rm != 31
                && rm == reg
            {
                return true;
            }
            return false;
        }
        if (w & 0xBFE0_0000) == 0x0820_0000 {
            return (rt | 1) == (reg | 1) || (rm | 1) == (reg | 1);
        }
        if (w & 0x3B00_0000) == 0x2800_0000 {
            return rt == reg || rt2 == reg;
        }
        if (w & 0x3B00_0000) == 0x3800_0000 || (w & 0x3B00_0000) == 0x3900_0000 {
            if rt == reg {
                return true;
            }
            if (w & 0x3B20_0000) == 0x3820_0000 && rm == reg {
                return true;
            }
            return false;
        }
        if (w & 0x3F00_0000) == 0x1800_0000 {
            return rt == reg;
        }
        return rt == reg || rm == reg || rt2 == reg;
    }
    if (op0 & 0x7) == 0x5 {
        return rt == reg || rn == reg || rm == reg || rt2 == reg;
    }
    if (op0 & 0x7) == 0x7 {
        if (w & 0x5F00_0000) == 0x1E00_0000 {
            return rt == reg || rn == reg;
        }
        if (w & 0x9FE0_0400) == 0x0E00_0400 {
            return rt == reg || rn == reg;
        }
    }
    false
}

#[cfg(target_arch = "aarch64")]
fn is_safe_aarch64_prologue(target: *const c_void) -> bool {
    let addr = target as usize;
    if !addr.is_multiple_of(4) {
        return false;
    }
    let words = target.cast::<u32>();
    for idx in 0..6usize {
        let w = unsafe { ptr::read_unaligned(words.add(idx)) };
        if is_arm64_insn_touching_gpr(w, 16) || is_arm64_insn_touching_gpr(w, 17) {
            return false;
        }
        // Reject ARMv8.8 FEAT_HBC BC.cond (upstream arm64 rewriter only handles B.cond bit 4 == 0).
        if (w & 0xFF00_0010) == 0x5400_0010 {
            return false;
        }
        // Reject SIMD/FP literal LDR and PRFM literal across all 6 relocated
        // instructions (RELOCATION_LEN = 24; upstream spills to [SP, #-0x10]).
        if (w & 0x3B00_0000) == 0x1800_0000 && (w & 0xBF00_0000) != 0x1800_0000 {
            return false;
        }
        // Reject early RET/RETAA/RETAB, unconditional B, BR/BRAA*/BRAB*, or
        // UDF/BRK/HLT anywhere inside the 6-instruction relocation window.
        if (w & 0xFFFF_FC1F) == 0xD65F_0000
            || w == 0xD65F_0BFF
            || w == 0xD65F_0FFF
            || (w & 0xFC00_0000) == 0x1400_0000
            || (w & 0xFFFF_FC1F) == 0xD61F_0000
            || (w & 0xFFFF_F81F) == 0xD61F_081F
            || (w & 0xFFFF_F800) == 0xD71F_0800
            || (w & 0xFFFF_0000) == 0x0000_0000
            || (w & 0xFFE0_001F) == 0xD420_0000
            || (w & 0xFFE0_001F) == 0xD440_0000
        {
            return false;
        }
    }
    true
}

#[cfg(target_arch = "x86_64")]
fn is_safe_prologue(target: *const c_void) -> bool {
    const MIN_OVERWRITE_LEN: usize = 14;
    const MAX_INSN_LEN: usize = 15;
    const MAX_SCAN: usize = 29;
    let b = target.cast::<u8>();
    let mut pos = 0usize;
    while pos < MIN_OVERWRITE_LEN {
        let insn_start = pos;
        let mut p = pos;
        let mut prefix_count = 0usize;
        let mut has_66 = false;
        let mut has_67 = false;
        let mut has_lock = false;
        let mut has_f2 = false;
        let mut has_f3 = false;
        let mut has_other_prefix = false;
        let mut has_rex = false;
        let mut has_rex_w = false;
        while p < MAX_SCAN {
            let pref = unsafe { ptr::read_unaligned(b.add(p)) };
            if matches!(
                pref,
                0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 | 0x2E | 0x3E | 0x26 | 0x36 | 0x64 | 0x65
            ) {
                if prefix_count >= 4 {
                    return false;
                }
                match pref {
                    0x66 => has_66 = true,
                    0x67 => has_67 = true,
                    0xF0 => has_lock = true,
                    0xF2 => has_f2 = true,
                    0xF3 => has_f3 = true,
                    _ => has_other_prefix = true,
                }
                prefix_count += 1;
                p += 1;
            } else {
                break;
            }
        }
        if has_67 {
            return false;
        }
        if p < MAX_SCAN {
            let maybe_rex = unsafe { ptr::read_unaligned(b.add(p)) };
            if (0x40..=0x4F).contains(&maybe_rex) {
                has_rex = true;
                has_rex_w = (maybe_rex & 0x08) != 0;
                p += 1;
            }
        }
        if p >= MAX_SCAN {
            return false;
        }
        let op = unsafe { ptr::read_unaligned(b.add(p)) };
        p += 1;

        // Strict 4-byte ENDBR64 (F3 0F 1E FA) only.
        if op == 0x0F && has_f3 {
            if p - insn_start == 2
                && !has_lock
                && !has_f2
                && !has_66
                && !has_other_prefix
                && !has_rex
                && p + 2 <= MAX_SCAN
            {
                let b1 = unsafe { ptr::read_unaligned(b.add(p)) };
                let b2 = unsafe { ptr::read_unaligned(b.add(p + 1)) };
                if b1 == 0x1E && b2 == 0xFA {
                    pos = p + 2;
                    continue;
                }
            }
            return false;
        }
        if has_f2 || (has_f3 && op != 0x90) {
            return false;
        }

        // Reject early RET, INT/INT3/INTO/IRET, JMP/CALL/Jcc/LOOP within overwrite window.
        if matches!(
            op,
            0x70..=0x7F
                | 0xC2
                | 0xC3
                | 0xCA
                | 0xCB
                | 0xCC
                | 0xCD
                | 0xCE
                | 0xCF
                | 0xE0..=0xE3
                | 0xE8
                | 0xE9
                | 0xEB
        ) {
            return false;
        }
        if op == 0x0F {
            if has_lock || p >= MAX_SCAN {
                return false;
            }
            let op2 = unsafe { ptr::read_unaligned(b.add(p)) };
            p += 1;
            if op2 == 0x0B || (0x80..=0x8F).contains(&op2) {
                return false;
            }
            if matches!(op2, 0x1F | 0xAF | 0xB6 | 0xB7 | 0xBE | 0xBF) {
                if p >= MAX_SCAN {
                    return false;
                }
                let modrm = unsafe { ptr::read_unaligned(b.add(p)) };
                p += 1;
                let m = modrm >> 6;
                let rm = modrm & 7;
                if m == 0 && rm == 5 {
                    return false;
                }
                if m != 3 && rm == 4 {
                    if p >= MAX_SCAN {
                        return false;
                    }
                    let sib = unsafe { ptr::read_unaligned(b.add(p)) };
                    p += 1;
                    if m == 0 && (sib & 7) == 5 {
                        p += 4;
                    }
                }
                if m == 1 {
                    p += 1;
                } else if m == 2 {
                    p += 4;
                }
                if p > MAX_SCAN || p - insn_start > MAX_INSN_LEN {
                    return false;
                }
                pos = p;
                continue;
            }
            return false;
        }
        if (0x50..=0x5F).contains(&op) || op == 0x90 {
            if has_lock || p - insn_start > MAX_INSN_LEN {
                return false;
            }
            pos = p;
            continue;
        }
        if (0xB8..=0xBF).contains(&op) {
            if has_lock {
                return false;
            }
            p += if has_rex_w {
                8
            } else if has_66 {
                2
            } else {
                4
            };
            if p > MAX_SCAN || p - insn_start > MAX_INSN_LEN {
                return false;
            }
            pos = p;
            continue;
        }
        if matches!(
            op,
            0x01 | 0x03
                | 0x09
                | 0x0B
                | 0x21
                | 0x23
                | 0x29
                | 0x2B
                | 0x31
                | 0x33
                | 0x39
                | 0x3B
                | 0x63
                | 0x80
                | 0x81
                | 0x83
                | 0x84
                | 0x85
                | 0x88
                | 0x89
                | 0x8A
                | 0x8B
                | 0x8D
                | 0xC6
                | 0xC7
        ) {
            if p >= MAX_SCAN {
                return false;
            }
            let modrm = unsafe { ptr::read_unaligned(b.add(p)) };
            p += 1;
            let m = modrm >> 6;
            let reg_op = (modrm >> 3) & 7;
            let rm = modrm & 7;
            if op == 0x8D && m == 3 {
                return false;
            }
            if matches!(op, 0xC6 | 0xC7) && reg_op != 0 {
                return false;
            }
            if has_lock {
                let lock_allowed =
                    matches!(op, 0x01 | 0x09 | 0x21 | 0x29 | 0x31 | 0x80 | 0x81 | 0x83)
                        && !(matches!(op, 0x80 | 0x81 | 0x83) && reg_op == 7);
                if !lock_allowed || m == 3 {
                    return false;
                }
            }
            if m == 0 && rm == 5 {
                return false;
            }
            if m != 3 && rm == 4 {
                if p >= MAX_SCAN {
                    return false;
                }
                let sib = unsafe { ptr::read_unaligned(b.add(p)) };
                p += 1;
                if m == 0 && (sib & 7) == 5 {
                    p += 4;
                }
            }
            if m == 1 {
                p += 1;
            } else if m == 2 {
                p += 4;
            }
            if matches!(op, 0x80 | 0x83 | 0xC6) {
                p += 1;
            } else if matches!(op, 0x81 | 0xC7) {
                if has_66 && has_rex_w {
                    return false;
                }
                p += if has_66 { 2 } else { 4 };
            }
            if p > MAX_SCAN || p - insn_start > MAX_INSN_LEN {
                return false;
            }
            pos = p;
            continue;
        }
        return false;
    }
    true
}

#[cfg(target_arch = "aarch64")]
fn is_safe_prologue(target: *const c_void) -> bool {
    is_safe_aarch64_prologue(target)
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
fn is_safe_prologue(_target: *const c_void) -> bool {
    true
}

#[unsafe(no_mangle)]
pub extern "C" fn srx_inline_hook_ffi_init() -> i32 {
    match init(HookMode::Unique, false) {
        Ok(()) => 0,
        Err(error) => error as i32,
    }
}

/// # Safety
/// Callers must pass valid pointers matching the C FFI contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_inline_hook_ffi_hook(
    target: *mut c_void,
    replacement: *mut c_void,
    original: *mut *mut c_void,
    stub: *mut *mut c_void,
) -> i32 {
    if !stub.is_null() {
        unsafe { *stub = ptr::null_mut() };
    }
    if target.is_null() || replacement.is_null() || stub.is_null() {
        return Errno::InvalidArg as i32;
    }
    if !is_safe_prologue(target) {
        return Errno::InvalidArg as i32;
    }

    let prior_orig = unsafe { read_caller_original(original) };

    let ctrl_ptr = Box::into_raw(Box::new(GateControl {
        ready_repl: AtomicUsize::new(0),
        orig_cell: ptr::null(),
    }));
    let Some(gate_page) = GatePage::alloc_for(ctrl_ptr) else {
        drop(unsafe { Box::from_raw(ctrl_ptr) });
        return Errno::Oom as i32;
    };

    let orig_cell_ptr: *mut *const c_void = unsafe { &raw mut (*ctrl_ptr).orig_cell };
    let installed = match unsafe { hook_with_orig(target, gate_page.ptr, orig_cell_ptr) } {
        Ok(value) => value,
        Err(error) => {
            unsafe { libc::munmap(gate_page.ptr, gate_page.len) };
            drop(unsafe { Box::from_raw(ctrl_ptr) });
            unsafe { write_caller_original(original, prior_orig) };
            return error as i32;
        }
    };

    let resolved =
        unsafe { AtomicPtr::from_ptr(orig_cell_ptr.cast::<*mut c_void>()) }.load(Ordering::Acquire);
    if resolved.is_null() {
        if unsafe { unhook(installed) }.is_ok() {
            unsafe { libc::munmap(gate_page.ptr, gate_page.len) };
            drop(unsafe { Box::from_raw(ctrl_ptr) });
        }
        unsafe { write_caller_original(original, prior_orig) };
        return Errno::InvalidArg as i32;
    }

    unsafe { write_caller_original(original, resolved) };
    unsafe {
        (*ctrl_ptr)
            .ready_repl
            .store(replacement as usize, Ordering::Release)
    };

    let handle = Box::into_raw(Box::new(StubHandle {
        stub: installed,
        ctrl_ptr,
        gate_page: Some(gate_page),
    }));
    unsafe { *stub = handle.cast() };
    0
}

/// # Safety
/// Callers must pass valid pointers matching the C FFI contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_inline_hook_ffi_unhook(stub: *mut c_void) -> i32 {
    if stub.is_null() {
        return Errno::InvalidArg as i32;
    }

    let handle = unsafe { Box::from_raw(stub.cast::<StubHandle>()) };
    match unsafe { unhook(handle.stub) } {
        Ok(()) => 0,
        Err(error) => {
            let _ = Box::into_raw(handle);
            error as i32
        }
    }
}

/// # Safety
/// Releases wrapper handle metadata for an already-unloaded image while keeping
/// the owned `GateControl` and `GatePage` retired so any delayed upstream
/// dlclose cleanup cannot write NULL into freed memory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_inline_hook_ffi_retire_unloaded(stub: *mut c_void) {
    if stub.is_null() {
        return;
    }
    let mut handle = unsafe { Box::from_raw(stub.cast::<StubHandle>()) };
    let _ = handle.gate_page.take();
    handle.ctrl_ptr = ptr::null_mut();
}

/// # Safety
/// Cleans up upstream SWITCHES/STUBS/POOL entries after the caller has already
/// restored the target prologue bytes (e.g. via W^X writeCodeBytes fallback),
/// then releases the wrapper handle, gate page, and gate control block.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_inline_hook_ffi_forget(stub: *mut c_void) -> i32 {
    if stub.is_null() {
        return Errno::InvalidArg as i32;
    }
    let handle = unsafe { Box::from_raw(stub.cast::<StubHandle>()) };
    match unsafe { unhook(handle.stub) } {
        Ok(()) | Err(Errno::UnhookTrampoMismatch) | Err(Errno::UnhookNotFound) => 0,
        Err(error) => error as i32,
    }
}

/// # Safety
/// Registers linker dl_init and dl_fini callbacks with upstream srx_inline_hook
/// so callers can coordinate atfork lock ordering across linker hooks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_inline_hook_ffi_register_dl_callbacks(
    init_pre: *mut c_void,
    init_post: *mut c_void,
    fini_pre: *mut c_void,
    fini_post: *mut c_void,
) -> i32 {
    unsafe extern "C" {
        fn srx_inline_hook_register_dl_init_callback(
            pre: *mut c_void,
            post: *mut c_void,
            data: *mut c_void,
        ) -> i32;
        fn srx_inline_hook_register_dl_fini_callback(
            pre: *mut c_void,
            post: *mut c_void,
            data: *mut c_void,
        ) -> i32;
    }
    let rc_init =
        unsafe { srx_inline_hook_register_dl_init_callback(init_pre, init_post, ptr::null_mut()) };
    if rc_init != 0 {
        return rc_init;
    }
    unsafe { srx_inline_hook_register_dl_fini_callback(fini_pre, fini_post, ptr::null_mut()) }
}
