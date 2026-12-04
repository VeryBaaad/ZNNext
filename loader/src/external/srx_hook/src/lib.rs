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

use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use srx_hook::{HookMode, SrxHookErrno};

struct OriginalCapture {
    original: AtomicPtr<c_void>,
    caller_output: Mutex<usize>,
    error_status: AtomicI32,
}

const MAX_RETIRED_CAPTURES: usize = 4096;

fn capture_registry() -> &'static Mutex<HashMap<u64, usize>> {
    static CAPTURES: OnceLock<Mutex<HashMap<u64, usize>>> = OnceLock::new();
    CAPTURES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pending_unhook_stubs() -> &'static Mutex<Vec<u64>> {
    static PENDING: OnceLock<Mutex<Vec<u64>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(Vec::new()))
}

fn retired_captures() -> &'static Mutex<Vec<usize>> {
    static RETIRED: OnceLock<Mutex<Vec<usize>>> = OnceLock::new();
    RETIRED.get_or_init(|| Mutex::new(Vec::new()))
}

fn retired_capture_limit_reached() -> bool {
    retired_captures()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .len()
        >= MAX_RETIRED_CAPTURES
}

fn enqueue_pending_unhook(stub: u64) {
    let mut guard = pending_unhook_stubs()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !guard.contains(&stub) {
        guard.push(stub);
    }
}

fn remove_pending_unhook(stub: u64) {
    let mut guard = pending_unhook_stubs()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.retain(|&entry| entry != stub);
}

fn is_permanent_unhook_error(status: SrxHookErrno) -> bool {
    matches!(
        status,
        SrxHookErrno::InvalidArg
            | SrxHookErrno::NotFound
            | SrxHookErrno::Uninit
            | SrxHookErrno::Invalid
            | SrxHookErrno::ForkContextUnavailable
    )
}

fn drain_pending_unhooks() {
    let stubs = {
        let mut guard = pending_unhook_stubs()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_empty() {
            return;
        }
        std::mem::take(&mut *guard)
    };
    let mut still_pending = Vec::new();
    for stub in stubs {
        let status = srx_hook::unhook(stub);
        if status == SrxHookErrno::Ok {
            unsafe { reclaim_capture(stub) };
        } else if status == SrxHookErrno::ForkContextUnavailable {
            unsafe { retire_capture(stub) };
        } else if is_permanent_unhook_error(status) {
            unsafe { reclaim_capture(stub) };
        } else {
            still_pending.push(stub);
        }
    }
    if !still_pending.is_empty() {
        let mut guard = pending_unhook_stubs()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for stub in still_pending {
            if !guard.contains(&stub) {
                guard.push(stub);
            }
        }
    }
}

fn lock_captures() -> MutexGuard<'static, HashMap<u64, usize>> {
    capture_registry()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn insert_capture(stub: u64, capture: *mut OriginalCapture) {
    lock_captures().insert(stub, capture as usize);
}

fn detach_capture_output(capture: &OriginalCapture) {
    let mut guard = capture
        .caller_output
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *guard = 0;
}

fn capture_for(stub: u64) -> Option<*mut OriginalCapture> {
    lock_captures()
        .get(&stub)
        .copied()
        .map(|value| value as *mut OriginalCapture)
}

unsafe fn reclaim_capture(stub: u64) {
    remove_pending_unhook(stub);
    if let Some(value) = lock_captures().remove(&stub) {
        let ptr = value as *mut OriginalCapture;
        let cap = unsafe { &*ptr };
        detach_capture_output(cap);
        drop(unsafe { Box::from_raw(ptr) });
    }
}

unsafe fn retire_capture(stub: u64) {
    remove_pending_unhook(stub);
    if let Some(value) = lock_captures().remove(&stub) {
        let ptr = value as *mut OriginalCapture;
        let cap = unsafe { &*ptr };
        detach_capture_output(cap);
        let mut retired = retired_captures()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        retired.push(value);
    }
}

unsafe fn defer_capture_reclaim(stub: u64) {
    let exists = if let Some(ptr) = capture_for(stub) {
        let cap = unsafe { &*ptr };
        detach_capture_output(cap);
        true
    } else {
        false
    };
    if exists {
        enqueue_pending_unhook(stub);
    }
}

fn is_aligned_slot(slot: *mut *mut c_void) -> bool {
    slot.is_null() || (slot as usize).is_multiple_of(align_of::<*mut c_void>())
}

unsafe fn store_original_release(slot: *mut *mut c_void, value: *mut c_void) {
    if !slot.is_null() && is_aligned_slot(slot) {
        unsafe { AtomicPtr::from_ptr(slot) }.store(value, Ordering::Release);
    }
}

unsafe fn load_original_acquire(slot: *mut *mut c_void) -> *mut c_void {
    if slot.is_null() || !is_aligned_slot(slot) {
        return ptr::null_mut();
    }
    unsafe { AtomicPtr::from_ptr(slot) }.load(Ordering::Acquire)
}

unsafe extern "C" fn capture_original(
    _task_stub: u64,
    status_code: i32,
    _caller_path_name: *const c_char,
    _sym_name: *const c_char,
    _new_func: *mut c_void,
    prev_func: *mut c_void,
    arg: *mut c_void,
) {
    if arg.is_null() {
        return;
    }
    let capture = unsafe { &*(arg as *const OriginalCapture) };
    if status_code == SrxHookErrno::OrigAddr.as_i32() || status_code == SrxHookErrno::Ok.as_i32() {
        if !prev_func.is_null() {
            let _ = capture.original.compare_exchange(
                ptr::null_mut(),
                prev_func,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            let output_guard = capture
                .caller_output
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let output = *output_guard as *mut *mut c_void;
            unsafe { store_original_release(output, prev_func) };
        }
        return;
    }
    let _ =
        capture
            .error_status
            .compare_exchange(0, status_code, Ordering::AcqRel, Ordering::Acquire);
}

unsafe fn c_string_to_str<'a>(value: *const c_char) -> Option<&'a str> {
    if value.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(value) }.to_str().ok()
}

#[unsafe(no_mangle)]
pub extern "C" fn srx_hook_ffi_init() -> i32 {
    srx_hook::init(HookMode::Manual, false).as_i32()
}

/// # Safety
/// Callers must pass valid pointers for the duration of the FFI call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn srx_hook_ffi_hook(
    caller_path: *const c_char,
    symbol: *const c_char,
    replacement: *mut c_void,
    original: *mut *mut c_void,
    stub_out: *mut u64,
) -> i32 {
    if !stub_out.is_null() {
        unsafe { *stub_out = 0 };
    }
    if !is_aligned_slot(original) {
        return SrxHookErrno::InvalidArg.as_i32();
    }

    let caller_path = match unsafe { c_string_to_str(caller_path) } {
        Some(value) if !value.is_empty() => value,
        _ => return SrxHookErrno::InvalidArg.as_i32(),
    };
    let symbol = match unsafe { c_string_to_str(symbol) } {
        Some(value) if !value.is_empty() => value,
        _ => return SrxHookErrno::InvalidArg.as_i32(),
    };
    if replacement.is_null() {
        return SrxHookErrno::InvalidArg.as_i32();
    }
    if retired_capture_limit_reached() {
        return SrxHookErrno::ForkContextUnavailable.as_i32();
    }

    let init_status = srx_hook::init(HookMode::Manual, false);
    if init_status != SrxHookErrno::Ok {
        return init_status.as_i32();
    }
    drain_pending_unhooks();

    let prior_original = unsafe { load_original_acquire(original) };
    let capture = Box::into_raw(Box::new(OriginalCapture {
        original: AtomicPtr::new(ptr::null_mut()),
        caller_output: Mutex::new(original as usize),
        error_status: AtomicI32::new(SrxHookErrno::Ok.as_i32()),
    }));
    let stub = srx_hook::hook_single(
        caller_path,
        None,
        symbol,
        replacement,
        Some(capture_original),
        capture.cast(),
    );
    let Some(stub) = stub else {
        drop(unsafe { Box::from_raw(capture) });
        return SrxHookErrno::InvalidArg.as_i32();
    };
    insert_capture(stub, capture);

    let (refresh_status, _errors) = srx_hook::refresh();
    let (resolved, error_status) = match capture_for(stub) {
        Some(value) => {
            let cap = unsafe { &*value };
            detach_capture_output(cap);
            (
                cap.original.load(Ordering::Acquire),
                cap.error_status.load(Ordering::Acquire),
            )
        }
        None => (ptr::null_mut(), SrxHookErrno::Ok.as_i32()),
    };

    if refresh_status != SrxHookErrno::Ok {
        let unhook_status = srx_hook::unhook(stub);
        if unhook_status == SrxHookErrno::Ok {
            unsafe { reclaim_capture(stub) };
            unsafe { store_original_release(original, prior_original) };
            return refresh_status.as_i32();
        }
        if unhook_status == SrxHookErrno::ForkContextUnavailable {
            unsafe { retire_capture(stub) };
        } else if is_permanent_unhook_error(unhook_status) {
            unsafe { reclaim_capture(stub) };
        } else {
            unsafe { defer_capture_reclaim(stub) };
        }
        if resolved.is_null() {
            unsafe { store_original_release(original, prior_original) };
        }
        return -refresh_status.as_i32().abs().max(1);
    }
    if resolved.is_null() {
        let unhook_status = srx_hook::unhook(stub);
        let unhook_ok = unhook_status == SrxHookErrno::Ok;
        if unhook_ok {
            unsafe { reclaim_capture(stub) };
        } else if unhook_status == SrxHookErrno::ForkContextUnavailable {
            unsafe { retire_capture(stub) };
        } else if is_permanent_unhook_error(unhook_status) {
            unsafe { reclaim_capture(stub) };
        } else {
            unsafe { defer_capture_reclaim(stub) };
        }
        unsafe { store_original_release(original, prior_original) };
        let err = if error_status != SrxHookErrno::Ok.as_i32() {
            error_status
        } else {
            SrxHookErrno::NoSym.as_i32()
        };
        return if unhook_ok { err } else { -err.abs().max(1) };
    }

    unsafe { store_original_release(original, resolved) };
    if !stub_out.is_null() {
        unsafe { *stub_out = stub };
    }
    SrxHookErrno::Ok.as_i32()
}

#[unsafe(no_mangle)]
pub extern "C" fn srx_hook_ffi_unhook(stub: u64) -> i32 {
    drain_pending_unhooks();
    let status = srx_hook::unhook(stub);
    if status == SrxHookErrno::Ok {
        unsafe { reclaim_capture(stub) };
    } else if status == SrxHookErrno::ForkContextUnavailable {
        unsafe { retire_capture(stub) };
    } else if is_permanent_unhook_error(status) {
        unsafe { reclaim_capture(stub) };
    }
    status.as_i32()
}

#[unsafe(no_mangle)]
pub extern "C" fn srx_hook_ffi_drop_capture(stub: u64) {
    unsafe { defer_capture_reclaim(stub) };
}
