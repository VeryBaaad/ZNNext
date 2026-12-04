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

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use srx_hook::{HookMode, SrxHookErrno};

struct OriginalCapture {
    original: usize,
    caller_output: usize,
    error_status: i32,
}

static NEXT_CAPTURE_TOKEN: AtomicUsize = AtomicUsize::new(1);

fn in_flight_captures() -> &'static Mutex<HashMap<usize, OriginalCapture>> {
    static CAPTURES: OnceLock<Mutex<HashMap<usize, OriginalCapture>>> = OnceLock::new();
    CAPTURES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn active_stubs() -> &'static Mutex<HashSet<u64>> {
    static ACTIVE: OnceLock<Mutex<HashSet<u64>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashSet::new()))
}

fn pending_unhook_stubs() -> &'static Mutex<Vec<u64>> {
    static PENDING: OnceLock<Mutex<Vec<u64>>> = OnceLock::new();
    PENDING.get_or_init(|| Mutex::new(Vec::new()))
}

fn lock_in_flight() -> MutexGuard<'static, HashMap<usize, OriginalCapture>> {
    in_flight_captures()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct InFlightCaptureGuard {
    token: usize,
}

impl InFlightCaptureGuard {
    fn insert(caller_output: usize) -> Self {
        let mut guard = lock_in_flight();
        let token = loop {
            let candidate = NEXT_CAPTURE_TOKEN.fetch_add(1, Ordering::Relaxed);
            if candidate != 0 && !guard.contains_key(&candidate) {
                break candidate;
            }
        };
        guard.insert(
            token,
            OriginalCapture {
                original: 0,
                caller_output,
                error_status: SrxHookErrno::Ok.as_i32(),
            },
        );
        Self { token }
    }

    fn token(&self) -> usize {
        self.token
    }

    fn finish(&mut self) -> (*mut c_void, i32) {
        let token = self.token;
        self.token = 0;
        if token == 0 {
            return (ptr::null_mut(), SrxHookErrno::Ok.as_i32());
        }
        match lock_in_flight().remove(&token) {
            Some(cap) => (cap.original as *mut c_void, cap.error_status),
            None => (ptr::null_mut(), SrxHookErrno::Ok.as_i32()),
        }
    }
}

impl Drop for InFlightCaptureGuard {
    fn drop(&mut self) {
        if self.token != 0 {
            lock_in_flight().remove(&self.token);
            self.token = 0;
        }
    }
}

fn mark_stub_active(stub: u64) {
    active_stubs()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(stub);
}

fn is_stub_active(stub: u64) -> bool {
    active_stubs()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(&stub)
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

fn finalize_stub(stub: u64) {
    remove_pending_unhook(stub);
    active_stubs()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&stub);
}

fn defer_stub_unhook(stub: u64) {
    if is_stub_active(stub) {
        enqueue_pending_unhook(stub);
    }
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
        if status == SrxHookErrno::Ok || is_permanent_unhook_error(status) {
            finalize_stub(stub);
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
    let token = arg as usize;
    if token == 0 {
        return;
    }
    if status_code == SrxHookErrno::OrigAddr.as_i32() || status_code == SrxHookErrno::Ok.as_i32() {
        if !prev_func.is_null() {
            let output = {
                let mut guard = lock_in_flight();
                let Some(capture) = guard.get_mut(&token) else {
                    return;
                };
                if capture.original == 0 {
                    capture.original = prev_func as usize;
                }
                capture.caller_output as *mut *mut c_void
            };
            unsafe { store_original_release(output, prev_func) };
        }
        return;
    }
    let mut guard = lock_in_flight();
    if let Some(capture) = guard.get_mut(&token)
        && capture.error_status == 0
    {
        capture.error_status = status_code;
    }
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

    let init_status = srx_hook::init(HookMode::Manual, false);
    if init_status != SrxHookErrno::Ok {
        return init_status.as_i32();
    }
    drain_pending_unhooks();

    let prior_original = unsafe { load_original_acquire(original) };
    let mut capture_guard = InFlightCaptureGuard::insert(original as usize);
    let stub = srx_hook::hook_single(
        caller_path,
        None,
        symbol,
        replacement,
        Some(capture_original),
        capture_guard.token() as *mut c_void,
    );
    let Some(stub) = stub else {
        return SrxHookErrno::InvalidArg.as_i32();
    };
    mark_stub_active(stub);

    let (refresh_status, _errors) = srx_hook::refresh();
    let (resolved, error_status) = capture_guard.finish();

    if refresh_status != SrxHookErrno::Ok {
        let unhook_status = srx_hook::unhook(stub);
        if unhook_status == SrxHookErrno::Ok {
            finalize_stub(stub);
            unsafe { store_original_release(original, prior_original) };
            return refresh_status.as_i32();
        }
        if is_permanent_unhook_error(unhook_status) {
            finalize_stub(stub);
        } else {
            defer_stub_unhook(stub);
        }
        if resolved.is_null() {
            unsafe { store_original_release(original, prior_original) };
        }
        return -refresh_status.as_i32().abs().max(1);
    }
    if resolved.is_null() {
        let unhook_status = srx_hook::unhook(stub);
        let unhook_ok = unhook_status == SrxHookErrno::Ok;
        if unhook_ok || is_permanent_unhook_error(unhook_status) {
            finalize_stub(stub);
        } else {
            defer_stub_unhook(stub);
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
    if status == SrxHookErrno::Ok || is_permanent_unhook_error(status) {
        finalize_stub(stub);
    }
    status.as_i32()
}

#[unsafe(no_mangle)]
pub extern "C" fn srx_hook_ffi_drop_capture(stub: u64) {
    defer_stub_unhook(stub);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_capture_reclaims_cleanly_beyond_legacy_retirement_cap() {
        let mut orig_slot: *mut c_void = ptr::null_mut();
        for index in 1..=5000usize {
            let expected = (index << 4) as *mut c_void;
            let token = {
                let mut guard = InFlightCaptureGuard::insert((&raw mut orig_slot) as usize);
                let token = guard.token();
                unsafe {
                    capture_original(
                        index as u64,
                        SrxHookErrno::OrigAddr.as_i32(),
                        ptr::null(),
                        ptr::null(),
                        ptr::null_mut(),
                        expected,
                        token as *mut c_void,
                    );
                }
                let (resolved, err) = guard.finish();
                assert_eq!(resolved, expected);
                assert_eq!(err, SrxHookErrno::Ok.as_i32());
                assert_eq!(orig_slot, expected);
                token
            };

            // Late callback on an already-retired token must be a safe no-op.
            unsafe {
                capture_original(
                    index as u64,
                    SrxHookErrno::OrigAddr.as_i32(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null_mut(),
                    0xdeadbeefusize as *mut c_void,
                    token as *mut c_void,
                );
            }
            assert_eq!(orig_slot, expected);
        }
        assert!(lock_in_flight().is_empty());
    }
}
