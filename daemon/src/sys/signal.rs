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
 * Copyright (C) 2026 Rouyashiki Developers
 */

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicI32, Ordering};

use nix::sys::signal::{self, SaFlags, SigAction, SigHandler, SigSet, Signal};

static WAKE_FD: AtomicI32 = AtomicI32::new(-1);

pub const SIGHUP: i32 = Signal::SIGHUP as i32;
pub const SIGTERM: i32 = Signal::SIGTERM as i32;
pub const SIGTRAP: i32 = Signal::SIGTRAP as i32;
pub const SIGSTOP: i32 = Signal::SIGSTOP as i32;
pub const SIGTSTP: i32 = Signal::SIGTSTP as i32;
pub const SIGTTIN: i32 = Signal::SIGTTIN as i32;
pub const SIGTTOU: i32 = Signal::SIGTTOU as i32;
pub const SIGCHLD: i32 = Signal::SIGCHLD as i32;
pub const SIGSEGV: i32 = Signal::SIGSEGV as i32;
pub const SIGBUS: i32 = Signal::SIGBUS as i32;
pub const SIGABRT: i32 = Signal::SIGABRT as i32;
pub const SIGILL: i32 = Signal::SIGILL as i32;
pub const SIGFPE: i32 = Signal::SIGFPE as i32;
pub const SIGSYS: i32 = Signal::SIGSYS as i32;

pub(super) fn from_number(number: i32) -> Option<Signal> {
    Signal::try_from(number).ok()
}

pub(super) fn set_wake_fd(fd: RawFd) {
    WAKE_FD.store(fd, Ordering::Release);
}

pub fn clear_wake_fd() {
    WAKE_FD.store(-1, Ordering::Release);
}

pub(super) fn clear_wake_fd_if(fd: RawFd) {
    let _ = WAKE_FD.compare_exchange(fd, -1, Ordering::AcqRel, Ordering::Acquire);
}

#[cfg(target_os = "android")]
unsafe fn errno_ptr() -> *mut libc::c_int {
    unsafe { libc::__errno() }
}

#[cfg(not(target_os = "android"))]
unsafe fn errno_ptr() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

pub fn wake() {
    let fd = WAKE_FD.load(Ordering::Acquire);
    if fd < 0 {
        return;
    }
    let byte = 1u8;
    // SAFETY: `errno_ptr()` and `write(2)` are async-signal-safe; saving and
    // restoring `errno` preserves caller error state across signal delivery.
    unsafe {
        let slot = errno_ptr();
        let saved = *slot;
        let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
        *slot = saved;
    }
}

pub fn set_handler(signal_number: i32, handler: extern "C" fn(i32)) {
    let Some(signal) = from_number(signal_number) else {
        return;
    };
    let action = SigAction::new(
        SigHandler::Handler(handler),
        SaFlags::SA_RESTART,
        SigSet::empty(),
    );
    // SAFETY: the handler is a plain `extern "C"` function that owns nothing,
    // and it stays installed for the remaining lifetime of the process.
    let _ = unsafe { signal::sigaction(signal, &action) };
}

pub fn reset_to_default(signal_number: i32) {
    let Some(signal) = from_number(signal_number) else {
        return;
    };
    let action = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty());
    let _ = unsafe { signal::sigaction(signal, &action) };
}
