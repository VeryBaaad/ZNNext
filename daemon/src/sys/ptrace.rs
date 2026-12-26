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

use std::ffi::c_void;
use std::io;

use nix::sys::ptrace::{self, Event, Options};
use nix::unistd::Pid as NixPid;

use super::process::Pid;

const NT_PRSTATUS: usize = 1;
const NT_ARM_SYSTEM_CALL: usize = 0x404;

#[cfg(any(target_os = "android", target_env = "musl"))]
type PtraceRequest = libc::c_int;
#[cfg(not(any(target_os = "android", target_env = "musl")))]
type PtraceRequest = libc::c_uint;

const PTRACE_SEIZE: PtraceRequest = 0x4206;
const PTRACE_INTERRUPT: PtraceRequest = 0x4207;
const PTRACE_LISTEN: PtraceRequest = 0x4208;

pub fn peek_data(pid: Pid, address: usize) -> io::Result<usize> {
    ptrace::read(NixPid::from_raw(pid), address as *mut c_void)
        .map(|word| word as usize)
        .map_err(io::Error::from)
}

pub fn poke_data(pid: Pid, address: usize, word: usize) -> io::Result<()> {
    ptrace::write(
        NixPid::from_raw(pid),
        address as *mut c_void,
        word as libc::c_long,
    )
    .map_err(io::Error::from)
}

pub fn get_regset(pid: Pid, buffer: &mut [u8], expected_len: usize) -> io::Result<()> {
    if expected_len == 0 || buffer.len() < expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid regset buffer length",
        ));
    }
    let actual_len = regset(
        libc::PTRACE_GETREGSET,
        pid,
        buffer.as_mut_ptr().cast(),
        buffer.len(),
    )?;
    if actual_len != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("regset size mismatch: got {actual_len}, expected {expected_len}"),
        ));
    }
    Ok(())
}

pub fn set_regset(pid: Pid, buffer: &[u8]) -> io::Result<()> {
    regset(
        libc::PTRACE_SETREGSET,
        pid,
        buffer.as_ptr().cast_mut().cast(),
        buffer.len(),
    )
    .map(|_| ())
}

pub fn seize(pid: Pid, options: usize) -> io::Result<()> {
    if unsafe { libc::ptrace(PTRACE_SEIZE, pid, 0usize, options) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn interrupt(pid: Pid) -> io::Result<()> {
    if unsafe { libc::ptrace(PTRACE_INTERRUPT, pid, 0usize, 0usize) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn listen(pid: Pid) -> io::Result<()> {
    if unsafe { libc::ptrace(PTRACE_LISTEN, pid, 0usize, 0usize) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn event_message(pid: Pid) -> io::Result<usize> {
    ptrace::getevent(NixPid::from_raw(pid))
        .map(|message| message as usize)
        .map_err(io::Error::from)
}

pub fn getsiginfo(pid: Pid) -> io::Result<libc::siginfo_t> {
    ptrace::getsiginfo(NixPid::from_raw(pid)).map_err(io::Error::from)
}

pub fn set_options(pid: Pid, options: usize) -> io::Result<()> {
    if unsafe { libc::ptrace(libc::PTRACE_SETOPTIONS, pid, 0usize, options) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn cont(pid: Pid, signal_number: Option<i32>) {
    let sig = signal_number.filter(|&s| s > 0).unwrap_or(0);
    unsafe {
        libc::ptrace(libc::PTRACE_CONT, pid, 0usize, sig as usize);
    }
}

pub fn detach(pid: Pid, signal_number: Option<i32>) {
    let _ = detach_result(pid, signal_number);
}

pub fn detach_result(pid: Pid, signal_number: Option<i32>) -> io::Result<()> {
    let sig = signal_number.filter(|&s| s > 0).unwrap_or(0);
    if unsafe { libc::ptrace(libc::PTRACE_DETACH, pid, 0usize, sig as usize) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn regset(request: PtraceRequest, pid: Pid, base: *mut c_void, length: usize) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: base,
        iov_len: length,
    };
    let result = unsafe {
        libc::ptrace(
            request,
            pid,
            NT_PRSTATUS,
            &mut iov as *mut libc::iovec as usize,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(iov.iov_len)
}

pub fn arm64_syscall_number(pid: Pid) -> Option<i32> {
    let mut nr: i32 = -1;
    let mut iov = libc::iovec {
        iov_base: (&mut nr as *mut i32).cast::<c_void>(),
        iov_len: std::mem::size_of::<i32>(),
    };
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            pid,
            NT_ARM_SYSTEM_CALL,
            &mut iov as *mut libc::iovec as usize,
        )
    };
    if result == 0 && iov.iov_len >= std::mem::size_of::<i32>() {
        Some(nr)
    } else {
        None
    }
}

/// `PTRACE_EVENT_FORK`
pub const EVENT_FORK: i32 = Event::PTRACE_EVENT_FORK as i32;
/// `PTRACE_EVENT_VFORK`
pub const EVENT_VFORK: i32 = Event::PTRACE_EVENT_VFORK as i32;
/// `PTRACE_EVENT_CLONE`
pub const EVENT_CLONE: i32 = Event::PTRACE_EVENT_CLONE as i32;
/// `PTRACE_EVENT_EXEC`
pub const EVENT_EXEC: i32 = Event::PTRACE_EVENT_EXEC as i32;
/// `PTRACE_EVENT_EXIT`
pub const EVENT_EXIT: i32 = Event::PTRACE_EVENT_EXIT as i32;
/// `PTRACE_EVENT_STOP`
pub const EVENT_STOP: i32 = Event::PTRACE_EVENT_STOP as i32;

/// `PTRACE_O_TRACEFORK`
pub const OPTION_TRACEFORK: usize = Options::PTRACE_O_TRACEFORK.bits() as usize;
/// `PTRACE_O_TRACEVFORK`
pub const OPTION_TRACEVFORK: usize = Options::PTRACE_O_TRACEVFORK.bits() as usize;
/// `PTRACE_O_TRACECLONE`
pub const OPTION_TRACECLONE: usize = Options::PTRACE_O_TRACECLONE.bits() as usize;
/// `PTRACE_O_TRACEEXEC`
pub const OPTION_TRACEEXEC: usize = Options::PTRACE_O_TRACEEXEC.bits() as usize;
/// `PTRACE_O_TRACEEXIT`
pub const OPTION_TRACEEXIT: usize = Options::PTRACE_O_TRACEEXIT.bits() as usize;

pub const TRACING_OPTIONS: usize =
    OPTION_TRACEFORK | OPTION_TRACEVFORK | OPTION_TRACECLONE | OPTION_TRACEEXEC | OPTION_TRACEEXIT;
