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

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Seek, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nix::fcntl::{self, FcntlArg, FdFlag, OFlag};
use nix::sys::signal::kill as nix_kill;
use nix::unistd::{self, ForkResult, Pid as NixPid};

use super::signal;
use crate::handoff;
use crate::log::logw;

pub type Pid = libc::pid_t;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forked {
    Parent(Pid),
    Child,
}

pub fn fork() -> io::Result<Forked> {
    // SAFETY: the daemon forks while it is still single-threaded, so the
    // child cannot inherit a half-locked allocator or another thread's state.
    match unsafe { unistd::fork() } {
        Ok(ForkResult::Parent { child }) => Ok(Forked::Parent(child.as_raw())),
        Ok(ForkResult::Child) => Ok(Forked::Child),
        Err(error) => Err(io::Error::from(error)),
    }
}

pub fn pidfd_open(pid: Pid) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

pub fn spawn_detached(executable: &Path, argument: &Path, state: Option<&[u8]>) -> io::Result<Pid> {
    let mut command = Command::new(executable);
    command
        .arg(argument)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove(handoff::ENV)
        .env_remove(crate::late_load::STARTUP_ENV);
    unsafe {
        command.pre_exec(|| unistd::setsid().map(|_| ()).map_err(io::Error::from));
    }

    let sender = if let Some(payload) = state {
        let (sender, receiver) = handoff::channel(payload)?;
        command
            .env(handoff::ENV, "1")
            .stdin(Stdio::from(OwnedFd::from(receiver)));
        Some((sender, payload))
    } else {
        None
    };

    let child = command.spawn()?;
    drop(command);
    if let Some((sender, payload)) = sender
        && let Err(error) = handoff::send(sender, payload)
    {
        logw!("cannot send daemon state handoff: {error}");
    }
    Ok(child.id() as Pid)
}

pub fn spawn_detached_args(executable: &Path, args: &[&str]) -> io::Result<Pid> {
    let mut command = Command::new(executable);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove(handoff::ENV)
        .env_remove(crate::late_load::STARTUP_ENV);
    unsafe {
        command.pre_exec(|| unistd::setsid().map(|_| ()).map_err(io::Error::from));
    }
    let child = command.spawn()?;
    Ok(child.id() as Pid)
}

pub fn spawn_with_startup_channel(
    executable: &Path,
    module: &Path,
    channel: std::os::unix::net::UnixStream,
) -> io::Result<Pid> {
    let mut command = Command::new(executable);
    command
        .arg(module)
        .stdin(Stdio::from(OwnedFd::from(channel)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove(handoff::ENV)
        .env(crate::late_load::STARTUP_ENV, "1");
    unsafe {
        command.pre_exec(|| unistd::setsid().map(|_| ()).map_err(io::Error::from));
    }
    Ok(command.spawn()?.id() as Pid)
}

pub fn exit_now(code: i32) -> ! {
    unsafe { libc::_exit(code) }
}

pub fn set_process_name(name: &str) {
    let Ok(name) = CString::new(name) else {
        return;
    };
    unsafe {
        libc::prctl(libc::PR_SET_NAME, name.as_ptr(), 0, 0, 0);
    }
}

pub fn kill(pid: Pid, signal_number: i32) -> io::Result<()> {
    let Some(signal) = signal::from_number(signal_number) else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    };
    nix_kill(NixPid::from_raw(pid), signal).map_err(io::Error::from)
}

pub fn install_as_stdin(fd: OwnedFd) -> io::Result<()> {
    if fd.as_raw_fd() == 0 {
        let flags = fcntl::fcntl(&fd, FcntlArg::F_GETFD).map_err(io::Error::from)?;
        let mut fd_flags = FdFlag::from_bits_truncate(flags);
        fd_flags.remove(FdFlag::FD_CLOEXEC);
        fcntl::fcntl(&fd, FcntlArg::F_SETFD(fd_flags)).map_err(io::Error::from)?;
        std::mem::forget(fd);
        return Ok(());
    }
    loop {
        match unistd::dup2_stdin(&fd) {
            Ok(()) => break,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(error) => return Err(io::Error::from(error)),
        }
    }
    drop(fd);
    Ok(())
}

pub fn redirect_stdin_null() {
    if let Ok(null) = File::open("/dev/null") {
        let _ = install_as_stdin(OwnedFd::from(null));
    }
}

const MAX_STDIN_PAYLOAD: usize = 64 * 1024;
const PIPE_WRITE_TIMEOUT: Duration = Duration::from_millis(200);

pub(super) fn create_pipe_cloexec_nonblock() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if rc == 0 {
        // SAFETY: `pipe2` succeeded and returned two freshly owned descriptors.
        return Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) });
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(libc::ENOSYS) {
        return Err(error);
    }
    let (reader, writer) = unistd::pipe().map_err(io::Error::from)?;
    for fd in [&reader, &writer] {
        let flags = fcntl::fcntl(fd, FcntlArg::F_GETFD).map_err(io::Error::from)?;
        let mut fd_flags = FdFlag::from_bits_truncate(flags);
        fd_flags.insert(FdFlag::FD_CLOEXEC);
        fcntl::fcntl(fd, FcntlArg::F_SETFD(fd_flags)).map_err(io::Error::from)?;
        let status = fcntl::fcntl(fd, FcntlArg::F_GETFL).map_err(io::Error::from)?;
        let mut oflags = OFlag::from_bits_truncate(status);
        oflags.insert(OFlag::O_NONBLOCK);
        fcntl::fcntl(fd, FcntlArg::F_SETFL(oflags)).map_err(io::Error::from)?;
    }
    Ok((reader, writer))
}

fn write_pipe_payload(writer: &OwnedFd, mut remaining: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + PIPE_WRITE_TIMEOUT;
    let fd = writer.as_raw_fd();
    while !remaining.is_empty() {
        let written = unsafe { libc::write(fd, remaining.as_ptr().cast(), remaining.len()) };
        if written > 0 {
            remaining = &remaining[written as usize..];
            continue;
        }
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(error);
            }
            let timeout_ms = left.as_millis().clamp(1, 50) as i32;
            match super::poll::poll_writable(fd, timeout_ms) {
                Ok(true) => continue,
                Ok(false) => continue,
                Err(poll_err) if poll_err.kind() == io::ErrorKind::Interrupted => continue,
                Err(poll_err) => return Err(poll_err),
            }
        }
        return Err(error);
    }
    Ok(())
}

fn prepare_stdin_fd(stdin_payload: &[u8]) -> io::Result<OwnedFd> {
    if stdin_payload.len() > MAX_STDIN_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "stdin payload exceeds handoff limit",
        ));
    }
    if let Ok(raw_fd) = super::memfd::memfd_create("znn-stdin", super::memfd::MFD_CLOEXEC) {
        // SAFETY: `memfd_create` created a fresh descriptor and transferred ownership.
        let mut file = unsafe { File::from_raw_fd(raw_fd) };
        file.write_all(stdin_payload)?;
        file.rewind()?;
        return Ok(OwnedFd::from(file));
    }

    let (reader, writer) = create_pipe_cloexec_nonblock()?;
    if stdin_payload.len() > 4096 {
        let _ = unsafe {
            libc::fcntl(
                writer.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                stdin_payload.len() as libc::c_int,
            )
        };
    }
    super::fs::set_nonblocking(reader.as_raw_fd(), false)?;
    write_pipe_payload(&writer, stdin_payload)?;
    drop(writer);
    Ok(reader)
}

pub fn exec_fd_with_stdin(
    executable: BorrowedFd<'_>,
    argv0: &OsStr,
    args: &[&OsStr],
    stdin_payload: &[u8],
) -> io::Error {
    let dup_raw = unsafe { libc::fcntl(executable.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if dup_raw < 0 {
        return io::Error::last_os_error();
    }
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` created a fresh owned descriptor `>= 3`.
    let exec_dup = unsafe { OwnedFd::from_raw_fd(dup_raw) };
    let reader = match prepare_stdin_fd(stdin_payload) {
        Ok(fd) => fd,
        Err(error) => return error,
    };
    if let Err(error) = install_as_stdin(reader) {
        return error;
    }
    super::fs::close_fds_from_except(3, Some(exec_dup.as_raw_fd()));
    exec_fd(exec_dup.as_fd(), argv0, args, &[])
}

pub fn exec_fd(
    executable: BorrowedFd<'_>,
    argv0: &OsStr,
    args: &[&OsStr],
    env_overrides: &[(&str, Option<&str>)],
) -> io::Error {
    let mut argv_cstrings = Vec::with_capacity(1 + args.len());
    let Ok(first) = CString::new(argv0.as_bytes()) else {
        return io::Error::new(io::ErrorKind::InvalidInput, "argv0 contains NUL byte");
    };
    argv_cstrings.push(first);
    for arg in args {
        let Ok(c_arg) = CString::new(arg.as_bytes()) else {
            return io::Error::new(io::ErrorKind::InvalidInput, "argument contains NUL byte");
        };
        argv_cstrings.push(c_arg);
    }
    let mut argv_ptrs: Vec<*const libc::c_char> =
        argv_cstrings.iter().map(|arg| arg.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let mut env_cstrings = Vec::new();
    for (key, value) in std::env::vars_os() {
        if env_overrides
            .iter()
            .any(|(override_key, _)| key == OsStr::new(override_key))
        {
            continue;
        }
        let mut entry = key.as_bytes().to_vec();
        entry.push(b'=');
        entry.extend_from_slice(value.as_bytes());
        if let Ok(c_entry) = CString::new(entry) {
            env_cstrings.push(c_entry);
        }
    }
    for &(key, value) in env_overrides {
        if let Some(value) = value {
            let Ok(c_entry) = CString::new(format!("{key}={value}")) else {
                return io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "environment override contains NUL byte",
                );
            };
            env_cstrings.push(c_entry);
        }
    }
    let mut envp_ptrs: Vec<*const libc::c_char> =
        env_cstrings.iter().map(|entry| entry.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());

    let fd = executable.as_raw_fd();
    let empty = c"";
    // SAFETY: `fd` is a valid borrowed descriptor, `empty` is NUL-terminated,
    // and `argv_ptrs` and `envp_ptrs` are NUL-terminated pointer arrays backed
    // by `argv_cstrings` and `env_cstrings` across the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_execveat,
            fd,
            empty.as_ptr(),
            argv_ptrs.as_ptr(),
            envp_ptrs.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    };
    let error = if rc < 0 {
        io::Error::last_os_error()
    } else {
        io::Error::other("execveat unexpectedly returned")
    };
    if error.raw_os_error() != Some(libc::ENOSYS) {
        return error;
    }

    let Ok(proc_path) = CString::new(format!("/proc/self/fd/{fd}")) else {
        return error;
    };
    // Keep FD_CLOEXEC intact on `executable`: Linux opens the ELF via
    // `/proc/self/fd/<fd>` before closing CLOEXEC descriptors during execve,
    // so clearing CLOEXEC would leak the executable FD into the new daemon.
    // SAFETY: `proc_path`, `argv_ptrs`, and `envp_ptrs` remain valid NUL-terminated
    // inputs for `execve`.
    unsafe {
        libc::execve(proc_path.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
    }
    io::Error::last_os_error()
}
