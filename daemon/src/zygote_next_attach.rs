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

use std::fs::File;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::arch::{Arch, Regs};
use crate::elf::{self, ElfHeader};
use crate::log::{logi, logw};
use crate::maps;
use crate::procfs;
use crate::ptrace_ops::{read_memory, read_registers, setup_call, write_memory, write_registers};
use crate::sys::Pid;
use crate::sys::ptrace;
use crate::sys::signal;
use crate::sys::wait::{self, Status};
use crate::trace::{entry_point, resolve_syscall};

const MAX_BREAKPOINT: usize = 8;
const STOP_TIMEOUT: Duration = Duration::from_millis(500);
const ENTRY_TIMEOUT: Duration = Duration::from_millis(2_000);
const CALL_TIMEOUT: Duration = Duration::from_millis(2_000);

enum WaitOutcome {
    Stopped(Status),
    Gone,
    TimedOut,
}

pub fn isolate_running(pid: Pid, start_ticks: u64) -> i32 {
    if !same_target(pid, start_ticks) {
        logw!("refusing to isolate a changed zygote_next (pid {pid})");
        return 1;
    }
    if !procfs::is_single_threaded(pid) {
        logw!("zygote_next (pid {pid}) is multithreaded; refusing to isolate it");
        return 1;
    }
    if procfs::foreign_tracer(pid).is_some() {
        logw!("zygote_next (pid {pid}) is already traced; refusing to isolate it");
        return 1;
    }
    if let Err(error) = ptrace::seize(pid, 0) {
        logw!("zygote_next (pid {pid}): cannot attach: {error}");
        return 1;
    }
    if let Err(error) = ptrace::interrupt(pid) {
        logw!("zygote_next (pid {pid}): cannot stop it: {error}");
        ptrace::detach(pid, None);
        return 1;
    }
    let status = match wait_for_stop(pid, STOP_TIMEOUT) {
        WaitOutcome::Stopped(status) => status,
        WaitOutcome::Gone => {
            ptrace::detach(pid, None);
            return 1;
        }
        WaitOutcome::TimedOut => {
            logw!("zygote_next (pid {pid}) did not stop; skipping isolation");
            ptrace::detach(pid, None);
            return 1;
        }
    };
    if status.is_exited() || status.is_signaled() {
        ptrace::detach(pid, None);
        return 1;
    }
    let mut resume_signal = None;
    if status.is_stopped() && status.trap_event() == 0 {
        let stopped_by = status.stop_signal();
        if stopped_by != signal::SIGTRAP {
            resume_signal = Some(stopped_by);
        }
    }
    if !same_target(pid, start_ticks) {
        ptrace::detach(pid, resume_signal);
        return 1;
    }
    let Some(header) = elf::header_of_file(Path::new(&format!("/proc/{pid}/exe"))) else {
        logw!("zygote_next (pid {pid}): cannot read its ELF header; skipping isolation");
        ptrace::detach(pid, resume_signal);
        return 1;
    };
    let arch = elf::arch_of(&header);
    if arch == Arch::Unknown || !arch.compatible_with_host() {
        logw!(
            "zygote_next (pid {pid}): unsupported target architecture {:?}; skipping isolation",
            arch
        );
        ptrace::detach(pid, resume_signal);
        return 1;
    }
    let saved = match read_registers(pid, arch) {
        Ok(regs) => regs,
        Err(error) => {
            logw!("zygote_next (pid {pid}): cannot read its registers: {error}");
            ptrace::detach(pid, resume_signal);
            return 1;
        }
    };
    if procfs::pc_in_dynamic_linker(pid, saved.pc()) {
        let Some((entry, thumb)) = executable_entry(pid, &header, arch) else {
            logw!("zygote_next (pid {pid}): cannot resolve its executable entry");
            ptrace::detach(pid, resume_signal);
            return 1;
        };
        return isolate_from_entry(pid, start_ticks, arch, entry, thumb, resume_signal);
    }
    let Some(syscall_address) = resolve_syscall(pid) else {
        logw!("zygote_next (pid {pid}): cannot resolve libc syscall; skipping isolation");
        ptrace::detach(pid, resume_signal);
        return 1;
    };
    let Some(breakpoint_address) = breakpoint_address(arch, &saved) else {
        logw!("zygote_next (pid {pid}): cannot choose a breakpoint address");
        ptrace::detach(pid, resume_signal);
        return 1;
    };
    let thumb = arch == Arch::Arm32 && saved.thumb();
    let breakpoint = arch.breakpoint(thumb);
    if breakpoint.is_empty() || breakpoint.len() > MAX_BREAKPOINT {
        logw!("zygote_next (pid {pid}): no breakpoint for this architecture");
        ptrace::detach(pid, resume_signal);
        return 1;
    }
    let mut original = [0u8; MAX_BREAKPOINT];
    let original = &mut original[..breakpoint.len()];
    if !read_memory(pid, breakpoint_address, original)
        || !write_memory(pid, breakpoint_address, breakpoint)
    {
        logw!("zygote_next (pid {pid}): cannot arm the isolation breakpoint");
        ptrace::detach(pid, resume_signal);
        return 1;
    }
    inject_unshare(
        pid,
        start_ticks,
        arch,
        saved,
        breakpoint_address,
        original,
        resume_signal,
        Some(syscall_address),
    )
}

fn isolate_from_entry(
    pid: Pid,
    start_ticks: u64,
    arch: Arch,
    entry: usize,
    thumb: bool,
    resume_signal: Option<i32>,
) -> i32 {
    let breakpoint = arch.breakpoint(thumb);
    if breakpoint.is_empty() || breakpoint.len() > MAX_BREAKPOINT {
        logw!("zygote_next (pid {pid}): no breakpoint for this architecture");
        ptrace::detach(pid, resume_signal);
        return 1;
    }
    let mut original = [0u8; MAX_BREAKPOINT];
    let original = &mut original[..breakpoint.len()];
    if !read_memory(pid, entry, original) || !write_memory(pid, entry, breakpoint) {
        logw!("zygote_next (pid {pid}): cannot arm its entry breakpoint");
        ptrace::detach(pid, resume_signal);
        return 1;
    }
    ptrace::cont(pid, None);
    let outcome = wait_for_stop(pid, ENTRY_TIMEOUT);
    let status = match outcome {
        WaitOutcome::Stopped(status) => status,
        WaitOutcome::Gone => {
            ptrace::detach(pid, None);
            return 1;
        }
        WaitOutcome::TimedOut => {
            logw!("zygote_next (pid {pid}) did not reach its entry point");
            let _ = ptrace::interrupt(pid);
            if let WaitOutcome::Stopped(status) = wait_for_stop(pid, STOP_TIMEOUT)
                && status.is_stopped()
            {
                let _ = write_memory(pid, entry, original);
                ptrace::detach(pid, stop_signal_for_detach(status, resume_signal));
            } else {
                let _ = write_memory(pid, entry, original);
                ptrace::detach(pid, None);
            }
            return 1;
        }
    };
    if status.is_exited() || status.is_signaled() {
        ptrace::detach(pid, None);
        return 1;
    }
    let Ok(mut regs) = read_registers(pid, arch) else {
        let _ = write_memory(pid, entry, original);
        ptrace::detach(pid, resume_signal);
        return 1;
    };
    if status.stop_signal() != signal::SIGTRAP
        || !stopped_at_breakpoint(arch, &regs, entry, breakpoint.len())
    {
        logw!("zygote_next (pid {pid}) did not stop at its entry breakpoint");
        let _ = write_memory(pid, entry, original);
        ptrace::detach(pid, stop_signal_for_detach(status, resume_signal));
        return 1;
    }
    regs.set_pc(entry);
    regs.clear_btype();
    inject_unshare(
        pid,
        start_ticks,
        arch,
        regs,
        entry,
        original,
        resume_signal,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn inject_unshare(
    pid: Pid,
    start_ticks: u64,
    arch: Arch,
    saved: Regs,
    breakpoint_address: usize,
    original: &[u8],
    resume_signal: Option<i32>,
    resolved_syscall: Option<usize>,
) -> i32 {
    let Some(syscall_address) = resolved_syscall.or_else(|| resolve_syscall(pid)) else {
        logw!("zygote_next (pid {pid}): cannot resolve libc syscall; skipping isolation");
        restore_and_detach(pid, breakpoint_address, original, &saved, resume_signal);
        return 1;
    };
    let unshare_number = arch.unshare_number();
    if unshare_number < 0 {
        logw!("zygote_next (pid {pid}): unsupported architecture for mount isolation");
        restore_and_detach(pid, breakpoint_address, original, &saved, resume_signal);
        return 1;
    }
    let thumb = arch == Arch::Arm32 && saved.thumb();
    let return_to = if thumb {
        breakpoint_address | 1
    } else {
        breakpoint_address
    };
    let mut call_regs = saved;
    call_regs.clear_btype();
    let arguments = [unshare_number as usize, libc::CLONE_NEWNS as usize];
    if !setup_call(pid, &mut call_regs, syscall_address, return_to, &arguments)
        || !write_registers(pid, &call_regs)
    {
        logw!("zygote_next (pid {pid}): cannot set up the mount namespace isolation call");
        restore_and_detach(pid, breakpoint_address, original, &saved, resume_signal);
        return 1;
    }
    ptrace::cont(pid, None);

    let outcome = wait_for_stop(pid, CALL_TIMEOUT);
    let status = match outcome {
        WaitOutcome::Stopped(status) => status,
        WaitOutcome::Gone => {
            ptrace::detach(pid, None);
            return 1;
        }
        WaitOutcome::TimedOut => {
            logw!("zygote_next (pid {pid}): the isolation call did not return");
            let _ = ptrace::interrupt(pid);
            if let WaitOutcome::Stopped(status) = wait_for_stop(pid, STOP_TIMEOUT)
                && status.is_stopped()
            {
                restore_and_detach(pid, breakpoint_address, original, &saved, resume_signal);
            } else {
                let _ = write_memory(pid, breakpoint_address, original);
                ptrace::detach(pid, None);
            }
            return 1;
        }
    };
    if status.is_exited() || status.is_signaled() {
        ptrace::detach(pid, None);
        return 1;
    }
    let Ok(regs) = read_registers(pid, arch) else {
        restore_and_detach(pid, breakpoint_address, original, &saved, resume_signal);
        return 1;
    };
    if status.stop_signal() != signal::SIGTRAP
        || !stopped_at_breakpoint(arch, &regs, breakpoint_address, original.len())
    {
        logw!("zygote_next (pid {pid}): interrupted while isolating its mount namespace");
        restore_and_detach(
            pid,
            breakpoint_address,
            original,
            &saved,
            Some(status.stop_signal()),
        );
        return 1;
    }
    let result = regs.signed_return_value();
    let namespace = if result == 0 {
        match File::open(format!("/proc/{pid}/ns/mnt")) {
            Ok(namespace) => Some(namespace),
            Err(error) => {
                logw!("zygote_next (pid {pid}): cannot open its mount namespace: {error}");
                None
            }
        }
    } else {
        logw!("zygote_next (pid {pid}): unshare(CLONE_NEWNS) failed with return value {result}");
        None
    };
    restore_and_detach(pid, breakpoint_address, original, &saved, resume_signal);
    match namespace {
        Some(namespace) => {
            logi!("zygote_next (pid {pid}) unshared its mount namespace");
            crate::zygote_next::finish_mount_cleanup(pid, start_ticks, namespace)
        }
        None => 1,
    }
}

fn executable_entry(pid: Pid, header: &ElfHeader, arch: Arch) -> Option<(usize, bool)> {
    let exe = procfs::read_exe_path(pid);
    let base = maps::parse_for_pid(pid)
        .into_iter()
        .find(|entry| entry.offset == 0 && procfs::map_path_equals_exe(&entry.path, &exe))
        .map_or(0, |entry| entry.start);
    if base == 0 && header.is_position_independent() {
        return None;
    }
    let (entry, thumb) = entry_point(arch, header, base);
    (entry != 0).then_some((entry, thumb))
}

fn breakpoint_address(arch: Arch, regs: &Regs) -> Option<usize> {
    let address = if arch == Arch::Arm32 {
        regs.pc() & !1
    } else {
        regs.pc()
    };
    (address != 0).then_some(address)
}

fn stop_signal_for_detach(status: Status, resume_signal: Option<i32>) -> Option<i32> {
    if status.is_stopped() && status.stop_signal() != signal::SIGTRAP {
        Some(status.stop_signal())
    } else {
        resume_signal
    }
}

fn same_target(pid: Pid, start_ticks: u64) -> bool {
    if !procfs::same_process(pid, Some(start_ticks)) {
        return false;
    }
    let exe = procfs::read_exe_path(pid);
    crate::zygote_next::is_process(pid, &exe)
}

fn wait_for_stop(pid: Pid, timeout: Duration) -> WaitOutcome {
    let deadline = Instant::now() + timeout;
    loop {
        match wait::waitpid(pid, wait::WALL | wait::WNOHANG) {
            Ok(Some((waited, status))) if waited == pid => return WaitOutcome::Stopped(status),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.raw_os_error() == Some(wait::ECHILD) => return WaitOutcome::Gone,
            Err(_) => return WaitOutcome::Gone,
        }
        if Instant::now() >= deadline {
            return WaitOutcome::TimedOut;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

fn stopped_at_breakpoint(arch: Arch, regs: &Regs, address: usize, size: usize) -> bool {
    let raw_pc = regs.pc();
    match arch {
        Arch::X86 | Arch::X86_64 => raw_pc == address || raw_pc == address.wrapping_add(size),
        Arch::Arm32 => {
            let pc = raw_pc & !1;
            pc == address
                || (size != 0
                    && (pc == address.wrapping_add(size)
                        || pc == address.wrapping_add(2)
                        || pc == address.wrapping_add(4)))
        }
        _ => raw_pc == address,
    }
}

fn restore_and_detach(
    pid: Pid,
    address: usize,
    original: &[u8],
    saved: &Regs,
    detach_signal: Option<i32>,
) {
    if !write_memory(pid, address, original) {
        logw!("zygote_next (pid {pid}): cannot restore its instruction");
    }
    if !write_registers(pid, saved) {
        logw!("zygote_next (pid {pid}): cannot restore its registers");
    }
    ptrace::detach(pid, detach_signal);
}
