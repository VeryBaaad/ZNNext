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

use std::path::Path;

use crate::arch::Arch;
use crate::daemon::Daemon;
use crate::elf;
use crate::log::{logi, logw};
use crate::maps;
use crate::procfs;
use crate::ptrace_ops::{read_registers, setup_call, write_registers};
use crate::sys::Pid;
use crate::sys::ptrace;

use super::entry::restore_entry;
use super::inject::resolve_syscall;
use super::{Progress, State, Tracee, entry_point, release_tracee, set_entry_breakpoint};

impl Daemon {
    /// Arms an entry breakpoint for zygote_next when the mount isolation switch
    /// is on. The breakpoint gives us a stop after the dynamic linker has
    /// loaded libc, while the process is still single-threaded.
    pub(super) fn arm_zygote_next_isolation(&mut self, pid: Pid, tracee: &mut Tracee) -> bool {
        if procfs::basename(&tracee.exe) != "zygote_next"
            || !crate::zygote_next::enabled()
            || !crate::zygote_next::is_process(pid, &tracee.exe)
        {
            return false;
        }
        let Some(header) = elf::header_of_file(Path::new(&format!("/proc/{pid}/exe"))) else {
            logw!("zygote_next (pid {pid}): cannot read its ELF header; skipping isolation");
            return false;
        };
        let arch = elf::arch_of(&header);
        if arch == Arch::Unknown || !arch.compatible_with_host() {
            logw!(
                "zygote_next (pid {pid}): unsupported target architecture {:?}; skipping isolation",
                arch
            );
            return false;
        }
        let base = maps::parse_for_pid(pid)
            .into_iter()
            .find(|entry| {
                entry.offset == 0 && procfs::map_path_equals_exe(&entry.path, &tracee.exe)
            })
            .map_or(0, |entry| entry.start);
        if base == 0 && header.is_position_independent() {
            logw!("zygote_next (pid {pid}): no load base in maps; skipping isolation");
            return false;
        }
        let (entry, thumb) = entry_point(arch, &header, base);
        if entry == 0 {
            logw!("zygote_next (pid {pid}): no usable entry point; skipping isolation");
            return false;
        }
        tracee.arch = arch;
        tracee.entry = entry;
        tracee.thumb = thumb;
        tracee.state = State::IsolateEntry;
        tracee.deadline_ms = 0;
        if !set_entry_breakpoint(pid, tracee, thumb) {
            logw!("zygote_next (pid {pid}): cannot arm the isolation breakpoint; skipping");
            return false;
        }
        logi!("isolating the mount namespace of zygote_next (pid {pid})");
        true
    }

    pub(super) fn trap_at_isolate_entry(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        let mut regs = match read_registers(pid, tracee.arch) {
            Ok(regs) => regs,
            Err(error) => {
                logw!("zygote_next (pid {pid}): failed to read its registers: {error}");
                restore_entry(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                return Progress::Finished;
            }
        };
        regs.set_pc(tracee.entry);
        regs.clear_btype();
        tracee.saved = regs;

        let Some(syscall_address) = resolve_syscall(pid) else {
            logw!("zygote_next (pid {pid}): cannot resolve libc syscall; skipping mount isolation");
            self.release_isolated_tracee(pid, tracee);
            return Progress::Finished;
        };
        let unshare_number = tracee.arch.unshare_number();
        if unshare_number < 0 {
            logw!("zygote_next (pid {pid}): unsupported architecture for mount isolation");
            self.release_isolated_tracee(pid, tracee);
            return Progress::Finished;
        }
        let arguments = [unshare_number as usize, libc::CLONE_NEWNS as usize];
        if !setup_call(
            pid,
            &mut regs,
            syscall_address,
            tracee.return_address(),
            &arguments,
        ) || !write_registers(pid, &regs)
        {
            logw!("zygote_next (pid {pid}): cannot set up the mount namespace isolation call");
            self.release_isolated_tracee(pid, tracee);
            return Progress::Finished;
        }
        tracee.state = State::IsolateSyscall;
        ptrace::cont(pid, None);
        Progress::Tracing
    }

    pub(super) fn trap_after_isolate_syscall(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        let result = read_registers(pid, tracee.arch)
            .map(|regs| regs.signed_return_value())
            .ok();
        match result {
            Some(0) => {
                let executable = self.module_dir.join("bin").join("znnd");
                match crate::zygote_next::spawn_cleaner(&executable, pid) {
                    Ok(helper) => logi!(
                        "zygote_next (pid {pid}): unshared its mount namespace; cleaner pid {helper}"
                    ),
                    Err(error) => logw!(
                        "zygote_next (pid {pid}): unshared its mount namespace, but cannot start the mount cleaner: {error}"
                    ),
                }
            }
            Some(value) => logw!(
                "zygote_next (pid {pid}): unshare(CLONE_NEWNS) failed with return value {value}"
            ),
            None => logw!(
                "zygote_next (pid {pid}): cannot read the unshare return value; skipping mount cleanup"
            ),
        }
        self.release_isolated_tracee(pid, tracee);
        Progress::Finished
    }

    fn release_isolated_tracee(&mut self, pid: Pid, tracee: &Tracee) {
        release_tracee(pid, tracee);
        ptrace::detach(pid, tracee.resume_signal);
        self.detach_traced_siblings(pid);
    }
}
