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

use crate::arch::{Arch, Regs};
use crate::daemon::Daemon;
use crate::elf::ElfHeader;
use crate::log::loge;
use crate::ptrace_ops::{read_memory, read_registers, write_memory, write_registers};
use crate::sys::Pid;
use crate::sys::ptrace;

use super::{FilePurpose, INSTRUCTION_CAPACITY, Progress, State, Tracee};

const ERESTARTSYS: i64 = -512;
const ERESTARTNOINTR: i64 = -513;
const ERESTARTNOHAND: i64 = -514;
const ERESTART_RESTARTBLOCK: i64 = -516;

impl Daemon {
    pub(super) fn trap_at_late(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        let mut regs = match read_registers(pid, tracee.arch) {
            Ok(regs) => regs,
            Err(error) => {
                loge!("failed to get regs for the late injection into pid {pid}: {error}");
                restore_entry(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                return Progress::Finished;
            }
        };

        sanitize_interrupted_syscall(pid, &mut regs, tracee.resume_signal);
        regs.clear_btype();
        tracee.saved = regs;
        let _ = ptrace::set_options(pid, 0);

        if !self.start_file(pid, tracee, FilePurpose::Loader, regs) {
            loge!("late trap in pid {pid}: cannot start the loader image; giving up");
            self.record_failure(
                pid,
                &tracee.exe,
                tracee.arch,
                "cannot start the loader image",
            );
            restore_entry(pid, tracee);
            write_registers(pid, &tracee.saved);
            ptrace::detach(pid, tracee.resume_signal);
            self.detach_traced_siblings(pid);
            return Progress::Finished;
        }
        ptrace::cont(pid, None);
        Progress::Tracing
    }

    pub(super) fn trap_at_entry(&mut self, pid: Pid, tracee: &mut Tracee) -> Progress {
        let mut regs = match read_registers(pid, tracee.arch) {
            Ok(regs) => regs,
            Err(error) => {
                loge!("failed to get regs at entry for pid {pid}: {error}");
                restore_entry(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                return Progress::Finished;
            }
        };

        let raw_pc = regs.pc();
        let mut pc = raw_pc;
        let mut expected = tracee.entry;
        if trap_reports_next_instruction(tracee.arch) {
            expected = expected.wrapping_add(1);
        } else if tracee.arch == Arch::Arm32 {
            pc &= !1;
        }
        if pc != expected {
            let udf_offset = tracee.arch == Arch::Arm32
                && (raw_pc == tracee.entry
                    || raw_pc == tracee.entry.wrapping_add(2)
                    || raw_pc == tracee.entry.wrapping_add(4));
            if !udf_offset {
                loge!("unexpected entry state for pid {pid} (pc={pc:#x}, expected={expected:#x})");
                restore_entry(pid, tracee);
                ptrace::detach(pid, tracee.resume_signal);
                self.detach_traced_siblings(pid);
                return Progress::Finished;
            }
            regs.set_pc(tracee.entry);
        }

        if trap_reports_next_instruction(tracee.arch) {
            regs.set_pc(tracee.entry);
        }
        regs.clear_btype();
        if self.shutting_down {
            if regs.pc() != raw_pc || tracee.arch == Arch::Arm64 {
                write_registers(pid, &regs);
            }
            restore_entry(pid, tracee);
            ptrace::detach(pid, tracee.resume_signal);
            self.detach_traced_siblings(pid);
            return Progress::Finished;
        }
        tracee.saved = regs;
        tracee.thumb = tracee.arch == Arch::Arm32 && tracee.saved.thumb();
        let _ = ptrace::set_options(pid, 0);

        if !self.start_file(pid, tracee, FilePurpose::Loader, regs) {
            loge!("entry trap in pid {pid}: cannot start the loader image; giving up");
            self.record_failure(
                pid,
                &tracee.exe,
                tracee.arch,
                "cannot start the loader image",
            );
            restore_entry(pid, tracee);
            write_registers(pid, &tracee.saved);
            ptrace::detach(pid, tracee.resume_signal);
            self.detach_traced_siblings(pid);
            return Progress::Finished;
        }
        ptrace::cont(pid, None);
        Progress::Tracing
    }
}

pub(super) fn trap_reports_next_instruction(arch: Arch) -> bool {
    matches!(arch, Arch::X86 | Arch::X86_64)
}

pub(super) fn pc_at_breakpoint(tracee: &Tracee, regs: &Regs) -> bool {
    let raw_pc = regs.pc();
    let bp_size = tracee.breakpoint_size;
    match tracee.arch {
        Arch::X86 | Arch::X86_64 => {
            raw_pc == tracee.entry.wrapping_add(bp_size) || raw_pc == tracee.entry
        }
        Arch::Arm32 => {
            let pc = raw_pc & !1;
            pc == tracee.entry
                || (bp_size != 0
                    && (pc == tracee.entry.wrapping_add(bp_size)
                        || pc == tracee.entry.wrapping_add(2)
                        || pc == tracee.entry.wrapping_add(4)))
        }
        _ => raw_pc == tracee.entry,
    }
}

fn should_restart_interrupted_syscall(retval: i64, resume_signal: Option<i32>) -> bool {
    match retval {
        ERESTARTNOINTR => true,
        ERESTARTSYS => resume_signal.is_none(),
        _ => false,
    }
}

fn is_arm32_svc_instruction(word: u32) -> bool {
    (word & 0x0F00_0000) == 0x0F00_0000 && (word & 0xF000_0000) != 0xF000_0000
}

fn sanitize_interrupted_syscall(pid: Pid, regs: &mut Regs, resume_signal: Option<i32>) {
    let retval = regs.signed_return_value();
    let restart_errno = matches!(
        retval,
        ERESTARTSYS | ERESTARTNOINTR | ERESTARTNOHAND | ERESTART_RESTARTBLOCK
    );
    match regs.arch() {
        Arch::X86_64 | Arch::X86 => {
            let orig = regs.signed_orig_return_value();
            regs.set_orig_return_value(usize::MAX);
            if restart_errno && orig.is_some_and(|nr| nr >= 0) {
                if should_restart_interrupted_syscall(retval, resume_signal)
                    && let Some(orig_nr) = orig
                {
                    regs.set_pc(regs.pc().wrapping_sub(2));
                    regs.set_return_value(orig_nr as usize);
                } else {
                    regs.set_return_value((-libc::EINTR) as isize as usize);
                }
            }
        }
        Arch::Arm32 => {
            if restart_errno {
                let insn_size = if regs.thumb() { 2 } else { 4 };
                let in_syscall = match ptrace::arm64_syscall_number(pid) {
                    Some(nr) => nr >= 0,
                    None => {
                        let prev_pc = (regs.pc() & !1).wrapping_sub(insn_size);
                        if regs.thumb() {
                            let mut insn = [0u8; 2];
                            read_memory(pid, prev_pc, &mut insn)
                                && u16::from_le_bytes(insn) == 0xDF00
                        } else {
                            let mut insn = [0u8; 4];
                            read_memory(pid, prev_pc, &mut insn)
                                && is_arm32_svc_instruction(u32::from_le_bytes(insn))
                        }
                    }
                };
                if in_syscall {
                    let orig = regs.orig_return_value();
                    regs.set_orig_return_value(usize::MAX);
                    if should_restart_interrupted_syscall(retval, resume_signal)
                        && let Some(orig_r0) = orig
                    {
                        regs.set_pc(regs.pc().wrapping_sub(insn_size));
                        regs.set_return_value(orig_r0);
                    } else {
                        regs.set_return_value((-libc::EINTR) as isize as usize);
                    }
                }
            }
        }
        Arch::Arm64 => {
            if restart_errno && ptrace::arm64_syscall_number(pid).is_some_and(|nr| nr >= 0) {
                regs.set_return_value((-libc::EINTR) as isize as usize);
            }
        }
        Arch::Riscv64 => {
            if restart_errno {
                let mut insn = [0u8; 4];
                if regs.pc() >= 4
                    && read_memory(pid, regs.pc().wrapping_sub(4), &mut insn)
                    && u32::from_le_bytes(insn) == 0x0000_0073
                {
                    regs.set_return_value((-libc::EINTR) as isize as usize);
                }
            }
        }
        Arch::Mips | Arch::Mips64 => {
            let pos_err = regs.return_value() as i64;
            let mips_restart = pos_err.checked_neg().is_some_and(|neg| {
                matches!(
                    neg,
                    ERESTARTSYS | ERESTARTNOINTR | ERESTARTNOHAND | ERESTART_RESTARTBLOCK
                )
            });
            if regs.mips_syscall_error() && mips_restart {
                let pc = regs.pc();
                let is_syscall_at = |addr: usize| {
                    let mut insn = [0u8; 4];
                    read_memory(pid, addr, &mut insn)
                        && (u32::from_le_bytes(insn) & 0xfc00_003f) == 0x0000_000c
                };
                let hit = if regs.mips_in_delay_slot() {
                    is_syscall_at(pc) || pc.checked_add(4).is_some_and(is_syscall_at)
                } else {
                    pc >= 4 && is_syscall_at(pc - 4)
                };
                if hit {
                    regs.set_return_value(libc::EINTR as usize);
                }
            }
        }
        Arch::Unknown => {}
    }
}

fn unskip_entry_instruction(pid: Pid, tracee: &Tracee) {
    let Ok(mut regs) = read_registers(pid, tracee.arch) else {
        return;
    };
    if tracee.arch == Arch::Arm64 {
        if regs.pc() == tracee.entry {
            regs.clear_btype();
            write_registers(pid, &regs);
        }
        return;
    }
    if tracee.arch == Arch::Arm32 {
        let pc = regs.pc() & !1;
        if tracee.breakpoint_size == 0
            || (pc != tracee.entry.wrapping_add(tracee.breakpoint_size)
                && pc != tracee.entry.wrapping_add(2)
                && pc != tracee.entry.wrapping_add(4))
        {
            return;
        }
        regs.set_pc(tracee.entry);
        write_registers(pid, &regs);
        return;
    }
    if !trap_reports_next_instruction(tracee.arch) || regs.pc() != tracee.entry.wrapping_add(1) {
        return;
    }
    regs.set_pc(tracee.entry);
    write_registers(pid, &regs);
}

pub(crate) fn entry_point(arch: Arch, header: &ElfHeader, base: usize) -> (usize, bool) {
    let mut entry = header.entry as usize;
    let mut thumb = false;
    if arch == Arch::Arm32 && entry & 1 != 0 {
        thumb = true;
        entry &= !1;
    }
    if header.is_position_independent() {
        entry = entry.wrapping_add(base);
    }
    (entry, thumb)
}

pub(crate) fn set_entry_breakpoint(pid: Pid, tracee: &mut Tracee, thumb: bool) -> bool {
    let instruction = tracee.arch.breakpoint(thumb);
    if instruction.is_empty() || instruction.len() > INSTRUCTION_CAPACITY {
        return false;
    }
    let size = instruction.len();
    if !read_memory(pid, tracee.entry, &mut tracee.original_instruction[..size]) {
        return false;
    }
    if !write_memory(pid, tracee.entry, instruction) {
        return false;
    }
    tracee.breakpoint_size = size;
    true
}

pub(crate) fn restore_entry(pid: Pid, tracee: &Tracee) {
    if tracee.breakpoint_size != 0 {
        write_memory(
            pid,
            tracee.entry,
            &tracee.original_instruction[..tracee.breakpoint_size],
        );
    }
}

pub(crate) fn release_tracee(pid: Pid, tracee: &Tracee) {
    restore_entry(pid, tracee);
    if tracee.state == State::Entry {
        unskip_entry_instruction(pid, tracee);
    } else {
        write_registers(pid, &tracee.saved);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erestartsys_does_not_restart_when_signal_is_pending() {
        assert!(should_restart_interrupted_syscall(ERESTARTSYS, None));
        assert!(!should_restart_interrupted_syscall(
            ERESTARTSYS,
            Some(libc::SIGUSR1)
        ));
        assert!(should_restart_interrupted_syscall(ERESTARTNOINTR, None));
        assert!(should_restart_interrupted_syscall(
            ERESTARTNOINTR,
            Some(libc::SIGUSR1)
        ));
        assert!(!should_restart_interrupted_syscall(ERESTARTNOHAND, None));
        assert!(!should_restart_interrupted_syscall(
            ERESTART_RESTARTBLOCK,
            None
        ));
    }

    #[test]
    fn arm32_svc_mask_excludes_unconditional_cond_0xf() {
        assert!(is_arm32_svc_instruction(0xEF00_0000));
        assert!(is_arm32_svc_instruction(0x0F00_0001));
        assert!(!is_arm32_svc_instruction(0xFF00_0000));
        assert!(!is_arm32_svc_instruction(0xFF12_3456));
        assert!(!is_arm32_svc_instruction(0xE12F_FF1E));
    }
}
