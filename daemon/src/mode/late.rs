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

use std::fs;
use std::path::Path;

use crate::arch::Arch;
use crate::daemon::{Daemon, Tracking};
use crate::elf;
use crate::log::{logi, logw};
use crate::maps;
use crate::procfs;
use crate::ptrace_ops::read_registers;
use crate::sys::Pid;
use crate::sys::ptrace;
use crate::sys::signal;
use crate::trace::{State, Tracee, release_tracee, set_entry_breakpoint};

use super::{
    Candidate, INTERRUPT_TIMEOUT_MS, StopOutcome, stop_signal_of, stop_tracee, wait_for_stop,
};

/// How long a target is retried before it is written off. Waiting longer has no
/// value: a process another tracer holds is held for its whole life.
const HOLD_TIMEOUT_MS: u64 = 5000;
const LATE_DEFER_MS: u64 = 10_000;
const SWEEP_INTERVAL_MS: u64 = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seizure {
    Seized,
    Retry,
    GiveUp,
}

struct StoppedTarget {
    arch: Arch,
    is_64: bool,
    entry: usize,
    thumb: bool,
    pc: usize,
    resume_signal: Option<i32>,
}

impl Daemon {
    pub fn expire_pending(&mut self) {
        let now = procfs::now_ms();
        let expired: Vec<Pid> = self
            .tracees
            .iter()
            .filter(|(_, tracee)| {
                tracee.state == State::Entry && tracee.deadline_ms != 0 && now >= tracee.deadline_ms
            })
            .map(|(pid, _)| *pid)
            .collect();

        for pid in expired {
            let Some(mut tracee) = self.tracees.remove(&pid) else {
                continue;
            };
            if !procfs::is_alive(pid) {
                logw!("entry breakpoint tracee pid {pid} exited before expiry; dropping");
                continue;
            }
            let status = match stop_tracee(pid, INTERRUPT_TIMEOUT_MS) {
                StopOutcome::Stopped(status) => status,
                StopOutcome::Gone => {
                    logw!("entry breakpoint tracee pid {pid} is no longer traced by us; dropping");
                    if procfs::is_alive(pid) {
                        self.mark_done(pid, &tracee.exe, false);
                    }
                    continue;
                }
                StopOutcome::TimedOut => {
                    if !procfs::is_alive(pid) {
                        continue;
                    }
                    logw!(
                        "entry breakpoint for pid {pid} never hit, and it does not stop; retrying later"
                    );
                    tracee.deadline_ms = procfs::now_ms() + HOLD_TIMEOUT_MS;
                    self.tracees.insert(pid, tracee);
                    continue;
                }
            };
            if status.is_exited() || status.is_signaled() {
                continue;
            }

            let at_entry = read_registers(pid, tracee.arch).is_ok_and(|regs| {
                let pc = regs.pc();
                pc == tracee.entry
                    || pc == tracee.entry + 1
                    || (tracee.arch == Arch::Arm32
                        && (pc == tracee.entry + 2 || pc == tracee.entry + 4))
            });
            if status.is_stopped() && at_entry {
                tracee.deadline_ms = procfs::now_ms() + HOLD_TIMEOUT_MS;
                self.tracees.insert(pid, tracee);
                self.handle_event(pid, status);
                continue;
            }

            logw!("entry breakpoint for pid {pid} never hit (already past entry?), detaching");
            if status.is_stopped() {
                let stop_signal = stop_signal_of(status);
                release_tracee(pid, &tracee);
                ptrace::detach(pid, tracee.resume_signal.or(stop_signal));
            }
            self.mark_done(pid, &tracee.exe, false);
        }
    }

    pub fn recheck_pending(&mut self) {
        if self.recheck.is_empty() {
            return;
        }
        let now = procfs::now_ms();
        let pending: Vec<Pid> = self.recheck.keys().copied().collect();
        for pid in pending {
            let deadline = self.recheck.get(&pid).copied().unwrap_or(0);
            if now >= deadline
                || !procfs::is_alive(pid)
                || self.tracees.contains_key(&pid)
                || self.done.contains(&pid)
                || self.ignored.contains(&pid)
            {
                self.recheck.remove(&pid);
                continue;
            }
            let exe = procfs::read_exe_path(pid);
            if exe.is_empty() || !crate::targets::matches(&self.targets, &exe) {
                continue;
            }
            self.recheck.remove(&pid);
            self.observe_target(pid, &exe);
        }
    }

    pub fn release_tracees(&mut self) -> bool {
        let pending: Vec<Pid> = self
            .tracees
            .iter()
            .filter(|(_, tracee)| tracee.state != State::Traced)
            .map(|(pid, _)| *pid)
            .collect();

        let mut released = true;
        for pid in pending {
            let Some(tracee) = self.tracees.remove(&pid) else {
                continue;
            };
            if !procfs::is_alive(pid) {
                continue;
            }
            // Only interrupt tracees still parked before reaching the entry
            // breakpoint. Tracees already executing remote calls (File/Dlopen/
            // Dlsym/Dlerror/Init/Cleanup) must finish naturally via reap_traces()
            // so we never teleport a thread out of dlopen/malloc holding locks.
            if tracee.state != State::Entry {
                self.tracees.insert(pid, tracee);
                released = false;
                continue;
            }
            let status = match stop_tracee(pid, INTERRUPT_TIMEOUT_MS) {
                StopOutcome::Stopped(status) => status,
                StopOutcome::Gone => continue,
                StopOutcome::TimedOut => {
                    if !procfs::is_alive(pid) {
                        continue;
                    }
                    self.tracees.insert(pid, tracee);
                    released = false;
                    continue;
                }
            };
            if status.is_exited() || status.is_signaled() {
                continue;
            }
            let stop_signal = stop_signal_of(status);
            release_tracee(pid, &tracee);
            ptrace::detach(pid, tracee.resume_signal.or(stop_signal));
        }
        released
    }

    pub fn poll_processes(&mut self) {
        let now = procfs::now_ms();
        let last_pid = procfs::last_allocated_pid();
        if last_pid.is_some()
            && last_pid == self.last_allocated_pid
            && self.candidates.is_empty()
            && now.saturating_sub(self.last_proc_scan_ms) < SWEEP_INTERVAL_MS
        {
            self.proc_scan_active = false;
            return;
        }
        self.last_allocated_pid = last_pid;

        let mut active = false;
        let mut seen = std::collections::HashSet::new();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return;
        };

        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Ok(pid) = file_name.to_string_lossy().parse::<Pid>() else {
                continue;
            };
            if pid <= 1 {
                continue;
            }
            seen.insert(pid);

            if self.tracees.contains_key(&pid) {
                continue;
            }

            let exe = procfs::read_exe_path(pid);
            if exe.is_empty() {
                continue;
            }
            let is_target = crate::targets::matches(&self.targets, &exe);
            active |= is_target;

            if self.done.contains(&pid) {
                continue;
            }
            if self.ignored.contains(&pid) {
                if !is_target {
                    continue;
                }
                self.ignored.remove(&pid);
            }

            match self.candidates.get(&pid).cloned() {
                None => {
                    if is_target {
                        self.candidates.insert(
                            pid,
                            Candidate {
                                exe: exe.clone(),
                                target_since_ms: procfs::now_ms(),
                            },
                        );
                        self.observe_target(pid, &exe);
                    } else if procfs::is_pre_exec_fork(&exe) {
                        self.candidates.insert(
                            pid,
                            Candidate {
                                exe,
                                target_since_ms: 0,
                            },
                        );
                    } else {
                        self.ignored.insert(pid);
                    }
                    continue;
                }
                Some(candidate) => {
                    if exe == candidate.exe {
                        if is_target {
                            // Late mode has its own deadline for a target another
                            // tracer holds, so the proc hold timeout does not apply.
                            if self.mode != Tracking::Late
                                && procfs::now_ms() - candidate.target_since_ms > HOLD_TIMEOUT_MS
                            {
                                self.abandon(pid, &exe);
                            } else {
                                self.observe_target(pid, &exe);
                            }
                        }
                        continue;
                    }
                    let since = if is_target { procfs::now_ms() } else { 0 };
                    if let Some(tracked) = self.candidates.get_mut(&pid) {
                        tracked.exe = exe.clone();
                        tracked.target_since_ms = since;
                    }
                    if is_target {
                        self.observe_target(pid, &exe);
                    } else {
                        self.candidates.remove(&pid);
                        self.ignored.insert(pid);
                    }
                }
            }
        }

        self.candidates.retain(|pid, _| seen.contains(pid));
        self.ignored.retain(|pid| seen.contains(pid));
        self.done.retain(|pid| seen.contains(pid));
        self.done_exec.retain(|pid, _| seen.contains(pid));
        self.yielded.retain(|pid| seen.contains(pid));
        self.proc_scan_active = active;
        self.last_proc_scan_ms = now;
        self.ignored_rescans += 1;
        if self.ignored_rescans >= 15000 {
            self.ignored_rescans = 0;
            self.ignored.clear();
        }
    }

    /// Give up on a target and say why. A foreign tracer that never lets go is
    /// the reason we cannot inject into a process at all — a process has exactly
    /// one tracer — so it is reported instead of being dropped in silence.
    fn abandon(&mut self, pid: Pid, exe: &str) {
        let arch = elf::header_of_file(Path::new(&format!("/proc/{pid}/exe")))
            .map_or(Arch::Unknown, |header| elf::arch_of(&header));
        let holder = procfs::foreign_tracer(pid)
            .map(procfs::process_exe)
            .unwrap_or_default();
        if holder.is_empty() {
            logw!("{exe} (pid {pid}) was never injectable; giving up");
            self.record_failure(pid, exe, arch, "no injection window");
        } else {
            logw!("{exe} (pid {pid}) is still held by {holder}; giving up");
            self.record_failure(pid, exe, arch, &format!("held by {holder}"));
        }
        self.mark_done(pid, exe, false);
        self.candidates.remove(&pid);
    }

    pub(crate) fn observe_target(&mut self, pid: Pid, exe: &str) {
        if matches!(self.mode, Tracking::Kernel | Tracking::Late) {
            self.observe_late_target(pid, exe);
            return;
        }
        match self.seize_target(pid, exe) {
            Seizure::Retry => {}
            Seizure::Seized | Seizure::GiveUp => {
                if !self.done.contains(&pid) {
                    self.mark_done(pid, exe, false);
                }
                self.candidates.remove(&pid);
            }
        }
    }

    pub(crate) fn observe_late_target(&mut self, pid: Pid, exe: &str) {
        if let Some(tracer) = procfs::foreign_tracer(pid) {
            if !self.deferred.contains_key(&pid) {
                logi!(
                    "{exe} (pid {pid}) is traced by {} (pid {tracer}); deferring",
                    procfs::process_exe(tracer)
                );
            }
            self.deferred
                .entry(pid)
                .or_insert(procfs::now_ms() + LATE_DEFER_MS);
            return;
        }

        match self.seize_late_target(pid, exe) {
            Seizure::Retry => {
                if procfs::foreign_tracer(pid).is_some() {
                    self.deferred
                        .entry(pid)
                        .or_insert(procfs::now_ms() + LATE_DEFER_MS);
                }
            }
            Seizure::Seized | Seizure::GiveUp => {
                self.deferred.remove(&pid);
                if !self.done.contains(&pid) {
                    self.mark_done(pid, exe, false);
                }
                self.candidates.remove(&pid);
            }
        }
    }

    pub fn retry_deferred(&mut self) {
        if self.deferred.is_empty() {
            return;
        }
        let now = procfs::now_ms();
        let pending: Vec<Pid> = self.deferred.keys().copied().collect();
        for pid in pending {
            let deadline = self.deferred.get(&pid).copied().unwrap_or(0);
            let Some(tracer) = procfs::foreign_tracer(pid) else {
                self.deferred.remove(&pid);
                if !procfs::is_alive(pid)
                    || self.tracees.contains_key(&pid)
                    || self.done.contains(&pid)
                    || self.ignored.contains(&pid)
                {
                    continue;
                }
                let exe = procfs::read_exe_path(pid);
                if exe.is_empty() || !crate::targets::matches(&self.targets, &exe) {
                    continue;
                }
                logi!("{exe} (pid {pid}): the foreign tracer went away; retrying the injection");
                self.observe_late_target(pid, &exe);
                continue;
            };
            if now < deadline {
                continue;
            }

            let exe = procfs::read_exe_path(pid);
            let arch = elf::header_of_file(Path::new(&format!("/proc/{pid}/exe")))
                .map_or(Arch::Unknown, |header| elf::arch_of(&header));
            let holder = procfs::process_exe(tracer);
            if holder.is_empty() {
                logw!("{exe} (pid {pid}) is still held by pid {tracer}; giving up");
                self.record_failure(pid, &exe, arch, "no injection window");
            } else {
                logw!("{exe} (pid {pid}) is still held by {holder}; giving up");
                self.record_failure(pid, &exe, arch, &format!("held by {holder}"));
            }
            self.deferred.remove(&pid);
            self.mark_done(pid, &exe, false);
        }
    }

    pub fn prune_deferred(&mut self) {
        self.deferred.retain(|pid, _| procfs::is_alive(*pid));
    }

    pub fn reconcile_targets(&mut self) {
        let now = procfs::now_ms();
        if now.saturating_sub(self.last_sweep_ms) < SWEEP_INTERVAL_MS {
            return;
        }
        self.last_sweep_ms = now;

        let Ok(entries) = fs::read_dir("/proc") else {
            return;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let Ok(pid) = file_name.to_string_lossy().parse::<Pid>() else {
                continue;
            };
            if pid <= 1
                || self.tracees.contains_key(&pid)
                || self.done.contains(&pid)
                || self.ignored.contains(&pid)
                || self.deferred.contains_key(&pid)
                || self.candidates.contains_key(&pid)
            {
                continue;
            }
            let exe = procfs::read_exe_path(pid);
            if exe.is_empty() || !crate::targets::matches(&self.targets, &exe) {
                continue;
            }
            if procfs::start_time_ticks(pid).is_none_or(|ticks| ticks <= self.started_at_ticks) {
                continue;
            }
            logi!("{exe} (pid {pid}) is running without a tracking event; reconciling");
            self.observe_late_target(pid, &exe);
        }
    }

    fn seize_late_target(&mut self, pid: Pid, exe: &str) -> Seizure {
        let stopped = match self.seize_and_stop(pid, exe) {
            Ok(stopped) => stopped,
            Err(seizure) => return seizure,
        };

        if procfs::pc_in_dynamic_linker(pid, stopped.pc) {
            return self.arm_entry_injection(pid, exe, stopped);
        }

        if !procfs::is_single_threaded(pid) {
            logw!(
                "{exe} (pid {pid}) is a running multithreaded process; it is unsafe to inject late"
            );
            self.record_failure(
                pid,
                exe,
                stopped.arch,
                "unsafe to inject late into a running multithreaded process",
            );
            ptrace::detach(pid, stopped.resume_signal);
            return Seizure::GiveUp;
        }

        let stopped_pc = if stopped.arch == Arch::Arm32 {
            stopped.pc & !1
        } else {
            stopped.pc
        };
        let bp_len = stopped.arch.breakpoint(stopped.thumb).len();
        let overlaps_entry_bp = bp_len == 0
            || (stopped_pc >= stopped.entry && stopped_pc < stopped.entry.saturating_add(bp_len));
        if stopped.entry == 0 || overlaps_entry_bp {
            logw!(
                "{exe} (pid {pid}): no safe return breakpoint for late injection (entry {:#x}, pc {:#x}); skipping",
                stopped.entry,
                stopped.pc
            );
            self.record_failure(
                pid,
                exe,
                stopped.arch,
                "no safe return breakpoint for late injection",
            );
            ptrace::detach(pid, stopped.resume_signal);
            return Seizure::GiveUp;
        }

        let mut tracee = Tracee::new(State::Late, stopped.arch);
        tracee.exe = exe.to_owned();
        tracee.loader = if stopped.is_64 {
            self.loader64.to_string_lossy().into_owned()
        } else {
            self.loader32.to_string_lossy().into_owned()
        };
        tracee.entry = stopped.entry;
        tracee.thumb = stopped.thumb;
        tracee.resume_signal = stopped.resume_signal;
        if !set_entry_breakpoint(pid, &mut tracee, stopped.thumb) {
            logw!("{exe} (pid {pid}): cannot arm the late breakpoint; skipping");
            ptrace::detach(pid, stopped.resume_signal);
            return Seizure::GiveUp;
        }
        if !self.begin_late_injection(pid, &mut tracee) {
            return Seizure::GiveUp;
        }
        logi!(
            "seized {exe} (pid {pid}) past its entry (pc {:#x}, return trap {:#x}); injecting late ({})",
            stopped.pc,
            stopped.entry,
            if stopped.is_64 { "64-bit" } else { "32-bit" }
        );
        Seizure::Seized
    }

    fn seize_target(&mut self, pid: Pid, exe: &str) -> Seizure {
        let stopped = match self.seize_and_stop(pid, exe) {
            Ok(stopped) => stopped,
            Err(seizure) => return seizure,
        };
        if procfs::pc_in_exe_text(pid, exe, stopped.pc) {
            logw!(
                "{exe} (pid {pid}) is already past its entry (pc {:#x}); instance missed",
                stopped.pc
            );
            self.record_failure(
                pid,
                exe,
                stopped.arch,
                "injection window missed (already past its entry)",
            );
            ptrace::detach(pid, stopped.resume_signal);
            return Seizure::GiveUp;
        }
        self.arm_entry_injection(pid, exe, stopped)
    }

    fn seize_and_stop(&mut self, pid: Pid, exe: &str) -> Result<StoppedTarget, Seizure> {
        if procfs::is_binfmt_translator(exe) {
            logi!("skipping {exe} (pid {pid}): native bridge binfmt_misc translator runner");
            return Err(Seizure::GiveUp);
        }

        if let Some(tracer) = procfs::foreign_tracer(pid) {
            if self.yielded.insert(tracer) {
                logi!(
                    "{exe} (pid {pid}) is traced by {} (pid {tracer}); waiting for it",
                    procfs::process_exe(tracer)
                );
            }
            return Err(Seizure::Retry);
        }

        let Some(header) = elf::header_of_file(Path::new(&format!("/proc/{pid}/exe"))) else {
            logw!("{exe} (pid {pid}): cannot read its ELF header; skipping");
            return Err(Seizure::GiveUp);
        };
        let arch = elf::arch_of(&header);
        if arch == Arch::Unknown {
            logw!(
                "skipping {exe} (pid {pid}): unsupported machine {}",
                header.machine
            );
            return Err(Seizure::GiveUp);
        }
        if !arch.compatible_with_host() {
            logw!(
                "skipping {exe} (pid {pid}): target architecture {arch:?} is incompatible with host ISA (native bridge / binfmt_misc)"
            );
            return Err(Seizure::GiveUp);
        }
        if !crate::targets::has_library_for(&self.modules, exe, arch) {
            if !crate::targets::has_any_resolved_library(&self.modules, exe) {
                logw!(
                    "{exe} (pid {pid}): declared module library is missing or unreadable; skipping"
                );
                self.record_failure(pid, exe, Arch::Unknown, "missing module library");
            }
            return Err(Seizure::GiveUp);
        }

        let mut base = 0;
        let mut has_loader = false;
        for entry in maps::parse_for_pid(pid) {
            if base == 0 && entry.offset == 0 && procfs::map_path_equals_exe(&entry.path, exe) {
                base = entry.start;
            }
            if procfs::is_loader_map_path(&entry.path) {
                has_loader = true;
            }
        }
        if base == 0 {
            logw!(
                "{exe} (pid {pid}): no load base in /proc/{pid}/maps ({} entries read); skipping",
                maps::parse_for_pid(pid).len()
            );
            return Err(Seizure::GiveUp);
        }
        if has_loader {
            logw!(
                "{exe} (pid {pid}) already carries the ZNN loader (fork of an injected process); skipping"
            );
            self.mark_done(pid, exe, true);
            return Err(Seizure::GiveUp);
        }

        let (entry, thumb) = crate::trace::entry_point(arch, &header, base);
        if entry == 0 {
            logw!("{exe} (pid {pid}): no usable entry point; skipping");
            return Err(Seizure::GiveUp);
        }

        if let Err(error) = ptrace::seize(pid, 0) {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                return Err(Seizure::Retry);
            }
            logw!("{exe} (pid {pid}): cannot seize: {error}; skipping");
            return Err(Seizure::GiveUp);
        }

        if let Err(error) = ptrace::interrupt(pid) {
            logw!("{exe} (pid {pid}): cannot interrupt: {error}; skipping");
            ptrace::detach(pid, None);
            return Err(Seizure::GiveUp);
        }

        let deadline = procfs::now_ms() + INTERRUPT_TIMEOUT_MS;
        let StopOutcome::Stopped(status) = wait_for_stop(pid, deadline) else {
            logw!("{exe} (pid {pid}): never stopped after being interrupted; skipping");
            ptrace::detach(pid, None);
            return Err(Seizure::GiveUp);
        };
        if status.is_exited() || status.is_signaled() {
            ptrace::detach(pid, None);
            return Err(Seizure::GiveUp);
        }
        let mut resume_signal = None;
        if status.is_stopped() && status.trap_event() == 0 {
            let stopped_by = status.stop_signal();
            if stopped_by != signal::SIGTRAP {
                resume_signal = Some(stopped_by);
            }
        }

        let Ok(regs) = read_registers(pid, arch) else {
            logw!("{exe} (pid {pid}): cannot read its registers; skipping");
            ptrace::detach(pid, resume_signal);
            return Err(Seizure::GiveUp);
        };

        let current_exe = procfs::read_exe_path(pid);
        let Some(current_header) = elf::header_of_file(Path::new(&format!("/proc/{pid}/exe")))
        else {
            logw!("{exe} (pid {pid}): cannot re-read its elf header; skipping");
            ptrace::detach(pid, resume_signal);
            return Err(Seizure::GiveUp);
        };
        let current_base = maps::parse_for_pid(pid)
            .into_iter()
            .find(|entry| {
                entry.offset == 0 && procfs::map_path_equals_exe(&entry.path, &current_exe)
            })
            .map_or(0, |entry| entry.start);
        if current_exe != exe
            || current_base != base
            || current_header.machine != header.machine
            || current_header.entry != header.entry
            || current_header.is_64 != header.is_64
        {
            logw!("{exe} (pid {pid}): changed image while being seized; skipping");
            ptrace::detach(pid, resume_signal);
            return Err(Seizure::GiveUp);
        }

        Ok(StoppedTarget {
            arch,
            is_64: header.is_64,
            entry,
            thumb,
            pc: regs.pc(),
            resume_signal,
        })
    }

    fn arm_entry_injection(&mut self, pid: Pid, exe: &str, stopped: StoppedTarget) -> Seizure {
        let mut tracee = Tracee::new(State::Entry, stopped.arch);
        tracee.entry = stopped.entry;
        tracee.thumb = stopped.thumb;
        tracee.exe = exe.to_owned();
        tracee.loader = if stopped.is_64 {
            self.loader64.to_string_lossy().into_owned()
        } else {
            self.loader32.to_string_lossy().into_owned()
        };
        tracee.deadline_ms = procfs::now_ms() + 3000;
        if !set_entry_breakpoint(pid, &mut tracee, stopped.thumb) {
            logw!("{exe} (pid {pid}): cannot arm the entry breakpoint; skipping");
            ptrace::detach(pid, stopped.resume_signal);
            return Seizure::GiveUp;
        }
        self.tracees.insert(pid, tracee);

        logi!(
            "seized {exe} (pid {pid}) mid-linker, entry breakpoint at {:#x} ({})",
            stopped.entry,
            if stopped.is_64 { "64-bit" } else { "32-bit" }
        );
        ptrace::cont(pid, stopped.resume_signal);
        Seizure::Seized
    }
}
