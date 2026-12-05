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
 * Copyright (C) 2026 Rouyashiki Developers
 */

mod init_coord;
mod late;

use std::io;
use std::thread;
use std::time::Duration;

pub use init_coord::InitCoord;
use init_coord::{InitDecision, InitProbe};
pub(crate) use late::RECONCILE_STARTUP_MS;

use crate::arch::Arch;
use crate::config;
use crate::daemon::{Daemon, ModeReason, Tracking};
use crate::log::{logi, logw};
use crate::procfs;
use crate::sys::Pid;
use crate::sys::ptrace;
use crate::sys::signal;
use crate::sys::wait::{self, Status};
use crate::trace::{State, Tracee};
use crate::zn;

pub(super) const INTERRUPT_TIMEOUT_MS: u64 = 200;

#[derive(Debug, Clone)]
pub struct Candidate {
    pub exe: String,
    pub seen_since_ms: u64,
    pub target_since_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StopOutcome {
    Stopped(Status),
    Gone,
    TimedOut,
}

pub(super) fn stop_signal_of(status: Status) -> Option<i32> {
    if !status.is_stopped() {
        return None;
    }
    let sig = status.stop_signal();
    if sig != signal::SIGTRAP && status.trap_event() != ptrace::EVENT_STOP {
        Some(sig)
    } else {
        None
    }
}

impl Daemon {
    pub fn select_mode(&mut self) {
        self.requested_mode = config::effective().mode;
        self.mode_reason = None;
        self.init_coord = None;
        if self.requested_mode == config::MODE_PROC {
            logi!("tracking mode forced to proc (poll /proc); init is never traced");
            self.stop_kernel_tracker();
            self.mode = Tracking::Proc;
            return;
        }
        if self.requested_mode == config::MODE_PTRACE {
            logi!("tracking mode forced to ptrace (trace init)");
            let seized = self.seize_init_retrying();
            self.stop_kernel_tracker();
            self.mode = if seized {
                Tracking::Ptrace
            } else {
                self.mode_reason = Some(ModeReason::PtraceUnavailable);
                Tracking::Proc
            };
            return;
        }

        if self.requested_mode == config::MODE_LATE {
            if self.start_kernel_tracker() {
                logi!(
                    "tracking mode forced to late: kernel events are only an accelerator, init is never traced"
                );
            } else {
                self.mode_reason = Some(ModeReason::KernelUnavailable);
                logi!("tracking mode forced to late (poll /proc); init is never traced");
            }
            self.mode = Tracking::Late;
            return;
        }

        if self.requested_mode == config::MODE_KERNEL {
            if self.start_kernel_tracker() {
                self.mode = Tracking::Kernel;
                return;
            }
            logw!("kernel tracking is unavailable on this kernel; using proc (poll /proc)");
            self.mode_reason = Some(ModeReason::KernelUnavailable);
            self.mode = Tracking::Proc;
            return;
        }

        if foreign_loader_active() {
            self.mode_reason = Some(ModeReason::OtherLoaderActive);
            self.start_kernel_tracker();
            logi!("another init-hooking loader is active; using late mode without tracing init");
            self.mode = Tracking::Late;
            return;
        }
        if !boot_completed() {
            self.begin_init_coordination(false);
            return;
        }
        if self.seize_init_retrying() {
            self.stop_kernel_tracker();
            self.mode = Tracking::Ptrace;
            return;
        }
        if init_holder().is_some() {
            self.mode_reason = Some(ModeReason::OtherLoaderActive);
            self.start_kernel_tracker();
            logi!("init (pid 1) is traced by another loader; using late mode");
            self.mode = Tracking::Late;
            return;
        }
        self.mode_reason = Some(ModeReason::PtraceUnavailable);
        if self.start_kernel_tracker() {
            self.mode = Tracking::Kernel;
            return;
        }
        self.mode_reason = Some(ModeReason::KernelUnavailable);
        self.mode = Tracking::Proc;
    }

    fn begin_init_coordination(&mut self, for_forced_ptrace: bool) {
        let now = procfs::now_ms();
        self.init_coord = Some(InitCoord::new(now, for_forced_ptrace));
        self.start_kernel_tracker();
        self.mode = Tracking::Late;
        self.mode_reason = Some(ModeReason::SwitchDeferred);
        logi!(
            "early boot: starting in late mode briefly before checking whether init (pid 1) is free"
        );
    }

    pub fn advance_init_coord(&mut self) {
        let now = procfs::now_ms();
        let Some(mut coord) = self.init_coord.take() else {
            return;
        };
        if !coord.is_due(now) {
            self.init_coord = Some(coord);
            return;
        }

        let decision = coord.step(InitProbe {
            now_ms: now,
            boot_completed: boot_completed(),
            has_init_holder: foreign_loader_active(),
        });

        match decision {
            InitDecision::Wait => {
                self.init_coord = Some(coord);
            }
            InitDecision::SeizeInit => {
                if self.seize_init_retrying() {
                    self.ignored.clear();
                    self.yielded.clear();
                    self.reconcile_pre_ptrace_processes();
                    self.stop_kernel_tracker();
                    self.candidates.clear();
                    self.mode = Tracking::Ptrace;
                    self.mode_reason = None;
                    self.state.dirty = true;
                    logi!("init (pid 1) is free; upgraded from late mode to ptrace mode");
                } else if foreign_loader_active() {
                    self.finish_permanent_init_holder(coord.for_forced_ptrace());
                } else if coord.for_forced_ptrace() {
                    self.stop_kernel_tracker();
                    self.mode = Tracking::Proc;
                    self.mode_reason = Some(ModeReason::PtraceUnavailable);
                    self.state.dirty = true;
                } else if self.kernel.is_some() {
                    self.mode = Tracking::Kernel;
                    self.mode_reason = Some(ModeReason::PtraceUnavailable);
                    self.state.dirty = true;
                } else {
                    self.mode = Tracking::Proc;
                    self.mode_reason = Some(ModeReason::KernelUnavailable);
                    self.state.dirty = true;
                }
            }
            InitDecision::GiveUpPermanentHolder => {
                self.finish_permanent_init_holder(coord.for_forced_ptrace());
            }
        }
    }

    fn finish_permanent_init_holder(&mut self, for_forced_ptrace: bool) {
        if for_forced_ptrace {
            self.stop_kernel_tracker();
            self.mode = Tracking::Proc;
            self.mode_reason = Some(ModeReason::PtraceUnavailable);
            logw!("init (pid 1) is held by another tracer; falling back to proc mode");
        } else {
            self.mode = Tracking::Late;
            self.mode_reason = Some(ModeReason::OtherLoaderActive);
            logi!("init (pid 1) is held by another tracer; staying in late mode");
        }
        self.state.dirty = true;
    }

    pub fn apply_requested_mode(&mut self) {
        let wanted = config::effective().mode;
        if let Some(coord) = self.init_coord.as_mut() {
            if wanted == self.requested_mode {
                return;
            }
            if wanted == config::MODE_AUTO || wanted == config::MODE_PTRACE {
                let forced = wanted == config::MODE_PTRACE;
                coord.set_for_forced_ptrace(forced);
                self.requested_mode = wanted;
                self.mode_reason = Some(if !forced && init_holder().is_some() {
                    ModeReason::OtherLoaderActive
                } else {
                    ModeReason::SwitchDeferred
                });
                self.state.dirty = true;
                return;
            }
        }
        if wanted == self.requested_mode
            && reconcile_same_requested_mode(
                self.mode,
                &wanted,
                foreign_loader_active(),
                &mut self.mode_reason,
                &mut self.state.dirty,
            )
        {
            return;
        }
        let prev_reason = self.mode_reason;
        self.requested_mode = wanted.clone();
        self.mode_reason = None;
        self.init_coord = None;
        self.apply_requested_mode_inner(&wanted);
        if self.mode_reason != prev_reason {
            self.state.dirty = true;
        }
    }

    fn apply_requested_mode_inner(&mut self, wanted: &str) {
        if wanted == config::MODE_LATE {
            if self.mode == Tracking::Ptrace && !self.hand_over_init() {
                self.mode_reason = Some(ModeReason::SwitchDeferred);
                logw!("tracking mode late needs init to be handed over; staying in ptrace mode");
                return;
            }
            if !self.start_kernel_tracker() {
                self.mode_reason = Some(ModeReason::KernelUnavailable);
                logw!("kernel tracking is unavailable on this kernel; late mode polls /proc");
            }
            self.mode = Tracking::Late;
            self.state.dirty = true;
            logw!(
                "tracking mode changed to late; init is never traced and another tracer is deferred to"
            );
            return;
        }

        if wanted == config::MODE_AUTO {
            if foreign_loader_active() {
                if self.mode == Tracking::Ptrace && !self.hand_over_init() {
                    self.mode_reason = Some(ModeReason::SwitchDeferred);
                    logw!(
                        "tracking mode auto needs init to be handed over for late mode; staying in ptrace mode"
                    );
                    return;
                }
                if self.mode != Tracking::Late {
                    self.start_kernel_tracker();
                    self.mode = Tracking::Late;
                    self.state.dirty = true;
                    logw!("another tracer holds init; tracking mode auto switched to late mode");
                }
                self.mode_reason = Some(ModeReason::OtherLoaderActive);
                return;
            }
            if self.mode == Tracking::Ptrace {
                self.stop_kernel_tracker();
                return;
            }
            if self.mode == Tracking::Kernel {
                return;
            }
            if self.start_kernel_tracker() {
                self.mode = Tracking::Kernel;
                self.state.dirty = true;
                logw!("tracking mode changed to auto (kernel)");
                return;
            }
            self.mode_reason = Some(ModeReason::KernelUnavailable);
            if self.mode != Tracking::Proc {
                self.stop_kernel_tracker();
                self.mode = Tracking::Proc;
                self.state.dirty = true;
                logw!(
                    "kernel tracking is unavailable on this kernel; tracking mode auto switched to proc"
                );
            }
            return;
        }

        if wanted == config::MODE_KERNEL {
            if self.mode == Tracking::Kernel {
                return;
            }
            if self.start_kernel_tracker() {
                if self.mode == Tracking::Ptrace && !self.hand_over_init() {
                    self.mode_reason = Some(ModeReason::SwitchDeferred);
                    self.stop_kernel_tracker();
                    logw!(
                        "tracking mode kernel needs init to be handed over; staying in ptrace mode"
                    );
                    return;
                }
                self.mode = Tracking::Kernel;
                self.state.dirty = true;
                logw!("tracking mode changed to {wanted}; detached init and left /proc polling");
                return;
            }
            logw!("kernel tracking is unavailable on this kernel; falling back");
            self.mode_reason = Some(ModeReason::KernelUnavailable);
        }

        if self.mode == Tracking::Late && wanted == config::MODE_PROC {
            self.stop_kernel_tracker();
            self.mode = Tracking::Proc;
            self.state.dirty = true;
            logw!(
                "tracking mode changed to proc; stopped the kernel event sources and switched to polling /proc"
            );
            return;
        }

        if wanted == config::MODE_PTRACE && self.mode != Tracking::Ptrace {
            self.mode_reason = Some(ModeReason::RestartRequired);
        }
        if self.mode == Tracking::Kernel {
            self.stop_kernel_tracker();
            self.mode = Tracking::Proc;
            self.state.dirty = true;
            logw!(
                "tracking mode changed to {wanted}; stopped the kernel event sources and switched to polling /proc (ptrace needs a restart)"
            );
            return;
        }

        if wanted == config::MODE_PROC && self.mode == Tracking::Ptrace {
            if !self.hand_over_init() {
                self.mode_reason = Some(ModeReason::SwitchDeferred);
                logw!("tracking mode proc needs init to be handed over; staying in ptrace mode");
                return;
            }
            self.mode = Tracking::Proc;
            self.state.dirty = true;
            logw!("tracking mode changed to proc; detached init and switched to polling /proc");
        } else if wanted != config::MODE_PROC && self.mode == Tracking::Proc {
            logw!(
                "tracking mode {wanted} only applies on the next daemon start; staying in proc mode"
            );
        } else if wanted != config::MODE_PROC && self.mode == Tracking::Late {
            logw!(
                "tracking mode {wanted} only applies on the next daemon start; staying in late mode"
            );
        } else if wanted == config::MODE_PTRACE && self.mode != Tracking::Ptrace {
            logw!(
                "tracking mode ptrace only applies on the next daemon start; staying in {} mode",
                self.mode.as_str()
            );
        }
    }

    pub(crate) fn detach_all_traced(&mut self) {
        let traced_children: Vec<Pid> = self
            .tracees
            .iter()
            .filter(|(_, tracee)| tracee.state == State::Traced)
            .map(|(tid, _)| *tid)
            .collect();
        for tid in traced_children {
            if detach_traced_tid(tid) {
                self.tracees.remove(&tid);
            }
        }
        self.pending_fork_children.clear();
    }

    pub fn hand_over_init(&mut self) -> bool {
        let status = match wait::waitpid(1, wait::WALL | wait::WNOHANG) {
            Ok(Some((1, status))) => Some(status),
            _ => match stop_tracee(1, INTERRUPT_TIMEOUT_MS) {
                StopOutcome::Stopped(status) => Some(status),
                StopOutcome::Gone | StopOutcome::TimedOut => None,
            },
        };
        let Some(status) = status else {
            logw!("init (pid 1) does not stop; keeping it traced");
            return false;
        };
        let init_signal = stop_signal_of(status);
        match ptrace::detach_result(1, init_signal) {
            Ok(()) => {
                self.tracees.remove(&1);
                self.detach_all_traced();
                true
            }
            Err(error) => {
                logw!("cannot detach from init: {error}");
                ptrace::cont(1, init_signal);
                false
            }
        }
    }

    pub(crate) fn detach_traced_siblings(&mut self, leader_pid: Pid) {
        let siblings: Vec<Pid> = self
            .tracees
            .iter()
            .filter(|(tid, tracee)| {
                **tid != leader_pid
                    && tracee.state == State::Traced
                    && procfs::tgid_of(**tid) == Some(leader_pid)
            })
            .map(|(tid, _)| *tid)
            .collect();
        for tid in siblings {
            if detach_traced_tid(tid) {
                self.tracees.remove(&tid);
                self.pending_fork_children.remove(&tid);
            }
        }
    }

    fn seize_init_retrying(&mut self) -> bool {
        logi!("tracing init (pid 1)");
        let mut result = ptrace::seize(1, ptrace::TRACING_OPTIONS);
        if result.is_err() && init_holder().is_none() {
            result = ptrace::seize(1, ptrace::TRACING_OPTIONS);
        }
        if let Err(error) = result {
            logw!("cannot seize init: {error}");
            return false;
        }
        self.tracees
            .insert(1, Tracee::new(State::Traced, Arch::Unknown));
        logi!("successfully seized init");
        true
    }
}

/// The tracer that holds init, when it is not us. Exact, and independent of any
/// process name: whoever traces pid 1 owns the spawn path.
pub(crate) fn init_holder() -> Option<Pid> {
    procfs::foreign_tracer(1)
}

pub(super) fn wait_for_stop(pid: Pid, deadline: u64) -> StopOutcome {
    loop {
        match wait::waitpid(pid, wait::WALL | wait::WNOHANG) {
            Ok(Some((waited, status))) if waited == pid => return StopOutcome::Stopped(status),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.raw_os_error() == Some(wait::ECHILD) => return StopOutcome::Gone,
            Err(_) => return StopOutcome::Gone,
        }
        if procfs::now_ms() >= deadline {
            return StopOutcome::TimedOut;
        }
        thread::sleep(Duration::from_micros(500));
    }
}

pub(super) fn stop_tracee(pid: Pid, timeout_ms: u64) -> StopOutcome {
    if let Err(error) = ptrace::interrupt(pid) {
        if matches!(error.raw_os_error(), Some(libc::ESRCH | libc::EPERM)) || !procfs::is_alive(pid)
        {
            return StopOutcome::Gone;
        }
        return StopOutcome::TimedOut;
    }
    wait_for_stop(pid, procfs::now_ms() + timeout_ms)
}

pub(crate) fn detach_traced_tid(tid: Pid) -> bool {
    let outcome = match wait::waitpid(tid, wait::WALL | wait::WNOHANG) {
        Ok(Some((waited, status))) if waited == tid => StopOutcome::Stopped(status),
        Err(error) if error.raw_os_error() == Some(wait::ECHILD) => return true,
        _ => stop_tracee(tid, 50),
    };
    match outcome {
        StopOutcome::Stopped(status) => {
            status.is_exited()
                || status.is_signaled()
                || ptrace::detach_result(tid, stop_signal_of(status)).is_ok()
        }
        StopOutcome::Gone => true,
        StopOutcome::TimedOut => !procfs::is_alive(tid),
    }
}

pub(crate) fn boot_completed() -> bool {
    crate::sys::prop::system_property("sys.boot_completed").as_deref() == Some("1")
}

fn foreign_loader_active() -> bool {
    init_holder().is_some() || zn::zygisksu_active(boot_completed())
}

pub(crate) fn needs_early_kernel(requested_mode: &str) -> bool {
    requested_mode == config::MODE_KERNEL
        || requested_mode == config::MODE_LATE
        || (requested_mode == config::MODE_AUTO && (!boot_completed() || foreign_loader_active()))
}

fn mode_matches_wanted(mode: Tracking, wanted: &str, foreign_monitor: bool) -> bool {
    match wanted {
        config::MODE_PTRACE => mode == Tracking::Ptrace,
        config::MODE_PROC => mode == Tracking::Proc,
        config::MODE_LATE => mode == Tracking::Late,
        config::MODE_KERNEL => mode == Tracking::Kernel,
        config::MODE_AUTO => {
            if foreign_monitor {
                mode == Tracking::Late
            } else {
                mode == Tracking::Ptrace
            }
        }
        _ => false,
    }
}

fn reconcile_same_requested_mode(
    mode: Tracking,
    wanted: &str,
    foreign_monitor: bool,
    mode_reason: &mut Option<ModeReason>,
    dirty: &mut bool,
) -> bool {
    if *mode_reason != Some(ModeReason::SwitchDeferred) {
        return true;
    }
    if mode_matches_wanted(mode, wanted, foreign_monitor) {
        *mode_reason = None;
        *dirty = true;
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clears_switch_deferred_latch_when_active_mode_matches_wanted() {
        let mut reason = Some(ModeReason::SwitchDeferred);
        let mut dirty = false;
        assert!(reconcile_same_requested_mode(
            Tracking::Ptrace,
            config::MODE_PTRACE,
            false,
            &mut reason,
            &mut dirty
        ));
        assert_eq!(reason, None);
        assert!(dirty);

        let mut reason = Some(ModeReason::SwitchDeferred);
        let mut dirty = false;
        assert!(reconcile_same_requested_mode(
            Tracking::Ptrace,
            config::MODE_AUTO,
            false,
            &mut reason,
            &mut dirty
        ));
        assert_eq!(reason, None);
        assert!(dirty);

        let mut reason = Some(ModeReason::SwitchDeferred);
        let mut dirty = false;
        assert!(!reconcile_same_requested_mode(
            Tracking::Ptrace,
            config::MODE_PROC,
            false,
            &mut reason,
            &mut dirty
        ));
        assert_eq!(reason, Some(ModeReason::SwitchDeferred));
        assert!(!dirty);

        let mut reason = Some(ModeReason::OtherLoaderActive);
        let mut dirty = false;
        assert!(reconcile_same_requested_mode(
            Tracking::Late,
            config::MODE_AUTO,
            true,
            &mut reason,
            &mut dirty
        ));
        assert_eq!(reason, Some(ModeReason::OtherLoaderActive));
        assert!(!dirty);
    }
}
