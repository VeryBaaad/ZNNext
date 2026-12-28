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

use std::collections::HashSet;
use std::fmt;

use crate::daemon::{Daemon, DoneExec};
use crate::kernel_bpf::BpfTracker;
use crate::kernel_connector::ConnectorTracker;
use crate::kernel_fanotify::FanotifyTracker;
use crate::kernel_tracefs::TracefsTracker;
use crate::log::{logi, logw};
use crate::procfs;
use crate::sys::Pid;
use crate::sys::poll::Poller;
use crate::targets::Target;

const RECHECK_TIMEOUT_MS: u64 = 150;
const EXEC_DEDUP_WINDOW_MS: u64 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Exec,
    Fork,
    Exit,
}

impl EventKind {
    #[cfg(target_pointer_width = "64")]
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(EventKind::Exec),
            1 => Some(EventKind::Fork),
            2 => Some(EventKind::Exit),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Exec => "exec",
            EventKind::Fork => "fork",
            EventKind::Exit => "exit",
        }
    }
}

#[derive(Debug, Clone)]
pub struct KernelEvent {
    pub kind: EventKind,
    pub pid: Pid,
    pub uid: u32,
    pub ppid: Pid,
    pub comm: [u8; 16],
    pub filename: Option<String>,
    pub pre_exec: bool,
}

#[derive(Debug)]
pub struct KernelTracker {
    tracefs: Option<TracefsTracker>,
    connector: Option<ConnectorTracker>,
    bpf: Option<BpfTracker>,
    fanotify: Option<FanotifyTracker>,
    bpf_pending: bool,
    fanotify_unavailable: bool,
}

impl KernelTracker {
    pub fn start(targets: &[Target]) -> Option<Self> {
        let booted = crate::mode::boot_completed();
        let (bpf, bpf_pending) = if !cfg!(target_pointer_width = "64") {
            (None, false)
        } else if booted {
            (start_bpf(), false)
        } else {
            logi!("kernel tracking: eBPF source held back until boot completes");
            (None, true)
        };
        let tracefs = if bpf.is_none() { start_tracefs() } else { None };
        let connector = if bpf.is_none() && tracefs.is_none() {
            start_connector()
        } else {
            None
        };
        let has_path_targets = targets.iter().any(|target| !target.by_name);
        let (fanotify, fanotify_unavailable) = if has_path_targets {
            match FanotifyTracker::start(targets) {
                Ok(tracker) => (Some(tracker), false),
                Err(error) => {
                    logw!("kernel tracking: fanotify source unavailable: {error}");
                    (None, error.starts_with("fanotify_init failed"))
                }
            }
        } else {
            (None, false)
        };
        if tracefs.is_none() && connector.is_none() && bpf.is_none() && fanotify.is_none() {
            return None;
        }
        Some(Self {
            tracefs,
            connector,
            bpf,
            fanotify,
            bpf_pending,
            fanotify_unavailable,
        })
    }

    pub fn sync_targets(&mut self, targets: &[Target]) {
        if let Some(fanotify) = &mut self.fanotify {
            fanotify.sync_targets(targets);
            return;
        }
        if !self.fanotify_unavailable && targets.iter().any(|target| !target.by_name) {
            match FanotifyTracker::start(targets) {
                Ok(tracker) => self.fanotify = Some(tracker),
                Err(error) => {
                    logw!("kernel tracking: fanotify source unavailable: {error}");
                    self.fanotify_unavailable = error.starts_with("fanotify_init failed");
                }
            }
        }
    }

    pub fn bpf_pending(&self) -> bool {
        self.bpf_pending
    }

    pub fn uses_bpf(&self) -> bool {
        self.bpf.is_some()
    }

    pub fn upgrade(&mut self, events: &mut Vec<KernelEvent>) -> bool {
        if !self.bpf_pending {
            return false;
        }
        if !crate::mode::boot_completed() {
            return false;
        }
        self.bpf_pending = false;
        let Some(bpf) = start_bpf() else {
            return false;
        };
        self.bpf = Some(bpf);
        let mut lost = false;
        let mut released = false;
        if let Some(mut tracefs) = self.tracefs.take() {
            tracefs.drain(events);
            lost |= tracefs.take_lost();
            released = true;
        }
        if let Some(mut connector) = self.connector.take() {
            connector.drain(events);
            lost |= connector.take_lost();
            released = true;
        }
        if released {
            logi!("kernel tracking: switched to eBPF exec source and released fallback source");
        }
        lost
    }

    pub fn description(&self) -> String {
        let mut sources = Vec::new();
        if self.tracefs.is_some() {
            sources.push("tracefs sched exec events");
        }
        if self.connector.is_some() {
            sources.push("proc connector fork/exec/exit events");
        }
        if self.bpf.is_some() {
            sources.push("eBPF exec events");
        } else if self.bpf_pending {
            sources.push("eBPF source pending boot completion");
        }
        if self.fanotify.is_some() {
            sources.push("fanotify exec events");
        }
        if sources.is_empty() {
            return "no kernel event source".to_owned();
        }
        sources.join(" and ")
    }

    pub fn has_active_source(&self) -> bool {
        self.tracefs.is_some()
            || self.connector.is_some()
            || self.bpf.is_some()
            || self.fanotify.is_some()
    }

    pub fn register_poll(&self, poller: &mut Poller) {
        if let Some(tracefs) = &self.tracefs {
            poller.add_readable(tracefs.descriptor());
        }
        if let Some(bpf) = &self.bpf {
            poller.add_readable(bpf.descriptor());
        }
        if let Some(connector) = &self.connector {
            poller.add_readable(connector.descriptor());
        }
        if let Some(fanotify) = &self.fanotify {
            poller.add_readable(fanotify.descriptor());
        }
    }

    pub fn drain_ready(&mut self, poller: &Poller, events: &mut Vec<KernelEvent>) -> (bool, bool) {
        let mut lost = false;
        if let Some(fanotify) = &mut self.fanotify
            && poller.is_ready(fanotify.descriptor())
        {
            fanotify.drain(events);
        }
        if let Some(bpf) = &mut self.bpf
            && poller.is_ready(bpf.descriptor())
        {
            bpf.drain(events);
        }
        if let Some(connector) = &mut self.connector
            && poller.is_ready(connector.descriptor())
        {
            connector.drain(events);
            lost |= connector.take_lost();
        }
        if let Some(tracefs) = &mut self.tracefs
            && poller.is_ready(tracefs.descriptor())
        {
            tracefs.drain(events);
            lost |= tracefs.take_lost();
        }
        (self.has_active_source() || self.bpf_pending, lost)
    }

    pub fn close_fds_in_child(&mut self) {
        if let Some(tracefs) = self.tracefs.take() {
            let fd = tracefs.descriptor();
            std::mem::forget(tracefs);
            if fd >= 0 {
                crate::sys::fs::close(fd);
            }
        }
        // Drop remaining trackers normally so BPF program/link FDs and RingBuf
        // mmaps are released in the child without affecting the parent.
        self.connector = None;
        self.bpf = None;
        self.fanotify = None;
    }
}

fn start_tracefs() -> Option<TracefsTracker> {
    match TracefsTracker::start() {
        Ok(tracker) => {
            logi!(
                "kernel tracking: tracefs source ready at {} (sched exec events)",
                tracker.instance_path().display()
            );
            Some(tracker)
        }
        Err(error) => {
            logw!("kernel tracking: tracefs source unavailable: {error}");
            None
        }
    }
}

fn start_connector() -> Option<ConnectorTracker> {
    match ConnectorTracker::start() {
        Ok(tracker) => {
            logi!("kernel tracking: proc connector source ready (fork/exec/exit)");
            Some(tracker)
        }
        Err(error) => {
            logw!("kernel tracking: proc connector unavailable: {error}");
            None
        }
    }
}

fn start_bpf() -> Option<BpfTracker> {
    match BpfTracker::start() {
        Ok(tracker) => {
            logi!("kernel tracking: eBPF exec source ready (raw tracepoint sched_process_exec)");
            Some(tracker)
        }
        Err(error) => {
            logw!("kernel tracking: eBPF source unavailable: {error}");
            None
        }
    }
}

impl Daemon {
    pub fn start_kernel_tracker(&mut self) -> bool {
        if self.kernel.is_some() {
            return true;
        }
        let Some(tracker) = KernelTracker::start(&self.targets) else {
            return false;
        };
        logi!("tracking mode kernel: {}", tracker.description());
        self.kernel = Some(tracker);
        self.proc_scan_primed = false;
        self.next_reconcile_ms = procfs::now_ms().saturating_add(crate::mode::RECONCILE_STARTUP_MS);
        true
    }

    pub fn stop_kernel_tracker(&mut self) {
        if self.kernel.take().is_some() {
            logi!("kernel tracking: stopped");
        }
    }

    pub fn poll_kernel(&mut self, poller: &Poller) -> bool {
        let mut events = Vec::new();
        let (still_viable, lost) = self.kernel.as_mut().map_or((false, false), |tracker| {
            tracker.drain_ready(poller, &mut events)
        });
        if self.kernel.is_some() && !still_viable {
            logw!("kernel tracking: no active kernel event sources remain; falling back");
            self.kernel = None;
            if self.mode == crate::daemon::Tracking::Kernel {
                self.mode = crate::daemon::Tracking::Proc;
                self.mode_reason = Some(crate::daemon::ModeReason::KernelUnavailable);
                self.state.dirty = true;
            } else if self.mode == crate::daemon::Tracking::Late && self.mode_reason.is_none() {
                self.mode_reason = Some(crate::daemon::ModeReason::KernelUnavailable);
                self.state.dirty = true;
            }
        }
        self.dispatch_kernel_events(events);
        lost
    }

    fn dispatch_kernel_events(&mut self, events: Vec<KernelEvent>) {
        for event in dedup_exec_events(events) {
            self.consider_kernel_event(event);
        }
    }

    fn consider_kernel_event(&mut self, event: KernelEvent) {
        let pid = event.pid;
        if pid <= 1 {
            return;
        }

        match event.kind {
            EventKind::Fork => return,
            EventKind::Exit => {
                self.candidates.remove(&pid);
                self.clear_done(pid);
                self.ignored.remove(&pid);
                self.deferred.remove(&pid);
                self.recheck.remove(&pid);
                self.zygote_next_attempts.remove(&pid);
                return;
            }
            EventKind::Exec => {}
        }

        if self.tracees.contains_key(&pid) {
            return;
        }

        self.ignored.remove(&pid);
        if self.done.contains(&pid) {
            let current_exe = procfs::read_exe_path(pid);
            let loader_mapped = procfs::has_loader_mapped(pid);
            let clear = should_clear_done_on_exec(
                self.done_exec.get(&pid),
                event.pre_exec,
                event.filename.as_deref(),
                &current_exe,
                loader_mapped,
                procfs::now_ms(),
            );
            if !clear {
                return;
            }
            self.clear_done(pid);
        }

        if event.pre_exec {
            if procfs::foreign_tracer(pid).is_none() {
                self.defer_recheck(pid, event.filename.as_deref());
            }
            return;
        }

        let exe = procfs::read_exe_path(pid);
        if exe.is_empty() {
            return;
        }
        let exec_path = event.filename.as_deref().filter(|name| !name.is_empty());
        let is_target = crate::targets::matches_process(&self.targets, &exe, pid)
            || exec_path
                .is_some_and(|name| crate::targets::matches_process(&self.targets, name, pid));
        if !is_target {
            if self.request_zygote_next_isolation(pid, &exe) {
                return;
            }
            self.ignored.insert(pid, 0);
            return;
        }

        let comm = String::from_utf8_lossy(&event.comm);
        let exec_path_note = exec_path
            .map(|name| format!(" (exec path {name})"))
            .unwrap_or_default();
        logi!(
            "{exe} (pid {pid}, uid {}, ppid {}, comm {}) appeared via a {} event{exec_path_note}",
            event.uid,
            event.ppid,
            comm.trim_end_matches('\0'),
            event.kind.as_str()
        );
        self.observe_target(pid, &exe);
    }

    fn defer_recheck(&mut self, pid: Pid, exec_path: Option<&str>) {
        let exec_path = exec_path.filter(|name| !name.is_empty());
        if let Some(path) = exec_path
            && !crate::targets::matches_process(&self.targets, path, pid)
        {
            self.ignored.insert(pid, 0);
            return;
        }
        if self.recheck.contains_key(&pid) {
            return;
        }
        self.recheck
            .insert(pid, procfs::now_ms() + RECHECK_TIMEOUT_MS);
        let note = exec_path
            .map(|name| format!(" (exec path {name})"))
            .unwrap_or_default();
        logi!("pid {pid}: exec in flight{note}; rechecking in {RECHECK_TIMEOUT_MS} ms");
    }

    pub fn upgrade_kernel_sources(&mut self) {
        let mut events = Vec::new();
        let lost = self
            .kernel
            .as_mut()
            .is_some_and(|tracker| tracker.upgrade(&mut events));
        self.dispatch_kernel_events(events);
        if lost {
            self.reconcile_targets(true);
        }
    }

    pub fn prune_kernel_bookkeeping(&mut self) {
        self.done.retain(|pid| procfs::is_alive(*pid));
        self.done_exec.retain(|pid, _| self.done.contains(pid));
        self.ignored.retain(|pid, _| procfs::is_alive(*pid));
        self.candidates.retain(|pid, _| procfs::is_alive(*pid));
        self.yielded.retain(|pid| procfs::is_alive(*pid));
    }
}

fn dedup_exec_events(events: Vec<KernelEvent>) -> Vec<KernelEvent> {
    let mut seen_exec = HashSet::new();
    events
        .into_iter()
        .filter(|event| {
            event.kind != EventKind::Exec
                || seen_exec.insert((event.pid, event.pre_exec, event.filename.clone()))
        })
        .collect()
}

fn should_clear_done_on_exec(
    done_exec: Option<&DoneExec>,
    pre_exec: bool,
    event_filename: Option<&str>,
    current_exe: &str,
    loader_mapped: bool,
    now_ms: u64,
) -> bool {
    let Some(recorded) = done_exec else {
        return !loader_mapped;
    };
    let within_dedup = now_ms.saturating_sub(recorded.recorded_ms) < EXEC_DEDUP_WINDOW_MS;
    if pre_exec {
        let same_target = match event_filename.filter(|name| !name.is_empty()) {
            Some(name) => name == recorded.exe,
            None => !current_exe.is_empty() && current_exe == recorded.exe,
        };
        return !(within_dedup && same_target);
    }
    if loader_mapped {
        return false;
    }
    if recorded.injected {
        return true;
    }
    if !current_exe.is_empty() && current_exe == recorded.exe && within_dedup {
        return false;
    }
    true
}

impl fmt::Display for EventKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec_event(pid: Pid, pre_exec: bool, filename: Option<&str>) -> KernelEvent {
        KernelEvent {
            kind: EventKind::Exec,
            pid,
            uid: 0,
            ppid: 0,
            comm: [0; 16],
            filename: filename.map(str::to_owned),
            pre_exec,
        }
    }

    #[test]
    fn dedup_keeps_distinct_exec_paths_for_one_pid() {
        let mut exit = exec_event(7, false, None);
        exit.kind = EventKind::Exit;
        let events = vec![
            exec_event(7, true, Some("/system/bin/a")),
            exec_event(7, true, Some("/system/bin/b")),
            exec_event(7, true, Some("/system/bin/a")),
            exec_event(7, false, None),
            exec_event(7, false, None),
            exit.clone(),
            exit,
        ];
        let kept = dedup_exec_events(events);
        assert_eq!(kept.len(), 5);
        assert_eq!(kept[0].filename.as_deref(), Some("/system/bin/a"));
        assert_eq!(kept[1].filename.as_deref(), Some("/system/bin/b"));
        assert!(!kept[2].pre_exec);
        assert_eq!(kept[3].kind, EventKind::Exit);
        assert_eq!(kept[4].kind, EventKind::Exit);
    }

    #[test]
    fn deduplicates_delayed_multi_source_exec_while_allowing_genuine_reexec() {
        let injected = DoneExec {
            exe: "/system/bin/app_process64".to_owned(),
            recorded_ms: 1_000,
            injected: true,
            start_ticks: None,
        };
        assert!(!should_clear_done_on_exec(
            Some(&injected),
            false,
            Some("/system/bin/app_process64"),
            "/system/bin/app_process64",
            true,
            1_005,
        ));
        assert!(!should_clear_done_on_exec(
            Some(&injected),
            false,
            None,
            "/system/bin/app_process64",
            true,
            10_000,
        ));
        assert!(should_clear_done_on_exec(
            Some(&injected),
            false,
            Some("/system/bin/app_process64"),
            "/system/bin/app_process64",
            false,
            1_002,
        ));
        assert!(should_clear_done_on_exec(
            Some(&injected),
            true,
            Some("/system/bin/other"),
            "/system/bin/app_process64",
            true,
            1_010,
        ));
        assert!(!should_clear_done_on_exec(
            Some(&injected),
            true,
            Some("/system/bin/app_process64"),
            "/system/bin/app_process64",
            true,
            1_010,
        ));

        let abandoned = DoneExec {
            exe: "/system/bin/target".to_owned(),
            recorded_ms: 2_000,
            injected: false,
            start_ticks: None,
        };
        assert!(!should_clear_done_on_exec(
            Some(&abandoned),
            false,
            Some("/system/bin/target"),
            "/system/bin/target",
            false,
            2_050,
        ));
        assert!(should_clear_done_on_exec(
            Some(&abandoned),
            false,
            Some("/system/bin/new_target"),
            "/system/bin/new_target",
            false,
            2_050,
        ));
        assert!(should_clear_done_on_exec(
            Some(&abandoned),
            false,
            Some("/system/bin/target"),
            "/system/bin/target",
            false,
            2_600,
        ));
    }
}
