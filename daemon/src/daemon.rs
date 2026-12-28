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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::builtin_zygisk::{self, ZygoteStatus};
use crate::config;
use crate::log::{loge, logi, logw};
use crate::mode::{Candidate, InitCoord, RECONCILE_STARTUP_MS};
use crate::paths;
use crate::procfs;
use crate::state::StateWriter;
use crate::sys::fs as raw_fs;
use crate::sys::inotify::Inotify;
use crate::sys::page;
use crate::sys::poll::Poller;
use crate::sys::wait;
use crate::sys::wakeup::Wakeup;
use crate::sys::{Pid, process, signal};
use crate::system::{self, SystemInfo};
use crate::targets::{ModuleInfo, Target};
use crate::trace::{State, Tracee};

pub const MODULE_ID: &str = "zygisknextsu";
pub const VERSION: &str = env!("ZNN_VERSION");

const SHUTDOWN_RELEASE_BUDGET_MS: u64 = 800;
const SHUTDOWN_DRAIN_TIMEOUT_MS: u64 = 10_000;
const PROC_ACTIVE_SLEEP_MS: u64 = 5;
const PROC_IDLE_SLEEP_MS: u64 = 40;
const LATE_PROC_IDLE_SLEEP_MS: u64 = 100;
const ACTIVE_TRACEE_CAP_MS: u64 = 25;
const RECHECK_POLL_MS: u64 = 10;
const DEFERRED_POLL_MS: u64 = 50;
const BPF_UPGRADE_CHECK_MS: u64 = 5_000;
const HOUSEKEEPING_INTERVAL_MS: u64 = 60_000;
const FALLBACK_RESCAN_INTERVAL_MS: u64 = 15_000;
const PROP_UPDATE_MIN_INTERVAL_MS: u64 = 2_000;
const HOT_UPDATE_DRAIN_BUDGET_MS: u64 = 200;
const HOT_UPDATE_RETRY_MS: u64 = 15_000;
const HOT_UPDATE_SETTLE_MS: u64 = 1_000;
const HOT_UPDATE_SETTLE_WINDOW: Duration = Duration::from_millis(2_000);
const PENDING_FORK_TTL_MS: u64 = 10_000;

static RESCAN: AtomicBool = AtomicBool::new(false);
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tracking {
    Kernel,
    Ptrace,
    Proc,
    Late,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ModeReason {
    KernelUnavailable,
    PtraceUnavailable,
    OtherLoaderActive,
    SwitchDeferred,
    RestartRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoneExec {
    pub exe: String,
    pub recorded_ms: u64,
    pub injected: bool,
    pub start_ticks: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    ino: u64,
    mtime: i64,
    mtime_nsec: i64,
    len: u64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let metadata = fs::metadata(path).ok()?;
    Some(FileStamp {
        ino: metadata.ino(),
        mtime: metadata.mtime(),
        mtime_nsec: metadata.mtime_nsec(),
        len: metadata.len(),
    })
}
impl Tracking {
    pub fn as_str(self) -> &'static str {
        match self {
            Tracking::Kernel => "kernel",
            Tracking::Ptrace => "ptrace",
            Tracking::Proc => "proc",
            Tracking::Late => "late",
        }
    }
}

#[derive(Debug)]
pub struct Daemon {
    pub targets: Vec<Target>,
    pub modules: BTreeMap<String, ModuleInfo>,
    pub system: SystemInfo,
    pub started_at_ticks: u64,
    pub loader64: PathBuf,
    pub loader32: PathBuf,
    pub module_dir: PathBuf,
    pub verified: crate::machikado::VerifiedModule,
    pub state: StateWriter,
    pub kernel: Option<crate::kernel::KernelTracker>,
    pub mode: Tracking,
    pub requested_mode: String,
    pub mode_reason: Option<ModeReason>,
    pub init_coord: Option<InitCoord>,
    pub zygotes: [ZygoteStatus; 2],
    pub deny: crate::denylist::DenyManager,
    pub hot_update: bool,
    pub hot_update_checked: Option<(String, u64)>,
    pub hot_update_failed_attempts: u32,
    pub tracees: HashMap<Pid, Tracee>,
    pub pending_fork_children: HashMap<Pid, u64>,
    pub recently_detached_children: HashMap<Pid, u64>,
    pub zygote_next_attempts: HashMap<Pid, u64>,
    pub done: HashSet<Pid>,
    pub done_exec: HashMap<Pid, DoneExec>,
    pub ignored: HashMap<Pid, u64>,
    pub candidates: HashMap<Pid, Candidate>,
    pub yielded: HashSet<Pid>,
    pub deferred: HashMap<Pid, u64>,
    pub recheck: HashMap<Pid, u64>,
    pub last_allocated_pid: Option<Pid>,
    pub proc_scan_active: bool,
    pub proc_scan_primed: bool,
    pub last_proc_scan_ms: u64,
    pub last_ignored_reverify_ms: u64,
    pub last_rescan_ms: Option<u64>,
    pub last_bpf_upgrade_check_ms: u64,
    pub next_reconcile_ms: u64,
    pub last_prop_update_ms: u64,
    pub shutting_down: bool,
    pub shutdown_deadline_ms: u64,
    wakeup: Option<Wakeup>,
    inotify: Option<Inotify>,
    config_stamp: Option<FileStamp>,
}

impl Daemon {
    pub fn new(
        module_dir: PathBuf,
        handoff: Option<&[u8]>,
        verified: crate::machikado::VerifiedModule,
    ) -> Self {
        process::set_process_name("znnd");
        // Log before anything that can fail or block: a daemon that dies or
        // stalls during startup must not do so silently.
        logi!("ZNNext {VERSION} starting");

        let settings = config::effective();
        let requested_mode = settings.mode.clone();
        let hot_update = settings.hot_update == config::HOT_UPDATE_TRUE;
        let run_apply_zn = handoff.is_none()
            && settings.disable_zn == config::DISABLE_ZN_TRUE
            && crate::zn::should_manage_zn();

        let now = procfs::now_ms();
        let wakeup = match Wakeup::new() {
            Ok(wakeup) => Some(wakeup),
            Err(error) => {
                logw!("cannot create signal wakeup pipe: {error}; falling back to timed polling");
                None
            }
        };
        let inotify = match Inotify::new() {
            Ok(inotify) => Some(inotify),
            Err(error) => {
                logw!(
                    "cannot initialize inotify watcher: {error}; falling back to periodic rescan"
                );
                None
            }
        };

        let mut daemon = Self {
            targets: Vec::new(),
            modules: BTreeMap::new(),
            system: SystemInfo::default(),
            started_at_ticks: procfs::start_time_ticks(std::process::id() as Pid).unwrap_or(0),
            loader64: module_dir.join("lib64").join("libzn_loader.so"),
            loader32: module_dir.join("lib").join("libzn_loader.so"),
            module_dir,
            verified,
            state: StateWriter::default(),
            kernel: None,
            mode: Tracking::Ptrace,
            requested_mode: requested_mode.clone(),
            mode_reason: None,
            init_coord: None,
            zygotes: [ZygoteStatus::default(), ZygoteStatus::default()],
            deny: crate::denylist::DenyManager::new(),
            hot_update,
            hot_update_checked: None,
            hot_update_failed_attempts: 0,
            tracees: HashMap::new(),
            pending_fork_children: HashMap::new(),
            recently_detached_children: HashMap::new(),
            zygote_next_attempts: HashMap::new(),
            done: HashSet::new(),
            done_exec: HashMap::new(),
            ignored: HashMap::new(),
            candidates: HashMap::new(),
            yielded: HashSet::new(),
            deferred: HashMap::new(),
            recheck: HashMap::new(),
            last_allocated_pid: None,
            proc_scan_active: false,
            proc_scan_primed: false,
            last_proc_scan_ms: 0,
            last_ignored_reverify_ms: now,
            last_rescan_ms: Some(now),
            last_bpf_upgrade_check_ms: 0,
            next_reconcile_ms: now.saturating_add(RECONCILE_STARTUP_MS),
            last_prop_update_ms: 0,
            shutting_down: false,
            shutdown_deadline_ms: 0,
            wakeup,
            inotify,
            config_stamp: file_stamp(Path::new(paths::CONFIG_FILE)),
        };

        daemon.system = system::collect();
        daemon.deny.refresh(
            &daemon.system,
            daemon.verified.has_zygisk(true) || daemon.verified.has_zygisk(false),
            true,
        );
        daemon.check_loaders();
        crate::update::log_status();
        signal::set_handler(signal::SIGCHLD, on_sigchld);
        signal::set_handler(signal::SIGHUP, on_sighup);
        //`--ctl exit` and `--ctl restart` end us with SIGTERM, and a tracee that
        //is parked on an entry breakpoint must not be left holding it
        signal::set_handler(signal::SIGTERM, on_sigterm);

        crate::zn_control::start();

        daemon.collect_targets();
        daemon.refresh_inotify_watches();
        daemon.zygotes = builtin_zygisk::discover_zygote_status();
        if let Some(bytes) = handoff {
            daemon.restore_state(bytes);
        }
        logi!("collected {} zn modules", daemon.targets.len());

        if crate::mode::needs_early_kernel(&requested_mode) {
            daemon.start_kernel_tracker();
        }

        daemon.select_mode();
        if run_apply_zn {
            daemon.spawn_apply_zn();
        }
        daemon
    }

    fn spawn_apply_zn(&self) {
        let executable = self.module_dir.join("bin").join("znnd");
        if let Err(error) =
            process::spawn_detached_args(&executable, &["--ctl", "apply-zn", "wait"])
        {
            logw!("cannot spawn apply-zn helper: {error}");
        }
    }

    pub fn run(&mut self) -> ! {
        self.open_state_socket();
        self.apply_prop_text();
        self.state.dirty = false;
        self.last_prop_update_ms = procfs::now_ms();
        self.maybe_hot_update();
        let mut poller = Poller::new();

        loop {
            if let Some(wakeup) = &self.wakeup {
                wakeup.drain();
            }

            if SHUTDOWN.swap(false, Ordering::SeqCst) {
                if !self.shutting_down {
                    self.shutting_down = true;
                    self.shutdown_deadline_ms = procfs::now_ms() + SHUTDOWN_DRAIN_TIMEOUT_MS;
                    logi!("shutting down: releasing the tracees we are holding");
                }
                let fast_deadline = procfs::now_ms() + SHUTDOWN_RELEASE_BUDGET_MS;
                loop {
                    self.reap_traces();
                    if self.release_tracees() && self.all_injections_drained() {
                        break;
                    }
                    if procfs::now_ms() >= fast_deadline {
                        logi!(
                            "shutdown: waiting for in-flight injection(s) to finish before exiting"
                        );
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
            if self.shutting_down {
                self.reap_traces();
                if self.release_tracees() && self.all_injections_drained() {
                    break;
                }
                let now = procfs::now_ms();
                if now >= self.shutdown_deadline_ms {
                    loge!(
                        "cannot drain every in-flight tracee within {} ms; aborting shutdown to avoid leaving a trap instruction in a target",
                        SHUTDOWN_DRAIN_TIMEOUT_MS
                    );
                    self.shutting_down = false;
                    self.shutdown_deadline_ms = 0;
                    self.state.dirty = true;
                } else {
                    if self
                        .state
                        .server
                        .as_ref()
                        .is_some_and(|server| server.has_ready(&poller))
                    {
                        self.serve_state();
                    }
                    self.wait_for_events(&mut poller, Some(10));
                    continue;
                }
            }

            self.reap_traces();

            let fs_changed = self.inotify.as_ref().is_some_and(Inotify::drain);
            let rescan = RESCAN.swap(false, Ordering::SeqCst);
            if rescan || fs_changed {
                let stamp = file_stamp(Path::new(paths::CONFIG_FILE));
                let config_changed = stamp != self.config_stamp;
                self.config_stamp = stamp;
                if rescan || config_changed {
                    self.reload_settings();
                    self.state.dirty = true;
                }
                if config_changed {
                    self.deny.refresh(
                        &self.system,
                        self.verified.has_zygisk(true) || self.verified.has_zygisk(false),
                        true,
                    );
                }
                self.collect_targets();
                self.refresh_inotify_watches();
                if rescan || config_changed {
                    self.apply_requested_mode();
                }
                self.maybe_hot_update();
                poller.clear();
                if rescan {
                    self.state.dirty = true;
                    logi!("rescanned znn targets ({})", self.targets.len());
                }
            }

            match self.mode {
                Tracking::Kernel => {
                    let lost = self.poll_kernel(&poller);
                    self.reconcile_targets(lost);
                }
                Tracking::Proc => self.poll_processes(),
                Tracking::Late => {
                    if self.kernel.is_some() {
                        let lost = self.poll_kernel(&poller);
                        self.reconcile_targets(lost);
                    } else {
                        self.poll_processes();
                    }
                }
                Tracking::Ptrace => {}
            }

            if self.init_coord.is_some() {
                self.advance_init_coord();
            }

            self.retry_deferred();
            self.reap_traces();
            self.expire_pending();
            self.recheck_pending();

            if self
                .state
                .server
                .as_ref()
                .is_some_and(|server| server.has_ready(&poller))
            {
                self.serve_state();
            }

            let now = procfs::now_ms();
            if self.kernel.as_ref().is_some_and(|k| k.bpf_pending())
                && now.saturating_sub(self.last_bpf_upgrade_check_ms) >= BPF_UPGRADE_CHECK_MS
            {
                self.last_bpf_upgrade_check_ms = now;
                self.upgrade_kernel_sources();
            }

            let housekeeping_interval = if self.inotify.is_some() {
                HOUSEKEEPING_INTERVAL_MS
            } else {
                FALLBACK_RESCAN_INTERVAL_MS
            };
            if self
                .last_rescan_ms
                .is_none_or(|last_rescan| now.saturating_sub(last_rescan) >= housekeeping_interval)
            {
                self.collect_targets();
                self.deny.refresh(
                    &self.system,
                    self.verified.has_zygisk(true) || self.verified.has_zygisk(false),
                    false,
                );
                self.prune_zygote_status();
                self.refresh_inotify_watches();
                self.last_rescan_ms = Some(now);
                if self.mode == Tracking::Kernel
                    || (self.mode == Tracking::Late && self.kernel.is_some())
                {
                    self.prune_kernel_bookkeeping();
                }
                if !self.deferred.is_empty() {
                    self.prune_deferred();
                }
                self.recheck.retain(|pid, _| procfs::is_alive(*pid));
                self.pending_fork_children
                    .retain(|_, seen_at| now.saturating_sub(*seen_at) < PENDING_FORK_TTL_MS);
                self.recently_detached_children
                    .retain(|_, seen_at| now.saturating_sub(*seen_at) < PENDING_FORK_TTL_MS);
                self.zygote_next_attempts
                    .retain(|pid, ticks| procfs::same_process(*pid, Some(*ticks)));
                self.maybe_hot_update();
            }

            if self.state.dirty
                && (now.saturating_sub(self.last_prop_update_ms) >= PROP_UPDATE_MIN_INTERVAL_MS
                    || self.last_prop_update_ms == 0)
            {
                self.open_state_socket();
                self.apply_prop_text();
                self.state.dirty = false;
                self.last_prop_update_ms = now;
            }

            let hot_update_now = procfs::now_ms();
            if self.hot_update
                && !self.shutting_down
                && self.all_injections_drained()
                && self
                    .hot_update_checked
                    .as_ref()
                    .is_some_and(|(_, retry_at)| {
                        *retry_at != u64::MAX && hot_update_now >= *retry_at
                    })
            {
                self.maybe_hot_update();
            }

            let timeout_ms = self.next_wait_timeout_ms(procfs::now_ms());
            self.wait_for_events(&mut poller, timeout_ms);
        }

        if self.state.dirty {
            self.apply_prop_text();
            self.state.dirty = false;
        }
        self.stop_kernel_tracker();
        process::exit_now(0)
    }

    fn refresh_inotify_watches(&mut self) {
        let Some(watcher) = self.inotify.as_mut() else {
            return;
        };
        let mut desired = HashSet::new();
        let modules_root = Path::new(paths::MODULES_DIR);
        if modules_root.is_dir() {
            desired.insert(modules_root.to_path_buf());
        }
        if let Ok(entries) = fs::read_dir(modules_root) {
            for entry in entries.flatten() {
                let file_name = entry.file_name();
                let Some(id) = file_name.to_str() else {
                    continue;
                };
                if crate::targets::is_excluded_module_id(id) {
                    continue;
                }
                let path = entry.path();
                if path.is_dir() {
                    desired.insert(path);
                }
            }
        }
        let state_dir = Path::new(paths::STATE_DIR);
        if state_dir.is_dir() {
            desired.insert(state_dir.to_path_buf());
        }
        let mut child_watches: Vec<(PathBuf, &'static [u8])> = Vec::new();
        if self.hot_update {
            let update_root = Path::new(paths::MODULES_UPDATE_DIR);
            if update_root.is_dir() {
                desired.insert(update_root.to_path_buf());
                let staged = update_root.join(MODULE_ID);
                if staged.is_dir() {
                    desired.insert(staged);
                }
            } else if let Some(parent) = update_root.parent()
                && parent.is_dir()
            {
                child_watches.push((parent.to_path_buf(), b"modules_update"));
            }
        }
        watcher.sync_watches(&desired, &child_watches);
    }

    fn next_wait_timeout_ms(&self, now: u64) -> Option<u64> {
        let mut timeout: Option<u64> = None;
        let mut cap = |ms: u64| {
            timeout = Some(timeout.map_or(ms, |cur| cur.min(ms)));
        };

        if self.wakeup.is_none() || self.shutting_down {
            cap(10);
        }
        if self.hot_update
            && !self.shutting_down
            && self.all_injections_drained()
            && let Some((_, retry_at)) = &self.hot_update_checked
            && *retry_at != u64::MAX
        {
            cap(retry_at.saturating_sub(now));
        }
        if let Some(coord) = &self.init_coord {
            cap(coord.next_deadline_ms().saturating_sub(now));
        }

        let mut has_active_injection = false;
        for tracee in self.tracees.values() {
            if tracee.state != State::Traced {
                has_active_injection = true;
                if tracee.state == State::Entry && tracee.deadline_ms != 0 {
                    cap(tracee.deadline_ms.saturating_sub(now));
                }
            }
        }
        if has_active_injection {
            cap(ACTIVE_TRACEE_CAP_MS);
        }
        if !self.recheck.is_empty() {
            cap(RECHECK_POLL_MS);
        }
        if !self.deferred.is_empty() {
            cap(DEFERRED_POLL_MS);
        }
        if let Some(server) = &self.state.server
            && let Some(client_ms) = server.next_timeout_ms()
        {
            cap(client_ms);
        }
        if self.state.dirty {
            let prop_due = if self.last_prop_update_ms == 0 {
                0
            } else {
                self.last_prop_update_ms
                    .saturating_add(PROP_UPDATE_MIN_INTERVAL_MS)
                    .saturating_sub(now)
            };
            cap(prop_due);
        }

        match self.mode {
            Tracking::Proc => {
                if !self.targets.is_empty() || !self.candidates.is_empty() {
                    cap(if self.proc_scan_active {
                        PROC_ACTIVE_SLEEP_MS
                    } else {
                        PROC_IDLE_SLEEP_MS
                    });
                }
            }
            Tracking::Late if self.kernel.is_none() => {
                if !self.targets.is_empty() || !self.candidates.is_empty() {
                    cap(if self.proc_scan_active {
                        PROC_ACTIVE_SLEEP_MS
                    } else {
                        LATE_PROC_IDLE_SLEEP_MS
                    });
                }
            }
            Tracking::Kernel | Tracking::Late => {
                if !self.targets.is_empty() {
                    cap(self.next_reconcile_ms.saturating_sub(now));
                }
                if self.kernel.as_ref().is_some_and(|k| k.bpf_pending()) {
                    let bpf_due = self
                        .last_bpf_upgrade_check_ms
                        .saturating_add(BPF_UPGRADE_CHECK_MS)
                        .saturating_sub(now);
                    cap(bpf_due);
                }
            }
            Tracking::Ptrace => {}
        }

        let housekeeping_interval = if self.inotify.is_some() {
            HOUSEKEEPING_INTERVAL_MS
        } else {
            FALLBACK_RESCAN_INTERVAL_MS
        };
        let next_housekeeping = self
            .last_rescan_ms
            .map_or(0, |last| last.saturating_add(housekeeping_interval));
        cap(next_housekeeping.saturating_sub(now));

        timeout
    }

    fn wait_for_events(&self, poller: &mut Poller, timeout_ms: Option<u64>) {
        poller.clear();
        if let Some(wakeup) = &self.wakeup {
            poller.add_readable(wakeup.descriptor());
        }
        if let Some(server) = &self.state.server {
            server.register_poll(poller);
        }
        if !self.shutting_down
            && let Some(watcher) = &self.inotify
        {
            poller.add_readable(watcher.descriptor());
        }
        if !self.shutting_down
            && matches!(self.mode, Tracking::Kernel | Tracking::Late)
            && let Some(kernel) = &self.kernel
        {
            kernel.register_poll(poller);
        }
        if let Err(error) = poller.wait(timeout_ms)
            && error.kind() != io::ErrorKind::Interrupted
        {
            logw!("poll failed: {error}");
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub(crate) fn drop_daemon_fds_in_child(&mut self) {
        drop(self.state.server.take());
        drop(self.wakeup.take());
        drop(self.inotify.take());
        if let Some(kernel) = self.kernel.as_mut() {
            kernel.close_fds_in_child();
        }
    }

    pub(crate) fn mark_done(&mut self, pid: Pid, exe: &str, injected: bool) {
        self.candidates.remove(&pid);
        self.deferred.remove(&pid);
        self.recheck.remove(&pid);
        self.done.insert(pid);
        self.done_exec.insert(
            pid,
            DoneExec {
                exe: exe.to_owned(),
                recorded_ms: procfs::now_ms(),
                injected,
                start_ticks: procfs::start_time_ticks(pid),
            },
        );
        if let Some(role) = builtin_zygisk::zygote_role(pid, exe) {
            let status = &mut self.zygotes[role.index()];
            let start_ticks = procfs::start_time_ticks(pid);
            if status.pid != Some(pid)
                || status.injected != injected
                || status.start_ticks != start_ticks
            {
                status.pid = Some(pid);
                status.injected = injected;
                status.start_ticks = start_ticks;
                self.state.dirty = true;
            }
        }
    }

    pub(crate) fn clear_done(&mut self, pid: Pid) {
        self.done.remove(&pid);
        self.done_exec.remove(&pid);
    }

    fn all_injections_drained(&self) -> bool {
        self.tracees
            .values()
            .all(|tracee| tracee.state == State::Traced)
    }

    fn reload_settings(&mut self) {
        self.hot_update = config::effective().hot_update == config::HOT_UPDATE_TRUE;
    }

    fn note_hot_update_failure(&mut self, update_dir: &Path, report: impl FnOnce()) -> u64 {
        let settling = crate::update::recently_modified(update_dir, HOT_UPDATE_SETTLE_WINDOW);
        if !settling {
            self.hot_update_failed_attempts = self.hot_update_failed_attempts.saturating_add(1);
        }
        let (delay, should_report) = hot_update_retry(self.hot_update_failed_attempts, settling);
        if should_report {
            report();
        }
        delay
    }

    fn maybe_hot_update(&mut self) {
        if !self.hot_update || self.shutting_down {
            return;
        }
        let Some(update_dir) = crate::update::pending_dir() else {
            self.hot_update_checked = None;
            return;
        };
        let now = procfs::now_ms();
        let fingerprint = crate::update::fingerprint(&update_dir);
        let fingerprint_changed = self
            .hot_update_checked
            .as_ref()
            .is_none_or(|(checked, _)| *checked != fingerprint);
        if !self.all_injections_drained() {
            if fingerprint_changed {
                self.hot_update_checked = Some((String::new(), now));
            }
            return;
        }
        if fingerprint_changed {
            self.hot_update_failed_attempts = 0;
        }
        if let Some((checked, retry_at)) = &self.hot_update_checked
            && *checked == fingerprint
            && now < *retry_at
        {
            return;
        }

        let verified = match crate::machikado::verify_module_open(&update_dir) {
            Ok(verified) => verified,
            Err(error) => {
                let delay = self.note_hot_update_failure(&update_dir, || {
                    logw!("hot update: refusing {}: {error}", update_dir.display());
                });
                self.hot_update_checked = Some((fingerprint, now + delay));
                return;
            }
        };

        let znnd_file = match verified.open_verified_file("bin/znnd") {
            Ok((file, _)) => file,
            Err(error) => {
                let delay = self.note_hot_update_failure(&update_dir, || {
                    logw!(
                        "hot update: cannot open verified bin/znnd in {}: {error}",
                        update_dir.display()
                    );
                });
                self.hot_update_checked = Some((fingerprint, now + delay));
                return;
            }
        };
        drop(verified.root_fd);

        if crate::update::running_from_file(&znnd_file) {
            self.hot_update_checked = Some((fingerprint, u64::MAX));
            return;
        }
        if !znnd_file
            .metadata()
            .is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
        {
            let delay = self.note_hot_update_failure(&update_dir, || {
                logw!(
                    "hot update: bin/znnd in {} is not executable",
                    update_dir.display()
                );
            });
            self.hot_update_checked = Some((fingerprint, now + delay));
            return;
        }

        let handoff_stdin = match serde_json::to_vec(&self.state_report())
            .map_err(io::Error::other)
            .and_then(|bytes| crate::handoff::prepare_in_place(&bytes))
        {
            Ok(fd) => Some(fd),
            Err(error) => {
                logw!("hot update: cannot prepare daemon state: {error}");
                self.hot_update_checked = Some((fingerprint, now + HOT_UPDATE_RETRY_MS));
                return;
            }
        };

        if self.tracees.contains_key(&1) && !self.hand_over_init() {
            logw!("hot update: cannot hand over init yet; deferring");
            self.hot_update_checked = Some((fingerprint, procfs::now_ms() + HOT_UPDATE_RETRY_MS));
            return;
        }

        self.shutting_down = true;
        self.detach_all_traced();
        self.reap_traces();
        let drain_deadline = procfs::now_ms() + HOT_UPDATE_DRAIN_BUDGET_MS;
        while !self.tracees.is_empty() {
            self.reap_traces();
            self.detach_all_traced();
            let _ = self.release_tracees();
            if self.tracees.is_empty() || procfs::now_ms() >= drain_deadline {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        self.reap_traces();
        if !self.tracees.is_empty() {
            logw!(
                "hot update: {} tracee(s) still active after {} ms; deferring",
                self.tracees.len(),
                HOT_UPDATE_DRAIN_BUDGET_MS
            );
            self.shutting_down = false;
            if self.mode == Tracking::Ptrace && !self.tracees.contains_key(&1) {
                self.select_mode();
            }
            self.hot_update_checked = Some((fingerprint, procfs::now_ms() + HOT_UPDATE_RETRY_MS));
            return;
        }

        if self.state.dirty {
            self.apply_prop_text();
            self.state.dirty = false;
        }
        self.stop_kernel_tracker();
        self.state.server = None;

        let handoff_ready = match handoff_stdin {
            Some(fd) => match process::install_as_stdin(fd) {
                Ok(()) => true,
                Err(error) => {
                    logw!("hot update: cannot attach state handoff to stdin: {error}");
                    process::redirect_stdin_null();
                    false
                }
            },
            None => false,
        };

        let staged_version = verified.version.as_deref().unwrap_or("unknown");
        logi!(
            "hot update: staged version \"{staged_version}\" verified; execing daemon from {}",
            update_dir.display()
        );

        let argv0_path = update_dir.join("bin").join("znnd");
        let env_override = [(crate::handoff::ENV, handoff_ready.then_some("1"))];
        let error = process::exec_fd(
            znnd_file.as_fd(),
            argv0_path.as_os_str(),
            &[update_dir.as_os_str()],
            &env_override,
        );

        loge!(
            "hot update: failed to exec staged znnd from {}: {error}; recovering",
            update_dir.display()
        );
        process::redirect_stdin_null();
        self.shutting_down = false;
        self.hot_update_checked = Some((fingerprint, procfs::now_ms() + HOT_UPDATE_RETRY_MS));
        self.open_state_socket();
        self.select_mode();
    }

    fn check_loaders(&mut self) {
        let mut unreadable = 0;
        let page_size = page::size();
        let skip_absent_loader32 = cfg!(target_pointer_width = "64")
            && !cfg!(target_arch = "riscv64")
            && system::secondary_abi().is_none();
        let expected_loaders = if cfg!(target_arch = "riscv64") {
            [
                ("lib64/libzn_loader.so", &self.loader64, true),
                ("lib/libzn_loader.so", &self.loader32, true),
            ]
        } else if cfg!(target_pointer_width = "32") {
            [
                ("lib64/libzn_loader.so", &self.loader64, false),
                ("lib/libzn_loader.so", &self.loader32, false),
            ]
        } else {
            [
                ("lib64/libzn_loader.so", &self.loader64, true),
                ("lib/libzn_loader.so", &self.loader32, false),
            ]
        };

        for (rel_path, path, expected_is_64) in expected_loaders {
            if rel_path == "lib/libzn_loader.so"
                && skip_absent_loader32
                && !self.verified.has_file(rel_path)
            {
                continue;
            }
            let (file, bytes) = match self.verified.open_verified_file(rel_path) {
                Ok(opened) => opened,
                Err(error) => {
                    loge!("loader {} not readable: {error}", path.display());
                    unreadable += 1;
                    continue;
                }
            };
            match raw_fs::fgetxattr(&file, "security.selinux") {
                Ok(label) => logi!(
                    "loader {} label {}",
                    path.display(),
                    String::from_utf8_lossy(&label)
                ),
                Err(error) => loge!(
                    "loader {}: cannot read selinux label: {error}",
                    path.display()
                ),
            }
            if let Some(align) = crate::elf::min_load_align_bytes(&bytes)
                && align < page_size
            {
                loge!(
                    "loader {} is only {align}-byte aligned, but this device uses {page_size}-byte pages",
                    path.display()
                );
                self.state.status_reason = format!("loader not {} KB aligned", page_size / 1024);
            }
            if let Some(header) = crate::elf::header_of_bytes(&bytes)
                && header.is_64 != expected_is_64
            {
                loge!(
                    "loader {} is {}-bit, but the daemon expects {}-bit",
                    path.display(),
                    if header.is_64 { 64 } else { 32 },
                    if expected_is_64 { 64 } else { 32 }
                );
                self.state.status_reason = "loader architecture mismatch".to_owned();
            }
        }
        if unreadable > 0 {
            self.state.status_reason = "cannot read the loader".to_owned();
        }
    }

    fn reap_traces(&mut self) {
        loop {
            match wait::waitpid(-1, wait::WALL | wait::WNOHANG) {
                Ok(Some((pid, status))) => self.handle_event(pid, status),
                Ok(None) => break,
                Err(error) => {
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if error.raw_os_error() == Some(wait::ECHILD) {
                        break;
                    }
                    loge!("waitpid failed: {error}");
                    break;
                }
            }
        }
    }
}

fn hot_update_retry(attempts: u32, settling: bool) -> (u64, bool) {
    if settling {
        return (HOT_UPDATE_SETTLE_MS, false);
    }
    match attempts {
        0 | 1 => (HOT_UPDATE_SETTLE_MS, false),
        2 => (HOT_UPDATE_RETRY_MS, true),
        _ => (HOT_UPDATE_RETRY_MS, false),
    }
}

extern "C" fn on_sigchld(_signal: i32) {
    signal::wake();
}

extern "C" fn on_sighup(_signal: i32) {
    RESCAN.store(true, Ordering::SeqCst);
    signal::wake();
}

extern "C" fn on_sigterm(_signal: i32) {
    SHUTDOWN.store(true, Ordering::SeqCst);
    signal::wake();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hot_update_retry_settles_quickly_then_reports_once() {
        assert_eq!(hot_update_retry(1, false), (HOT_UPDATE_SETTLE_MS, false));
        assert_eq!(hot_update_retry(2, false), (HOT_UPDATE_RETRY_MS, true));
        assert_eq!(hot_update_retry(3, false), (HOT_UPDATE_RETRY_MS, false));
        assert_eq!(hot_update_retry(40, false), (HOT_UPDATE_RETRY_MS, false));
        assert_eq!(hot_update_retry(40, true), (HOT_UPDATE_SETTLE_MS, false));
        assert_eq!(hot_update_retry(2, true), (HOT_UPDATE_SETTLE_MS, false));
    }

    #[test]
    fn file_stamp_changes_when_the_file_is_replaced() {
        let dir = std::env::temp_dir().join(format!("znn-stamp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config");
        assert_eq!(file_stamp(&path), None);
        fs::write(&path, b"abc").unwrap();
        let first = file_stamp(&path).unwrap();
        assert_eq!(file_stamp(&path), Some(first));
        let staged = dir.join("config.new");
        fs::write(&staged, b"xyz").unwrap();
        fs::rename(&staged, &path).unwrap();
        assert_ne!(file_stamp(&path).unwrap(), first);
        let _ = fs::remove_dir_all(&dir);
    }
}
