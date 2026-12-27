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

//! Isolates the mount namespace of `zygote_next`. Isolation starts from the
//! init ptrace monitor or from kernel exec events, whichever the active tracking
//! mode provides; modes without either leave it in init's mount namespace.

use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

use crate::config;
use crate::daemon::Daemon;
use crate::log::{logi, logw};
use crate::mount_info;
use crate::procfs;
use crate::sys::poll::{self, WatchEvent};
use crate::sys::{self, Pid};

const PROCESS_NAME: &str = "zygote_next";
const MOUNTINFO_PATH: &str = "/proc/self/mountinfo";

pub fn is_process(pid: Pid, exe: &str) -> bool {
    procfs::basename(exe) == PROCESS_NAME
        && procfs::parent_pid(pid) == Some(1)
        && procfs::effective_uid(pid) == Some(0)
}

pub fn enabled() -> bool {
    config::effective().isolate_zygote_next == config::ISOLATE_ZYGOTE_NEXT_TRUE
}

impl Daemon {
    pub fn request_zygote_next_isolation(&mut self, pid: Pid, exe: &str) -> bool {
        if !enabled() || !is_process(pid, exe) {
            return false;
        }
        let Some(ticks) = procfs::start_time_ticks(pid) else {
            return false;
        };
        if self.zygote_next_attempts.get(&pid) == Some(&ticks) {
            return true;
        }
        if procfs::foreign_tracer(pid).is_some() {
            logw!("zygote_next (pid {pid}) is already traced; skipping mount isolation");
            return false;
        }
        self.zygote_next_attempts.insert(pid, ticks);
        let executable = self.module_dir.join("bin").join("znnd");
        let pid_text = pid.to_string();
        let ticks_text = ticks.to_string();
        match sys::process::spawn_detached_args(
            &executable,
            &["--ctl", "isolate-zygote-next", &pid_text, &ticks_text],
        ) {
            Ok(helper) => {
                logi!(
                    "isolating the mount namespace of zygote_next (pid {pid}); helper pid {helper}"
                );
                true
            }
            Err(error) => {
                logw!("cannot start the zygote_next mount isolator: {error}");
                self.zygote_next_attempts.remove(&pid);
                false
            }
        }
    }
}

pub fn spawn_cleaner(executable: &Path, pid: Pid) -> io::Result<Pid> {
    let ticks = procfs::start_time_ticks(pid).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "zygote_next exited before its mount namespace could be isolated",
        )
    })?;
    let pid_text = pid.to_string();
    let ticks_text = ticks.to_string();
    sys::process::spawn_detached_args(
        executable,
        &["--ctl", "clean-zygote-next-mount", &pid_text, &ticks_text],
    )
}

pub fn clean_mount_namespace(pid: Pid, start_ticks: u64) -> i32 {
    let exe = procfs::read_exe_path(pid);
    if !procfs::same_process(pid, Some(start_ticks)) || !is_process(pid, &exe) {
        logw!("refusing to clean mounts for a changed zygote_next (pid {pid})");
        return 1;
    }
    let namespace = match File::open(format!("/proc/{pid}/ns/mnt")) {
        Ok(namespace) => namespace,
        Err(error) => {
            logw!("cannot open the mount namespace of zygote_next (pid {pid}): {error}");
            return 1;
        }
    };
    finish_mount_cleanup(pid, start_ticks, namespace)
}

pub(crate) fn finish_mount_cleanup(pid: Pid, start_ticks: u64, namespace: File) -> i32 {
    if let Err(error) = sys::mount::set_namespace(namespace.as_raw_fd()) {
        logw!("cannot enter the mount namespace of zygote_next (pid {pid}): {error}");
        return 1;
    }
    if let Err(error) = sys::mount::make_mounts_slave_and_shared() {
        logw!("cannot set mount propagation for zygote_next (pid {pid}): {error}");
        return 1;
    }
    let mountinfo = match File::open(MOUNTINFO_PATH) {
        Ok(mountinfo) => mountinfo,
        Err(error) => {
            logw!("cannot watch mounts of zygote_next (pid {pid}): {error}");
            return 1;
        }
    };
    let pidfd = match sys::process::pidfd_open(pid) {
        Ok(pidfd) => Some(pidfd),
        Err(error) => {
            logw!(
                "cannot watch the exit of zygote_next (pid {pid}): {error}; polling /proc instead"
            );
            None
        }
    };
    let mut first = true;
    loop {
        let removed = unmount_root_mounts();
        if first {
            logi!(
                "isolated the mount namespace of zygote_next (pid {pid}); hid {removed} root-backed mount(s)"
            );
            first = false;
        } else if removed > 0 {
            logi!("zygote_next (pid {pid}) gained {removed} root-backed mount(s); hid them");
        }
        let target_fd = pidfd.as_ref().map(AsRawFd::as_raw_fd);
        match poll::watch_mount_and_target(mountinfo.as_raw_fd(), target_fd, 1_000) {
            Ok(WatchEvent::MountChanged) => {}
            Ok(WatchEvent::TargetExited) => break,
            Ok(WatchEvent::Timeout) => {
                if pidfd.is_none() && !procfs::same_process(pid, Some(start_ticks)) {
                    break;
                }
            }
            Err(error) => {
                logw!("cannot watch mounts of zygote_next (pid {pid}): {error}");
                break;
            }
        }
    }
    logi!("stopped isolating the mount namespace of zygote_next (pid {pid})");
    0
}

fn unmount_root_mounts() -> usize {
    let contents = match fs::read_to_string(MOUNTINFO_PATH) {
        Ok(contents) => contents,
        Err(error) => {
            logw!("cannot read {MOUNTINFO_PATH}: {error}");
            return 0;
        }
    };
    let mut removed = 0;
    for target in mount_info::root_mount_targets(&contents) {
        match sys::mount::unmount_detached(&target) {
            Ok(()) => removed += 1,
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::EINVAL)) => {}
            Err(error) => logw!("cannot hide mount {target}: {error}"),
        }
    }
    removed
}

pub fn handle_ctl(arguments: &[String]) -> i32 {
    let [pid, ticks] = arguments else {
        return 1;
    };
    let (Ok(pid), Ok(ticks)) = (pid.parse::<Pid>(), ticks.parse::<u64>()) else {
        return 1;
    };
    clean_mount_namespace(pid, ticks)
}

pub fn handle_isolate_ctl(arguments: &[String]) -> i32 {
    let [pid, ticks] = arguments else {
        return 1;
    };
    let (Ok(pid), Ok(ticks)) = (pid.parse::<Pid>(), ticks.parse::<u64>()) else {
        return 1;
    };
    crate::zygote_next_attach::isolate_running(pid, ticks)
}
