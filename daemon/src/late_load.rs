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

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::unistd;

use crate::builtin_zygisk;
use crate::config;
use crate::daemon::{Daemon, Tracking};
use crate::elf;
use crate::log::logi;
use crate::procfs;
use crate::sys::{Pid, process};

pub(crate) const STARTUP_ENV: &str = "ZNN_LATE_LOAD_STARTUP";
const STAGE_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn take_startup_channel() -> io::Result<Option<UnixStream>> {
    if std::env::var_os(STARTUP_ENV).as_deref() != Some("1".as_ref()) {
        return Ok(None);
    }
    let channel = UnixStream::from(unistd::dup(io::stdin())?);
    process::install_as_stdin(OwnedFd::from(File::open("/dev/null")?))?;
    Ok(Some(channel))
}

pub(crate) fn notify_ready(daemon: &Daemon, channel: Option<UnixStream>) {
    if let Some(mut channel) = channel {
        let tracing = daemon.mode == Tracking::Ptrace && daemon.tracees.contains_key(&1);
        let _ = channel.write_all(&[u8::from(tracing)]);
    }
}

fn start_daemon(module: &Path) -> io::Result<(Pid, bool)> {
    if let Some(pid) = procfs::find_daemon_pid() {
        return Ok((pid, procfs::foreign_tracer(1) == Some(pid)));
    }
    let (mut reader, writer) = UnixStream::pair()?;
    reader.set_read_timeout(Some(STAGE_TIMEOUT))?;
    let pid = process::spawn_with_startup_channel(&module.join("bin/znnd"), module, writer)?;
    let mut ready = [0u8];
    reader.read_exact(&mut ready)?;
    Ok((pid, ready[0] == 1))
}

fn control(action: &str, service: &str) -> io::Result<()> {
    let status = Command::new("/system/bin/setprop")
        .args([action, service])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{action} {service}: {status}")))
    }
}

// pidfds signal kernel task exit. Each wait blocks on that event; there is no
// timer-driven process scan. The deadline only bounds a failed shutdown.
fn wait_for_exit(descriptors: &[OwnedFd], deadline: Instant) -> io::Result<()> {
    for descriptor in descriptors {
        let mut events = [PollFd::new(descriptor.as_fd(), PollFlags::POLLIN)];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
            let timeout = PollTimeout::try_from(left).map_err(io::Error::other)?;
            match poll(&mut events, timeout) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
                Ok(_)
                    if events[0]
                        .revents()
                        .is_some_and(|flags| flags.contains(PollFlags::POLLIN)) =>
                {
                    break;
                }
                Ok(_) => return Err(io::Error::other("invalid process exit event")),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

pub(crate) fn run() -> Result<(), String> {
    recover().map_err(|error| format!("late-load: {error}"))
}

fn recover() -> io::Result<()> {
    fs::create_dir_all(crate::paths::STATE_DIR)?;
    let guard = File::open(crate::paths::STATE_DIR)?;
    guard.try_lock().map_err(io::Error::other)?;
    let module = crate::ctl::module_dir_of_self();
    let (daemon, tracing) = start_daemon(&module)?;
    let settings = config::effective();
    if settings.builtin_zygisk != config::BUILTIN_ZYGISK_TRUE {
        return Ok(());
    }
    let daemon_start = procfs::start_time_ticks(daemon).unwrap_or(0);
    let statuses = builtin_zygisk::discover_zygote_status();
    let needs_restart = statuses.iter().any(|status| {
        let Some(pid) = status.pid else {
            return false;
        };
        if !status.start_ticks.is_some_and(|start| start < daemon_start) {
            return false;
        }
        let exe = procfs::read_exe_path(pid);
        let Some(header) = elf::header_of_file(Path::new(&exe)) else {
            return false;
        };
        let arch = elf::arch_of(&header);
        let (engine, _) = settings.engines_for(arch.is_64());
        builtin_zygisk::injection_enabled(pid, &exe)
            && engine != "disable"
            && module
                .join(if arch.is_64() {
                    "lib64/libzygisk.so"
                } else {
                    "lib/libzygisk.so"
                })
                .is_file()
            && builtin_zygisk::has_modules(arch)
    });
    if !needs_restart {
        return Ok(());
    }
    if !tracing {
        return Err(io::Error::other(
            "init tracing is unavailable; use auto or ptrace mode",
        ));
    }
    let mut pids: Vec<Pid> = statuses.iter().filter_map(|status| status.pid).collect();
    for entry in fs::read_dir("/proc")?.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<Pid>() else {
            continue;
        };
        if procfs::process_comm(pid) == "system_server"
            && procfs::parent_pid(pid).is_some_and(|parent| pids.contains(&parent))
        {
            pids.push(pid);
        }
    }
    // Open every handle before stopping anything, so missing kernel support
    // cannot leave the framework stopped and PID reuse cannot change the wait.
    let descriptors = pids
        .into_iter()
        .map(process::pidfd_open)
        .collect::<io::Result<Vec<_>>>()?;
    logi!("late-load: init tracer ready; stopping the old zygote family before module services");
    let secondary = statuses[1].pid.is_some();
    let stopped = (|| {
        if secondary {
            control("ctl.stop", "zygote_secondary")?;
        }
        control("ctl.stop", "zygote")?;
        wait_for_exit(&descriptors, Instant::now() + STAGE_TIMEOUT)
    })();
    let primary_started = control("ctl.start", "zygote");
    let secondary_started = if secondary {
        control("ctl.start", "zygote_secondary")
    } else {
        Ok(())
    };
    stopped?;
    primary_started?;
    secondary_started?;
    logi!("late-load: old system_server exited; zygotes restarted; releasing module service stage");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_wait_tracks_the_original_process_and_has_a_failure_deadline() {
        let mut child = Command::new("sh")
            .args(["-c", "read line"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let fd = process::pidfd_open(child.id() as Pid).unwrap();
        assert_eq!(
            wait_for_exit(&[fd], Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let fd = process::pidfd_open(child.id() as Pid).unwrap();
        child.stdin.take().unwrap().write_all(b"exit\n").unwrap();
        wait_for_exit(&[fd], Instant::now() + STAGE_TIMEOUT).unwrap();
        assert!(child.wait().unwrap().success());
    }
}
