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

#![deny(unsafe_code)]
mod arch;
mod backends;
mod builtin_zygisk;
mod companion;
mod config;
mod config_diff;
mod ctl;
mod daemon;
mod denylist;
mod elf;
mod fileio;
mod handoff;
mod kernel;
mod kernel_bpf;
mod kernel_connector;
mod kernel_fanotify;
mod kernel_tracefs;
mod late_load;
mod log;
mod machikado;
mod maps;
mod mazoku;
mod mode;
mod module_control;
mod module_diagnostics;
mod mount_info;
mod paths;
mod plan;
mod plugins;
mod procfs;
mod ptrace_ops;
mod safe_boot;
mod state;
mod state_socket;
mod sys;
mod system;
mod targets;
mod trace;
mod update;
mod zn;
mod zn_control;
mod zygote_next;
mod zygote_next_attach;

fn main() {
    if std::env::args_os()
        .next()
        .and_then(|path| {
            std::path::Path::new(&path)
                .file_name()
                .map(|name| name == "znnctl")
        })
        .unwrap_or(false)
    {
        let arguments = std::env::args().skip(1).collect::<Vec<_>>();
        std::process::exit(ctl::ctl_main(&arguments));
    }

    let matches = ctl::command().get_matches();

    if ctl::is_companion_helper(&matches) {
        companion::run_from_stdin();
    }

    if let Some(arguments) = ctl::ctl_arguments(&matches) {
        std::process::exit(ctl::ctl_main(&arguments));
    }

    let handoff = match handoff::receive() {
        Ok(state) => state,
        Err(error) => {
            crate::log::logw!("starting without previous daemon state: {error}");
            None
        }
    };

    let module_dir = ctl::module_dir(&matches).unwrap_or_else(ctl::module_dir_of_self);
    let ready = late_load::take_startup_channel().unwrap_or_else(|error| {
        crate::log::loge!("late-load startup channel: {error}");
        std::process::exit(1);
    });

    let verified = match machikado::verify_module_open(&module_dir) {
        Ok(verified) => verified,
        Err(error) => {
            crate::log::loge!("module verification failed: {error}");
            machikado::restore_prop(&module_dir);
            std::process::exit(1);
        }
    };

    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(15_000);
    let mut reported = false;
    while let Some(pid) = procfs::find_daemon_pid() {
        if !reported {
            crate::log::logi!("waiting for the previous daemon ({pid}) to exit");
            reported = true;
        }
        if std::time::Instant::now() >= deadline {
            crate::log::loge!(
                "an daemon ({pid}) is already running, refusing to start a second instance"
            );
            std::process::exit(1);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    let mut daemon = crate::daemon::Daemon::new(module_dir, handoff.as_deref(), verified);
    late_load::notify_ready(&daemon, ready);
    daemon.run();
}
