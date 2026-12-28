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

use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::sys::fs as raw_fs;
use crate::sys::{page, poll, prop};

/// Upper bound on how long a helper may take to answer; past it the probe is
/// abandoned so a misbehaving helper cannot hold up the daemon.
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const HELPER_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
pub struct RootImpl {
    pub kernel_su: String,
    pub magisk: String,
    pub apatch: String,
}

#[derive(Debug, Default)]
pub struct SystemInfo {
    pub kernel: String,
    pub sdk: i32,
    pub page_size: Option<u64>,
    pub abi: String,
    pub abilist: String,
    pub root: RootImpl,
}

const BUILD_ABI: &str = match option_env!("ZNN_ANDROID_ABI") {
    Some(abi) => abi,
    None => "",
};

pub const fn runtime_abi() -> &'static str {
    if !BUILD_ABI.is_empty() {
        BUILD_ABI
    } else if cfg!(target_arch = "aarch64") {
        "arm64-v8a"
    } else if cfg!(target_arch = "arm") {
        "armeabi-v7a"
    } else if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else if cfg!(target_arch = "mips") {
        "mips"
    } else if cfg!(target_arch = "mips64") {
        "mips64"
    } else if cfg!(target_arch = "riscv64") {
        "riscv64"
    } else {
        ""
    }
}

pub fn sibling_abi() -> Option<&'static str> {
    if cfg!(target_arch = "aarch64") {
        Some("armeabi-v7a")
    } else if cfg!(target_arch = "x86_64") {
        Some("x86")
    } else if cfg!(target_arch = "mips64") {
        Some("mips")
    } else {
        None
    }
}

pub fn secondary_abi() -> Option<&'static str> {
    let sibling = sibling_abi()?;
    if advertises(sibling) {
        Some(sibling)
    } else {
        None
    }
}

fn advertises(abi: &str) -> bool {
    ["ro.product.cpu.abilist32", "ro.product.cpu.abilist"]
        .iter()
        .filter_map(|key| prop::system_property(key))
        .any(|list| list.split(',').any(|entry| entry.trim() == abi))
}

pub fn collect() -> SystemInfo {
    let mut info = SystemInfo {
        kernel: prop::kernel_release().unwrap_or_default(),
        sdk: prop::system_property("ro.build.version.sdk")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0),
        page_size: page::measured_size(),
        abi: prop::system_property("ro.product.cpu.abi").unwrap_or_default(),
        abilist: prop::system_property("ro.product.cpu.abilist").unwrap_or_default(),
        root: RootImpl::default(),
    };

    if raw_fs::access(Path::new("/data/adb/ksud"), raw_fs::X_OK) {
        info.root.kernel_su = first_line("/data/adb/ksud", "--version");
    }
    if raw_fs::access(Path::new("/data/adb/magisk/magisk"), raw_fs::X_OK) {
        info.root.magisk = first_line("/data/adb/magisk/magisk", "-v");
        if info.root.magisk.is_empty() {
            info.root.magisk = first_line("/data/adb/magisk/magisk", "-V");
        }
    }
    if raw_fs::access(Path::new("/data/adb/apd"), raw_fs::X_OK) {
        info.root.apatch = first_line("/data/adb/apd", "--version");
    }
    info
}

/// Read the first line a helper prints for the WebUI's root description. The
/// probe is bounded and never inherits our stdio: `Command::output()` waits for
/// every copy of the helper's stdout to close, so a helper that leaves a
/// process behind would stall the daemon for good.
fn first_line(binary: &str, argument: &str) -> String {
    const MAX_LINE_BYTES: usize = 4096;

    let Ok(mut child) = Command::new(binary)
        .arg(argument)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return String::new();
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.wait();
        return String::new();
    };

    let fd = stdout.as_raw_fd();
    let _ = raw_fs::set_nonblocking(fd, true);
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut line = Vec::new();
    let mut chunk = [0u8; 256];

    'read: loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
        match poll::poll_readable(&[fd], timeout_ms) {
            Ok(ready) if ready.is_empty() => break,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => break 'read,
                Ok(read) => {
                    if let Some(newline) = chunk[..read].iter().position(|&byte| byte == b'\n') {
                        line.extend_from_slice(&chunk[..newline]);
                        break 'read;
                    }
                    let take = read.min(MAX_LINE_BYTES.saturating_sub(line.len()));
                    line.extend_from_slice(&chunk[..take]);
                    if line.len() >= MAX_LINE_BYTES {
                        break 'read;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break 'read,
            }
        }
    }
    drop(stdout);

    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    String::from_utf8_lossy(&line)
        .trim_end_matches(['\n', '\r'])
        .to_owned()
}

pub fn capture_output(binary: &str, arguments: &[&str]) -> Option<String> {
    const MAX_BYTES: usize = 64 * 1024;
    let mut child = Command::new(binary)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let fd = stdout.as_raw_fd();
    let _ = raw_fs::set_nonblocking(fd, true);
    let deadline = Instant::now() + HELPER_TIMEOUT;
    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
        match poll::poll_readable(&[fd], timeout_ms) {
            Ok(ready) if ready.is_empty() => break,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
        match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                let take = read.min(MAX_BYTES.saturating_sub(output.len()));
                output.extend_from_slice(&chunk[..take]);
                if output.len() >= MAX_BYTES {
                    break;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
    drop(stdout);
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    Some(String::from_utf8_lossy(&output).into_owned())
}

pub fn run_helper(binary: &str, arguments: &[&str], environment: &[(&str, &str)]) -> bool {
    let mut command = Command::new(binary);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (key, value) in environment {
        command.env(key, value);
    }
    let Ok(mut child) = command.spawn() else {
        return false;
    };

    let deadline = Instant::now() + HELPER_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {}
            Err(_) => break,
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = child.wait();
    false
}
