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

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::RawFd;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

use crate::maps::{self, PROT_EXEC};
use crate::sys::Pid;

const DELETED_SUFFIX: &str = " (deleted)";

const STARTTIME_INDEX: usize = 22 - 3;

pub fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

pub fn last_allocated_pid() -> Option<Pid> {
    let contents = fs::read_to_string("/proc/loadavg").ok()?;
    contents.split_whitespace().nth(4)?.parse().ok()
}

pub fn process_comm(pid: Pid) -> String {
    let Ok(contents) = fs::read_to_string(format!("/proc/{pid}/comm")) else {
        return String::new();
    };
    contents.trim_end_matches(['\n', '\r', '\0']).to_owned()
}

pub fn process_arguments(pid: Pid) -> Vec<String> {
    let Ok(contents) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return Vec::new();
    };
    contents
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

pub fn basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(index) => &path[index + 1..],
        None => path,
    }
}

pub fn process_name(pid: Pid, exe: &str) -> String {
    let mut buffer = [0u8; 511];
    if let Ok(mut file) = File::open(format!("/proc/{pid}/cmdline"))
        && let Ok(read) = file.read(&mut buffer)
    {
        let end = buffer[..read]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(read);
        let name = String::from_utf8_lossy(&buffer[..end]);
        let name = name.trim_matches(|c: char| c.is_ascii_whitespace());
        if !name.is_empty() {
            return name.to_owned();
        }
    }
    basename(exe).to_owned()
}

pub fn strip_deleted_suffix(mut path: String) -> String {
    if path.len() > DELETED_SUFFIX.len() && path.ends_with(DELETED_SUFFIX) {
        path.truncate(path.len() - DELETED_SUFFIX.len());
    }
    path
}

pub fn read_exe_path(pid: Pid) -> String {
    match fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(path) => strip_deleted_suffix(path.to_string_lossy().into_owned()),
        Err(_) => String::new(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Liveness {
    Alive,
    Gone,
    Unknown,
}

fn liveness(pid: Pid) -> Liveness {
    if pid <= 0 {
        return Liveness::Gone;
    }
    let mut file = match File::open(format!("/proc/{pid}/stat")) {
        Ok(file) => file,
        Err(error) => {
            return match error.raw_os_error() {
                Some(libc::ENOENT | libc::ESRCH) => Liveness::Gone,
                _ => Liveness::Unknown,
            };
        }
    };
    let mut buffer = [0u8; 256];
    let read = match file.read(&mut buffer) {
        Ok(read) => read,
        Err(error) => {
            return match error.raw_os_error() {
                Some(libc::ENOENT | libc::ESRCH) => Liveness::Gone,
                _ => Liveness::Unknown,
            };
        }
    };
    let contents = &buffer[..read];
    let Some(close) = contents.iter().rposition(|byte| *byte == b')') else {
        return Liveness::Unknown;
    };
    match contents[close + 1..]
        .iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .copied()
    {
        Some(b'Z' | b'X' | b'x') => Liveness::Gone,
        Some(_) => Liveness::Alive,
        None => Liveness::Unknown,
    }
}

pub fn process_gone(pid: Pid) -> bool {
    matches!(liveness(pid), Liveness::Gone)
}

pub fn is_alive(pid: Pid) -> bool {
    !process_gone(pid)
}

pub fn map_path_equals_exe(map_path: &str, exe: &str) -> bool {
    map_path == exe
        || (map_path.len() == exe.len() + DELETED_SUFFIX.len()
            && map_path.starts_with(exe)
            && map_path[exe.len()..] == *DELETED_SUFFIX)
}

fn is_znndaemon_process(pid: Pid) -> bool {
    if pid <= 1 {
        return false;
    }
    let Ok(mut file) = File::open(format!("/proc/{pid}/comm")) else {
        return false;
    };
    let mut comm = [0u8; 63];
    let Ok(read) = file.read(&mut comm) else {
        return false;
    };
    comm[..read].starts_with(b"znnd")
}

fn command_line(pid: Pid) -> Vec<String> {
    let Ok(contents) = fs::read(format!("/proc/{pid}/cmdline")) else {
        return Vec::new();
    };
    contents
        .split(|byte| *byte == 0)
        .filter(|argument| !argument.is_empty())
        .map(|argument| String::from_utf8_lossy(argument).into_owned())
        .collect()
}

/// The control client is the same binary as the daemon, so the process name
/// cannot tell them apart: the daemon is the instance that was started without
/// a control command. Never report ourselves.
pub fn is_daemon_alive(pid: Pid) -> bool {
    if pid <= 1
        || pid == std::process::id() as Pid
        || !is_znndaemon_process(pid)
        || basename(&read_exe_path(pid)) != "znnd"
    {
        return false;
    }
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    let effective_uid = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1));
    let arguments = command_line(pid);
    effective_uid == Some("0")
        && !arguments.is_empty()
        && !arguments
            .iter()
            .any(|arg| arg == "--ctl" || arg.starts_with("--ctl=") || arg == "--companion-helper")
}

/// The pid that currently traces `pid`, when that tracer is not us. This is the
/// exact, name free way to notice another loader: a process can only ever have
/// one tracer, and a loader that took it is by definition a foreign tracer.
pub fn foreign_tracer(pid: Pid) -> Option<Pid> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    parse_foreign_tracer(&status, std::process::id() as Pid)
}

fn parse_foreign_tracer(status: &str, self_pid: Pid) -> Option<Pid> {
    let tracer = status
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))?
        .trim()
        .parse::<Pid>()
        .ok()?;
    if tracer <= 0 || tracer == self_pid {
        return None;
    }
    Some(tracer)
}

pub fn tgid_of(tid: Pid) -> Option<Pid> {
    let status = fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    parse_tgid(&status)
}

fn parse_tgid(status: &str) -> Option<Pid> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Tgid:"))?
        .trim()
        .parse::<Pid>()
        .ok()
}

pub fn same_process(pid: Pid, expected_start_ticks: Option<u64>) -> bool {
    if !is_alive(pid) {
        return false;
    }
    match expected_start_ticks {
        Some(expected) => start_time_ticks(pid) == Some(expected),
        None => false,
    }
}

/// The executable of a process, for reporting which foreign loader holds it.
pub fn process_exe(pid: Pid) -> String {
    read_exe_path(pid)
}

pub fn is_single_threaded(pid: Pid) -> bool {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|value| value.trim().parse::<u32>().ok())
        == Some(1)
}

pub fn start_time_ticks(pid: Pid) -> Option<u64> {
    parse_start_time_ticks(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

pub fn parent_pid(pid: Pid) -> Option<Pid> {
    parse_parent_pid(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

pub fn effective_uid(pid: Pid) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1))
        .and_then(|uid| uid.parse().ok())
}

fn parse_parent_pid(stat: &str) -> Option<Pid> {
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn parse_start_time_ticks(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(STARTTIME_INDEX)?
        .parse()
        .ok()
}

fn daemon_sort_key(start_ticks: Option<u64>, pid: Pid) -> (u64, Pid) {
    (start_ticks.unwrap_or(u64::MAX), pid)
}

fn select_earlier_daemon(
    current: Option<(Option<u64>, Pid)>,
    candidate_ticks: Option<u64>,
    candidate_pid: Pid,
) -> (Option<u64>, Pid) {
    match current {
        Some((cur_ticks, cur_pid))
            if daemon_sort_key(cur_ticks, cur_pid)
                <= daemon_sort_key(candidate_ticks, candidate_pid) =>
        {
            (cur_ticks, cur_pid)
        }
        _ => (candidate_ticks, candidate_pid),
    }
}

pub fn find_daemon_pid() -> Option<Pid> {
    let mut found: Option<(Option<u64>, Pid)> = None;
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<Pid>() else {
            continue;
        };
        if !is_daemon_alive(pid) {
            continue;
        }
        found = Some(select_earlier_daemon(found, start_time_ticks(pid), pid));
    }
    found.map(|(_, pid)| pid)
}

pub fn is_pre_exec_fork(exe: &str) -> bool {
    basename(exe) == "init"
}

pub fn is_binfmt_translator(exe: &str) -> bool {
    let base = basename(exe);
    base.starts_with("ndk_translation_program_runner_binfmt_misc") || base.starts_with("berberis")
}

pub fn is_loader_map_path(path: &str) -> bool {
    let path = path.strip_suffix(DELETED_SUFFIX).unwrap_or(path);
    let name = basename(path);
    name == "libzn_loader.so"
        || name == "memfd:loader"
        || name == "memfd:znn-loader"
        || matches!(
            path,
            "/dev/ashmem/znn-loader" | "[anon:ashmem-znn-loader]" | "ashmem-znn-loader"
        )
}

pub fn has_loader_mapped(pid: Pid) -> bool {
    maps::parse_for_pid(pid)
        .iter()
        .any(|entry| is_loader_map_path(&entry.path))
}

pub fn pc_in_exe_text(pid: Pid, exe: &str, pc: usize) -> bool {
    maps::parse_for_pid(pid).iter().any(|entry| {
        map_path_equals_exe(&entry.path, exe) && entry.perms & PROT_EXEC != 0 && entry.contains(pc)
    })
}

pub fn pc_in_dynamic_linker(pid: Pid, pc: usize) -> bool {
    maps::parse_for_pid(pid)
        .iter()
        .any(|entry| entry.contains(pc) && is_dynamic_linker(&entry.path))
}

fn is_dynamic_linker(path: &str) -> bool {
    let path = path.strip_suffix(DELETED_SUFFIX).unwrap_or(path);
    matches!(
        basename(path),
        "linker"
            | "linker64"
            | "linker_hwasan64"
            | "linker_asan64"
            | "linker_asan"
            | "ld-android.so"
    )
}

pub fn read_file(path: &Path) -> Option<Vec<u8>> {
    let bytes = fs::read(path).ok()?;
    if bytes.is_empty() { None } else { Some(bytes) }
}

pub fn write_to_target_fd(pid: Pid, fd: RawFd, data: &[u8]) -> bool {
    let Ok(mut file) = fs::OpenOptions::new()
        .write(true)
        .open(format!("/proc/{pid}/fd/{fd}"))
    else {
        return false;
    };
    file.write_all(data).is_ok() && file.seek(SeekFrom::Start(0)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_the_dynamic_linker() {
        assert!(is_dynamic_linker("/apex/com.android.runtime/bin/linker64"));
        assert!(is_dynamic_linker("/system/bin/linker"));
        assert!(is_dynamic_linker(
            "/apex/com.android.runtime/bin/ld-android.so"
        ));
        assert!(is_dynamic_linker("/system/bin/linker64 (deleted)"));
        assert!(!is_dynamic_linker(
            "/apex/com.android.runtime/lib64/libc.so"
        ));
        assert!(!is_dynamic_linker("/system_ext/bin/hyos_spawner"));
        assert!(!is_dynamic_linker(""));
    }

    #[test]
    fn parses_the_parent_pid_after_a_comm_with_parentheses() {
        assert_eq!(parse_parent_pid("123 (a) b) S 42 123 123 0"), Some(42));
        assert_eq!(parse_parent_pid("malformed"), None);
    }

    #[test]
    fn parses_the_start_time_after_a_comm_with_parentheses() {
        let stat = "42 (a ) comm) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 98765 0";
        assert_eq!(parse_start_time_ticks(stat), Some(98765));
        assert_eq!(parse_start_time_ticks("garbage"), None);
    }

    #[test]
    fn recognizes_init_as_foreign_tracer_and_parses_tgid() {
        let status = "Name:\tapp_process64\nTgid:\t4321\nPid:\t4325\nTracerPid:\t1\n";
        assert_eq!(parse_foreign_tracer(status, 999), Some(1));
        assert_eq!(parse_foreign_tracer(status, 1), None);
        assert_eq!(parse_tgid(status), Some(4321));
        let untraced = "Name:\tapp_process64\nTgid:\t4321\nTracerPid:\t0\n";
        assert_eq!(parse_foreign_tracer(untraced, 999), None);
    }

    #[test]
    fn selects_earliest_daemon_across_pid_wraparound() {
        let mut selected = None;
        selected = Some(select_earlier_daemon(selected, Some(90_000), 250));
        selected = Some(select_earlier_daemon(selected, Some(1_000), 31_000));
        assert_eq!(selected, Some((Some(1_000), 31_000)));

        let mut tie = None;
        tie = Some(select_earlier_daemon(tie, Some(5_000), 500));
        tie = Some(select_earlier_daemon(tie, Some(5_000), 400));
        assert_eq!(tie, Some((Some(5_000), 400)));

        let mut missing_ticks = None;
        missing_ticks = Some(select_earlier_daemon(missing_ticks, None, 100));
        missing_ticks = Some(select_earlier_daemon(missing_ticks, Some(80_000), 9_999));
        assert_eq!(missing_ticks, Some((Some(80_000), 9_999)));
    }

    #[test]
    fn recognizes_binfmt_translators() {
        assert!(is_binfmt_translator(
            "/system/bin/ndk_translation_program_runner_binfmt_misc_arm64"
        ));
        assert!(is_binfmt_translator(
            "/system/bin/berberis_program_runner_binfmt_misc_riscv64"
        ));
        assert!(!is_binfmt_translator("/system/bin/app_process64"));
    }

    #[test]
    fn recognizes_ashmem_loader_mappings() {
        assert!(is_loader_map_path(
            "/data/adb/zygisknextsu/lib64/libzn_loader.so"
        ));
        assert!(is_loader_map_path(
            "/data/adb/zygisknextsu/lib64/libzn_loader.so (deleted)"
        ));
        assert!(is_loader_map_path("memfd:loader"));
        assert!(is_loader_map_path("memfd:znn-loader (deleted)"));
        assert!(is_loader_map_path("/dev/ashmem/znn-loader"));
        assert!(is_loader_map_path("[anon:ashmem-znn-loader]"));
        assert!(is_loader_map_path("/dev/ashmem/znn-loader (deleted)"));
        assert!(!is_loader_map_path("/dev/ashmem/other-library"));
        assert!(!is_loader_map_path(
            "/data/adb/zygisknextsu/lib64/libzn_loader.so.backup"
        ));
        assert!(!is_loader_map_path("memfd:loader-cache"));
        assert!(!is_loader_map_path("/tmp/libzn_loader.so.1"));
        assert!(!is_loader_map_path("/dev/ashmem/znn-loader-copy"));
        assert!(!is_loader_map_path("[anon:ashmem-znn-loader-extra]"));
        assert!(!is_loader_map_path("prefixashmem-znn-loader"));
    }
}
