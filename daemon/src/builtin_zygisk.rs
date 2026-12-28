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

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::arch::Arch;
use crate::config;
use crate::daemon::Daemon;
use crate::plan::PlanModule;
use crate::procfs;
use crate::sys::Pid;
use crate::targets::Target;

/// Executable names whose matching processes may be a Zygisk host.
const ZYGOTE_EXECUTABLES: [&str; 7] = [
    "app_process64",
    "app_process32",
    "app_process",
    "webview_zygote64",
    "webview_zygote32",
    "webview_zygote",
    "app_zygote",
];

const ZYGOTE_NAMES: [&str; 9] = [
    "zygote",
    "zygote64",
    "zygote32",
    "webview_zygote",
    "webview_zygote64",
    "webview_zygote32",
    "app_zygote",
    "usap64",
    "usap32",
];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZygoteRole {
    Primary,
    Secondary,
}

impl ZygoteRole {
    pub fn index(self) -> usize {
        match self {
            Self::Primary => 0,
            Self::Secondary => 1,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Primary => "zygote",
            Self::Secondary => "zygote_secondary",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZygoteStatus {
    pub pid: Option<Pid>,
    pub injected: bool,
    pub start_ticks: Option<u64>,
}

pub fn targets() -> Vec<Target> {
    ZYGOTE_EXECUTABLES
        .iter()
        .map(|name| Target {
            by_name: true,
            value: (*name).to_owned(),
            builtin: true,
        })
        .collect()
}

/// Only true zygote-family processes should receive the built-in host. The
/// executable basename alone is insufficient because `app_process` is also a
/// generic command-line launcher.
pub fn is_zygote_process(pid: Pid, exe: &str) -> bool {
    let comm = procfs::process_comm(pid);
    if ZYGOTE_NAMES.contains(&comm.as_str()) {
        return true;
    }
    if ZYGOTE_NAMES.contains(&procfs::basename(exe)) {
        return true;
    }
    let arguments = procfs::process_arguments(pid);
    if arguments
        .first()
        .is_some_and(|argument| ZYGOTE_NAMES.contains(&procfs::basename(argument)))
    {
        return true;
    }
    arguments.iter().any(|argument| {
        argument == "--zygote" || argument == "--zygote64" || argument == "--zygote32"
    })
}

fn has_secondary_abi() -> bool {
    crate::system::secondary_abi().is_some()
}

fn child_zygote_identity(name: &str) -> bool {
    // USAP processes are pre-forked app processes, and zygote_next is a
    // top-level zygote, so neither belongs to the child-zygote set.
    matches!(
        name,
        "webview_zygote" | "webview_zygote64" | "webview_zygote32" | "app_zygote"
    )
}

fn identity_of(pid: Pid, exe: &str) -> String {
    let arguments = procfs::process_arguments(pid);
    arguments
        .first()
        .map(|argument| procfs::basename(argument).to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| procfs::basename(exe).to_owned())
}

/// Identifies the two main zygotes that ZygiskNext's zygote monitor tracks.
pub fn zygote_role(pid: Pid, exe: &str) -> Option<ZygoteRole> {
    if !is_zygote_process(pid, exe) {
        return None;
    }
    if procfs::parent_pid(pid) != Some(1) || procfs::effective_uid(pid) != Some(0) {
        return None;
    }
    let comm = procfs::process_comm(pid);
    let identity = identity_of(pid, exe);
    if child_zygote_identity(&identity) || child_zygote_identity(&comm) {
        return None;
    }
    let exe_base = procfs::basename(exe);
    let arguments = procfs::process_arguments(pid);
    match exe_base {
        "app_process64" => return Some(ZygoteRole::Primary),
        "app_process32" => {
            return Some(if has_secondary_abi() {
                ZygoteRole::Secondary
            } else {
                ZygoteRole::Primary
            });
        }
        _ => {}
    }
    if identity == "zygote64"
        || comm == "zygote64"
        || arguments.iter().any(|argument| argument == "--zygote64")
    {
        return Some(ZygoteRole::Primary);
    }
    if identity == "zygote"
        || identity == "zygote32"
        || comm == "zygote"
        || comm == "zygote32"
        || arguments
            .iter()
            .any(|argument| argument == "--zygote" || argument == "--zygote32")
    {
        return Some(if has_secondary_abi() {
            ZygoteRole::Secondary
        } else {
            ZygoteRole::Primary
        });
    }
    None
}

/// Map every zygote-family process to the primary/secondary injection toggle
/// that governs its ABI, including child zygotes.
pub fn injection_group(pid: Pid, exe: &str) -> Option<ZygoteRole> {
    if let Some(role) = zygote_role(pid, exe) {
        return Some(role);
    }
    if !is_zygote_process(pid, exe) {
        return None;
    }
    let exe_base = procfs::basename(exe);
    let comm = procfs::process_comm(pid);
    let arguments = procfs::process_arguments(pid);
    match exe_base {
        "app_process64" => return Some(ZygoteRole::Primary),
        "app_process32" => {
            return Some(if has_secondary_abi() {
                ZygoteRole::Secondary
            } else {
                ZygoteRole::Primary
            });
        }
        _ => {}
    }
    if comm.ends_with("64") || arguments.iter().any(|argument| argument == "--zygote64") {
        return Some(ZygoteRole::Primary);
    }
    if comm.ends_with("32")
        || arguments
            .iter()
            .any(|argument| argument == "--zygote32" || argument == "--zygote")
    {
        return Some(if has_secondary_abi() {
            ZygoteRole::Secondary
        } else {
            ZygoteRole::Primary
        });
    }
    None
}

pub fn injection_enabled(pid: Pid, exe: &str) -> bool {
    let Some(group) = injection_group(pid, exe) else {
        return true;
    };
    let settings = config::effective();
    match group {
        ZygoteRole::Primary => settings.inject_zygote == config::INJECT_ZYGOTE_TRUE,
        ZygoteRole::Secondary => settings.inject_zygote_secondary == config::INJECT_ZYGOTE_TRUE,
    }
}

pub fn discover_zygote_status() -> [ZygoteStatus; 2] {
    let mut statuses = [ZygoteStatus::default(), ZygoteStatus::default()];
    let Ok(entries) = fs::read_dir("/proc") else {
        return statuses;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<Pid>() else {
            continue;
        };
        let exe = procfs::read_exe_path(pid);
        if exe.is_empty() {
            continue;
        }
        let base = procfs::basename(&exe);
        if !matches!(base, "app_process64" | "app_process32" | "app_process") {
            continue;
        }
        let Some(role) = zygote_role(pid, &exe) else {
            continue;
        };
        let slot = &mut statuses[role.index()];
        if slot.pid.is_some() {
            continue;
        }
        slot.pid = Some(pid);
        slot.injected = procfs::has_loader_mapped(pid);
        slot.start_ticks = procfs::start_time_ticks(pid);
    }
    statuses
}

fn discover_uncached(abi: &'static str) -> Vec<zygisk::Module> {
    let modules = Path::new(crate::paths::MODULES_DIR);
    match zygisk::discover(modules, abi) {
        Ok(found) => found
            .into_iter()
            .filter(|module| module.id != crate::daemon::MODULE_ID)
            .collect(),
        Err(error) => {
            crate::log::logw!("cannot discover Zygisk modules for {abi}: {error}");
            Vec::new()
        }
    }
}

type DiscoveryCache = HashMap<&'static str, (Instant, Vec<zygisk::Module>)>;

fn cache() -> &'static Mutex<DiscoveryCache> {
    static CACHE: OnceLock<Mutex<DiscoveryCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn discover_abi(abi: &'static str) -> Vec<zygisk::Module> {
    const TTL: Duration = Duration::from_secs(2);
    let now = Instant::now();
    let mut guard = match cache().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some((at, found)) = guard.get(abi)
        && now.duration_since(*at) < TTL
    {
        return found.clone();
    }
    guard.remove(abi);
    drop(guard);
    let found = discover_uncached(abi);
    if let Ok(mut guard) = cache().lock() {
        guard.insert(abi, (now, found.clone()));
    }
    found
}

pub fn discover(arch: Arch) -> Vec<zygisk::Module> {
    discover_abi(crate::config::target_abi(arch.is_64()))
}

pub fn has_installed_modules() -> bool {
    [
        Some(crate::system::runtime_abi()),
        crate::system::sibling_abi(),
    ]
    .into_iter()
    .flatten()
    .any(|abi| !discover_abi(abi).is_empty())
}

pub fn plan_modules(arch: Arch, start_index: u32) -> Vec<PlanModule> {
    discover(arch)
        .into_iter()
        .enumerate()
        .map(|(offset, module)| {
            PlanModule::zygisk(
                start_index.saturating_add(offset as u32),
                module.library.to_string_lossy().into_owned(),
                module.companion,
            )
        })
        .collect()
}

pub fn has_modules(arch: Arch) -> bool {
    !discover(arch).is_empty()
}

pub fn has_modules_for_abi(abi: &'static str) -> bool {
    !discover_abi(abi).is_empty()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebUiModule {
    id: String,
    name: String,
    version: String,
    abis: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebUiReport {
    enabled: bool,
    modules: Vec<WebUiModule>,
}

pub fn webui_report() -> WebUiReport {
    let enabled = crate::config::effective().builtin_zygisk == crate::config::BUILTIN_ZYGISK_TRUE;
    let mut by_id = BTreeMap::<String, WebUiModule>::new();
    if enabled {
        let mut abis = vec![crate::system::runtime_abi()];
        if let Some(secondary) = crate::system::secondary_abi() {
            abis.push(secondary);
        }
        for abi in abis {
            if abi.is_empty() {
                continue;
            }
            for module in discover_abi(abi) {
                let report = by_id.entry(module.id.clone()).or_insert_with(|| {
                    let name = crate::targets::read_prop(&module.directory, "name");
                    let version = crate::targets::read_prop(&module.directory, "version");
                    WebUiModule {
                        id: module.id.clone(),
                        name: if name.is_empty() {
                            module.id.clone()
                        } else {
                            name
                        },
                        version,
                        abis: Vec::new(),
                    }
                });
                if !report.abis.iter().any(|supported| supported == abi) {
                    report.abis.push(abi.to_owned());
                }
            }
        }
    }
    WebUiReport {
        enabled,
        modules: by_id.into_values().collect(),
    }
}

impl Daemon {
    /// Whether this process is a Zygisk host candidate: the switch is on, the
    /// host library is present for the ABI, the process is a zygote, and there
    /// is at least one Zygisk module to load.
    pub fn builtin_zygisk_applies(&self, pid: Pid, exe: &str, arch: Arch) -> bool {
        let settings = config::effective();
        if settings.builtin_zygisk != config::BUILTIN_ZYGISK_TRUE {
            return false;
        }
        let (inline_engine, _) = settings.engines_for(arch.is_64());
        inline_engine != "disable"
            && self.verified.has_zygisk(arch.is_64())
            && is_zygote_process(pid, exe)
            && has_modules(arch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_targets_are_marked_and_cover_zygote_entry_points() {
        let targets = targets();
        assert!(targets.iter().all(|target| target.builtin));
        assert!(targets.iter().any(|target| target.value == "app_process64"));
        assert!(targets.iter().any(|target| target.value == "app_process32"));
    }

    #[test]
    fn zygote_names_include_both_usap_abis() {
        assert!(ZYGOTE_NAMES.contains(&"usap64"));
        assert!(ZYGOTE_NAMES.contains(&"usap32"));
    }

    #[test]
    fn child_zygote_identity_excludes_usap_and_zygote_next() {
        assert!(child_zygote_identity("webview_zygote"));
        assert!(child_zygote_identity("webview_zygote64"));
        assert!(child_zygote_identity("webview_zygote32"));
        assert!(child_zygote_identity("app_zygote"));
        assert!(!child_zygote_identity("usap32"));
        assert!(!child_zygote_identity("usap64"));
        assert!(!child_zygote_identity("zygote_next"));
    }
}
