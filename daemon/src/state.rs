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

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::Read as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::builtin_zygisk::ZygoteRole;
use crate::config;
use crate::daemon::{Daemon, MODULE_ID, ModeReason, Tracking, VERSION};
use crate::log::{loge, logi, logw};
use crate::paths;
use crate::procfs;
use crate::state_socket::Server;
use crate::sys::Pid;
use crate::sys::fs as raw_fs;
use crate::system::{self, RootImpl};
use crate::targets::{self, ModuleFailure, ModuleInfo};

#[derive(Debug, Serialize)]
pub struct StateReport<'a> {
    running: bool,
    pid: u32,
    mode: &'a str,
    #[serde(rename = "requestedMode")]
    requested_mode: &'a str,
    #[serde(rename = "modeReason", skip_serializing_if = "Option::is_none")]
    mode_reason: Option<ModeReason>,
    version: &'a str,
    system: SystemReport<'a>,
    config: config::HookConfigReport,
    modules: Vec<ModuleReport<'a>>,
    #[serde(rename = "idleDeclarationFingerprints")]
    idle_declarations: std::collections::BTreeMap<&'a str, u64>,
}

#[derive(Debug, Serialize)]
pub struct SystemReport<'a> {
    kernel: &'a str,
    sdk: i32,
    #[serde(rename = "pageSize", skip_serializing_if = "Option::is_none")]
    page_size: Option<u64>,
    abi: &'a str,
    abilist: &'a str,
    root: RootReport<'a>,
}

impl SystemReport<'_> {
    pub fn empty() -> SystemReport<'static> {
        SystemReport {
            kernel: "",
            sdk: 0,
            page_size: None,
            abi: "",
            abilist: "",
            root: RootReport {
                kernel_su: "",
                magisk: "",
                apatch: "",
            },
        }
    }
}

#[derive(Debug, Serialize)]
struct RootReport<'a> {
    #[serde(rename = "kernelSU")]
    kernel_su: &'a str,
    magisk: &'a str,
    apatch: &'a str,
}

#[derive(Debug, Serialize)]
struct ModuleReport<'a> {
    id: &'a str,
    name: &'a str,
    version: &'a str,
    processes: Vec<ProcessReport<'a>>,
    failed: &'a [ModuleFailure],
    declarations: Vec<DeclarationReport>,
}

#[derive(Debug, Serialize)]
struct DeclarationReport {
    library: String,
    service: String,
    target: String,
    enabled: bool,
    companion: bool,
}

#[derive(Debug, Serialize)]
struct ProcessReport<'a> {
    pid: u32,
    name: &'a str,
}

#[derive(Debug, Deserialize)]
struct Snapshot {
    #[serde(default)]
    modules: Vec<SnapshotModule>,
}

#[derive(Debug, Deserialize)]
struct SnapshotModule {
    #[serde(default)]
    id: String,
    #[serde(default)]
    processes: Vec<SnapshotProcess>,
    #[serde(default)]
    failed: Vec<ModuleFailure>,
}

#[derive(Debug, Deserialize)]
struct SnapshotProcess {
    #[serde(default)]
    pid: i64,
    #[serde(default)]
    name: String,
}

#[derive(Debug, Default)]
pub struct StateWriter {
    pub dirty: bool,
    pub server: Option<Server>,
    pub status_reason: String,
    last_prop_text: String,
    base_prop_description: Option<String>,
}

impl Daemon {
    pub fn restore_state(&mut self, bytes: &[u8]) {
        let Ok(snapshot) = serde_json::from_slice::<Snapshot>(bytes) else {
            logw!("cannot decode state from previous daemon");
            return;
        };
        let mut records = 0;
        let mut modules_restored = 0;
        for recorded in snapshot.modules {
            let Some(module) = self.modules.get_mut(&recorded.id) else {
                continue;
            };
            module.failed = recorded.failed;
            let before = module.processes.len();
            for recorded_process in recorded.processes {
                let Ok(pid) = Pid::try_from(recorded_process.pid) else {
                    continue;
                };
                if module.processes.iter().any(|(known, _)| *known == pid) {
                    continue;
                }
                if procfs::process_gone(pid) {
                    continue;
                }
                let exe = procfs::read_exe_path(pid);
                if !exe.is_empty() && !targets::module_matches(module, &exe) {
                    continue;
                }
                module.processes.push((pid, recorded_process.name));
            }
            let restored = module.processes.len() - before;
            records += restored;
            if restored > 0 {
                modules_restored += 1;
            }
        }
        if records > 0 {
            self.state.dirty = true;
            logi!(
                "restored {records} injected process record(s) across {modules_restored} module(s) \
                 from the state snapshot"
            );
        }
    }

    pub fn state_report(&self) -> StateReport<'_> {
        let control = crate::module_control::read_state().unwrap_or_default();
        StateReport {
            running: true,
            pid: std::process::id(),
            mode: self.mode.as_str(),
            requested_mode: &self.requested_mode,
            mode_reason: self.mode_reason,
            version: VERSION,
            system: SystemReport {
                kernel: &self.system.kernel,
                sdk: self.system.sdk,
                page_size: self.system.page_size,
                abi: &self.system.abi,
                abilist: &self.system.abilist,
                root: RootReport {
                    kernel_su: &self.system.root.kernel_su,
                    magisk: &self.system.root.magisk,
                    apatch: &self.system.root.apatch,
                },
            },
            config: config::effective().report(),
            modules: self
                .modules
                .values()
                .map(|module| module_report(module, &control))
                .collect::<Vec<_>>(),
            idle_declarations: self
                .modules
                .values()
                .filter(|module| module.processes.is_empty() && module.failed.is_empty())
                .map(|module| {
                    (
                        module.id.as_str(),
                        crate::module_diagnostics::declaration_fingerprint(&module.declarations),
                    )
                })
                .collect(),
        }
    }

    pub fn open_state_socket(&mut self) {
        if self.state.server.is_none() {
            match Server::bind() {
                Ok(server) => self.state.server = Some(server),
                Err(error) => logw!("cannot open daemon state socket: {error}"),
            }
        }
    }

    pub fn serve_state(&mut self) {
        self.prune_dead_module_processes();
        if let Some(mut server) = self.state.server.take() {
            if let Err(error) =
                server.poll(|| serde_json::to_vec(&self.state_report()).map_err(Into::into))
            {
                loge!("cannot serve daemon state: {error}");
            }
            self.state.server = Some(server);
        }
    }

    pub fn apply_prop_text(&mut self) {
        if self.module_dir.as_os_str().is_empty() {
            return;
        }
        let text = self.prop_status_text();
        if text == self.state.last_prop_text {
            return;
        }

        let mut applied = false;
        if raw_fs::access("/data/adb/ksud", raw_fs::X_OK) {
            applied = set_prop_override("/data/adb/ksud", &text);
        }
        if !applied && raw_fs::access("/data/adb/apd", raw_fs::X_OK) {
            applied = set_prop_override("/data/adb/apd", &text);
        }
        if !applied {
            applied = self.write_prop_file(&text);
        }
        if applied {
            self.state.last_prop_text = text;
        }
    }

    fn prop_status_text(&mut self) -> String {
        let zygote_status = self.zygote_status_text();
        let base = self.cached_base_prop_description();
        let text = if !self.state.status_reason.is_empty() {
            format!("[❌ {}]", self.state.status_reason)
        } else {
            let mut status = String::from("✅init");
            status.push_str(&zygote_status);
            let (implementation, version) = root_implementation(&self.system.root);
            if !implementation.is_empty() {
                let _ = write!(status, ", Root: ✅{implementation} ({version})");
            }
            if self.mode == Tracking::Proc {
                status.push_str(", PL");
            }
            let _ = write!(status, ", {} module(s) loaded", self.modules.len());
            format!("[{status}]")
        };
        if base.is_empty() {
            text
        } else {
            format!("{text} {base}")
        }
    }

    fn zygote_status_text(&self) -> String {
        let settings = config::effective();
        if settings.builtin_zygisk != config::BUILTIN_ZYGISK_TRUE {
            return String::new();
        }
        let mut status = String::new();
        for role in [ZygoteRole::Primary, ZygoteRole::Secondary] {
            let abi = match role {
                ZygoteRole::Primary => crate::system::runtime_abi(),
                ZygoteRole::Secondary => {
                    let Some(abi) = crate::system::secondary_abi() else {
                        continue;
                    };
                    abi
                }
            };
            let is_64 = role == ZygoteRole::Primary && cfg!(target_pointer_width = "64");
            let injection_expected = match role {
                ZygoteRole::Primary => settings.inject_zygote == config::INJECT_ZYGOTE_TRUE,
                ZygoteRole::Secondary => {
                    settings.inject_zygote_secondary == config::INJECT_ZYGOTE_TRUE
                }
            };
            let (inline_engine, _) = settings.engines_for(is_64);
            if !injection_expected
                || inline_engine == "disable"
                || !self.verified.has_zygisk(is_64)
                || !crate::builtin_zygisk::has_modules_for_abi(abi)
            {
                continue;
            }
            let entry = &self.zygotes[role.index()];
            let Some(pid) = entry.pid else {
                continue;
            };
            if !procfs::same_process(pid, entry.start_ticks) {
                continue;
            }
            let injected = entry.injected;
            let _ = write!(
                status,
                ", {}{}",
                if injected { "✅" } else { "❌" },
                role.label()
            );
        }
        status
    }

    fn cached_base_prop_description(&mut self) -> String {
        if let Some(cached) = &self.state.base_prop_description {
            return cached.clone();
        }
        let description = self.base_prop_description();
        if !description.is_empty() {
            self.state.base_prop_description = Some(description.clone());
        }
        description
    }

    fn base_prop_description(&self) -> String {
        let Ok(root_fd) = raw_fs::open_dir_nofollow(&self.module_dir) else {
            return String::new();
        };
        let Some(contents) = read_prop_contents_in_dir(root_fd.as_fd(), true) else {
            return String::new();
        };
        for line in contents.lines() {
            let line = line.trim_end_matches(['\n', '\r']);
            if line.len() > 12 && line.starts_with("description=") {
                return line[12..].to_owned();
            }
        }
        String::new()
    }

    fn write_prop_file(&self, text: &str) -> bool {
        write_prop_file_in(&self.module_dir, text)
    }
}

fn read_prop_contents_in_dir(root_fd: BorrowedFd<'_>, prefer_orig: bool) -> Option<String> {
    let names = if prefer_orig {
        ["module.prop.orig", "module.prop"]
    } else {
        ["module.prop", "module.prop.orig"]
    };
    for name in names {
        let Ok(mut file) = raw_fs::open_file_nofollow_nonblock(root_fd, OsStr::new(name)) else {
            continue;
        };
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            return Some(contents);
        }
    }
    None
}

fn write_prop_file_in(module_dir: &Path, text: &str) -> bool {
    let Ok(root_fd) = raw_fs::open_dir_nofollow(module_dir) else {
        return false;
    };
    let Some(contents) = read_prop_contents_in_dir(root_fd.as_fd(), false) else {
        return false;
    };

    let mut out = String::with_capacity(contents.len() + text.len());
    let mut replaced = false;
    for line in contents.lines() {
        let mut line = line.trim_end_matches(['\n', '\r']).to_owned();
        if !replaced && line.starts_with("description=") {
            line = format!("description={text}");
            replaced = true;
        }
        out.push_str(&line);
        out.push('\n');
    }
    if !replaced {
        return false;
    }
    let temp_name = format!(".module.prop.tmp.{}", std::process::id());
    raw_fs::write_file_atomic_in_dir(
        root_fd.as_fd(),
        OsStr::new("module.prop"),
        OsStr::new(&temp_name),
        out.as_bytes(),
    )
    .is_ok()
}

fn module_report<'a>(
    module: &'a ModuleInfo,
    control: &crate::module_control::ControlState,
) -> ModuleReport<'a> {
    let declarations =
        crate::targets::declarations(&Path::new(paths::MODULES_DIR).join(&module.id))
            .unwrap_or_else(|_| module.declarations.clone());
    ModuleReport {
        id: &module.id,
        name: &module.name,
        version: &module.version,
        processes: module
            .processes
            .iter()
            .map(|(pid, name)| ProcessReport {
                pid: *pid as u32,
                name,
            })
            .collect(),
        failed: &module.failed,
        declarations: declarations
            .into_iter()
            .map(|declaration| {
                let enabled = !control.declaration_disabled(&module.id, &declaration);
                DeclarationReport {
                    library: declaration.library,
                    service: declaration.target.value.clone(),
                    target: declaration.target.value,
                    enabled,
                    companion: declaration.companion,
                }
            })
            .collect(),
    }
}

fn root_implementation(root: &RootImpl) -> (&str, &str) {
    if !root.kernel_su.is_empty() {
        ("KernelSU", root.kernel_su.as_str())
    } else if !root.magisk.is_empty() {
        ("Magisk", root.magisk.as_str())
    } else if !root.apatch.is_empty() {
        ("APatch", root.apatch.as_str())
    } else {
        ("", "")
    }
}

fn set_prop_override(binary: &str, text: &str) -> bool {
    system::run_helper(
        binary,
        &[
            "module",
            "config",
            "set",
            "override.description",
            text,
            "--temp",
        ],
        &[("KSU_MODULE", MODULE_ID), ("AP_MODULE", MODULE_ID)],
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn write_prop_file_replaces_symlink_without_modifying_target() {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().join(format!(
            "znn-state-prop-{}-{}-{}",
            std::process::id(),
            procfs::now_ms(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        let module = base.join("module");
        let outside = base.join("outside.prop");
        fs::create_dir_all(&module).unwrap();
        fs::write(&outside, "id=outside\ndescription=sentinel\n").unwrap();

        symlink(&outside, module.join("module.prop")).unwrap();
        assert!(!write_prop_file_in(&module, "[active]"));
        assert_eq!(
            fs::read_to_string(&outside).unwrap(),
            "id=outside\ndescription=sentinel\n"
        );

        fs::write(
            module.join("module.prop.orig"),
            "id=zygisknextsu\ndescription=Original\n",
        )
        .unwrap();
        assert!(write_prop_file_in(&module, "[active] Original"));
        assert_eq!(
            fs::read_to_string(&outside).unwrap(),
            "id=outside\ndescription=sentinel\n"
        );
        assert!(
            fs::symlink_metadata(module.join("module.prop"))
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(
            fs::read_to_string(module.join("module.prop")).unwrap(),
            "id=zygisknextsu\ndescription=[active] Original\n"
        );

        let sym_module = base.join("sym_module");
        symlink(&module, &sym_module).unwrap();
        assert!(!write_prop_file_in(&sym_module, "[hijacked]"));
        assert_eq!(
            fs::read_to_string(module.join("module.prop")).unwrap(),
            "id=zygisknextsu\ndescription=[active] Original\n"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
