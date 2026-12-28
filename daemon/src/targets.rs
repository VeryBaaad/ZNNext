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

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::arch::Arch;
use crate::builtin_zygisk::ZygoteStatus;
use crate::daemon::{Daemon, MODULE_ID};
use crate::elf;
use crate::log::logw;
use crate::paths;
use crate::procfs::{self, basename};
use crate::sys::Pid;
use crate::sys::fs as raw_fs;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target {
    pub by_name: bool,
    pub value: String,
    pub builtin: bool,
}

impl Target {
    pub fn matches(&self, exe: &str) -> bool {
        if self.by_name {
            basename(exe) == self.value
        } else {
            exe == self.value
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub targets: Vec<Target>,
    pub declarations: Vec<Declaration>,
    pub processes: Vec<(Pid, String)>,
    pub failed: Vec<ModuleFailure>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct ModuleFailure {
    pub name: String,
    pub reason: String,
    pub pid: Pid,
    #[serde(rename = "lastSeenMs", skip_serializing_if = "Option::is_none")]
    pub last_seen_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Declaration {
    pub target: Target,
    pub companion: bool,
    pub library: String,
}

pub fn parse_declaration(line: &str) -> Option<Declaration> {
    if line.contains('\0') {
        return None;
    }
    let mut fields = line.split_whitespace();
    let (kind, value) = fields.next()?.split_once('=')?;
    let by_name = match kind {
        "name" if !value.is_empty() && !value.contains('/') => true,
        "path" if Path::new(value).is_absolute() => false,
        _ => return None,
    };
    let library = fields.next_back()?;

    Some(Declaration {
        target: Target {
            by_name,
            value: value.to_owned(),
            builtin: false,
        },
        companion: fields.any(|field| field == "companion"),
        library: library.to_owned(),
    })
}

pub fn declarations(module_dir: &Path) -> io::Result<Vec<Declaration>> {
    let contents = fs::read_to_string(module_dir.join("zn_modules.txt"))?;
    Ok(contents.lines().filter_map(parse_declaration).collect())
}

pub fn is_enabled(module_dir: &Path) -> bool {
    !raw_fs::access(module_dir.join("disable"), raw_fs::F_OK)
        && !raw_fs::access(module_dir.join("remove"), raw_fs::F_OK)
}

pub fn read_prop(module_dir: &Path, key: &str) -> String {
    let Ok(contents) = fs::read_to_string(module_dir.join("module.prop")) else {
        return String::new();
    };
    for line in contents.lines() {
        let line = line.trim_end_matches(['\n', '\r']);
        if let Some(value) = line
            .strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('='))
        {
            return value.to_owned();
        }
    }
    String::new()
}

pub(crate) fn is_excluded_module_id(id: &str) -> bool {
    id.starts_with('.') || id == MODULE_ID
}

fn collect(
    previous: &BTreeMap<String, ModuleInfo>,
    allowed: Option<&BTreeSet<String>>,
) -> BTreeMap<String, ModuleInfo> {
    let control = crate::module_control::read_state().unwrap_or_else(|error| {
        logw!("cannot read ZN module control state: {error}; loading all modules");
        crate::module_control::ControlState::default()
    });
    collect_from_dir(Path::new(paths::MODULES_DIR), previous, allowed, &control)
}

fn collect_from_dir(
    modules_dir: &Path,
    previous: &BTreeMap<String, ModuleInfo>,
    allowed: Option<&BTreeSet<String>>,
    control: &crate::module_control::ControlState,
) -> BTreeMap<String, ModuleInfo> {
    let mut modules = BTreeMap::new();
    if allowed.is_some_and(BTreeSet::is_empty) {
        return modules;
    }
    let permits = |id: &str| allowed.is_none_or(|ids| ids.contains(id));
    let entries = match fs::read_dir(modules_dir) {
        Ok(entries) => entries,
        Err(error) => {
            logw!(
                "cannot list {}: {error}; keeping the previous module table",
                modules_dir.display()
            );
            let mut retained = previous.clone();
            retained.retain(|id, _| !is_excluded_module_id(id) && permits(id));
            return retained;
        }
    };

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(id) = file_name.to_str() else {
            continue;
        };
        if is_excluded_module_id(id) || !permits(id) {
            continue;
        }
        let module_dir = modules_dir.join(id);
        if !is_enabled(&module_dir) {
            continue;
        }
        let declarations = match declarations(&module_dir) {
            Ok(declarations) => declarations,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                logw!(
                    "cannot read {}: {error}; keeping the previous record",
                    module_dir.join("zn_modules.txt").display()
                );
                if let Some(previous) = previous.get(id) {
                    modules.insert(previous.id.clone(), previous.clone());
                }
                continue;
            }
        };

        let declarations: Vec<_> = declarations
            .into_iter()
            .filter(|declaration| !control.declaration_disabled(id, declaration))
            .collect();
        let mut module = ModuleInfo {
            id: id.to_owned(),
            ..ModuleInfo::default()
        };
        module.name = read_prop(&module_dir, "name");
        if module.name.is_empty() {
            module.name = module.id.clone();
        }
        module.version = read_prop(&module_dir, "version");
        module.declarations = declarations;
        module.targets = module
            .declarations
            .iter()
            .map(|declaration| declaration.target.clone())
            .collect();
        if module.targets.is_empty() {
            continue;
        }

        if let Some(previous) = previous.get(id) {
            module.processes = previous.processes.clone();
            module.processes.retain(|(pid, _)| procfs::is_alive(*pid));
            module.failed = previous.failed.clone();
        }
        modules.insert(module.id.clone(), module);
    }
    modules
}

pub fn flatten(modules: &BTreeMap<String, ModuleInfo>) -> Vec<Target> {
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    for module in modules.values() {
        for target in &module.targets {
            if seen.insert(target.clone()) {
                targets.push(target.clone());
            }
        }
    }
    targets
}

pub fn matches(targets: &[Target], exe: &str) -> bool {
    targets.iter().any(|target| target.matches(exe))
}

/// Built-in Zygisk targets match the executable name only when the process is
/// actually a zygote. Module-declared targets keep their existing semantics.
pub fn matches_process(targets: &[Target], exe: &str, pid: Pid) -> bool {
    targets.iter().any(|target| {
        target.matches(exe)
            && (!target.builtin || crate::builtin_zygisk::is_zygote_process(pid, exe))
    }) && crate::builtin_zygisk::injection_enabled(pid, exe)
}

pub fn module_matches(module: &ModuleInfo, exe: &str) -> bool {
    !exe.is_empty() && matches(&module.targets, exe)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleLibrary {
    pub path: String,
    pub companion: bool,
}

pub fn module_library_path(module_dir: &Path, library: &str) -> io::Result<Option<PathBuf>> {
    let library = fs::canonicalize(module_dir.join(library))?;
    let module = fs::canonicalize(module_dir)?;
    Ok((library != module && library.starts_with(module)).then_some(library))
}

pub fn resolve_library(module_dir: &Path, library: &str) -> Option<String> {
    module_library_path(module_dir, library)
        .ok()
        .flatten()
        .map(|path| path.to_string_lossy().into_owned())
}

fn library_matches_arch(path: &str, arch: Arch) -> bool {
    if arch == Arch::Unknown {
        return true;
    }
    elf::header_of_file(Path::new(path)).is_some_and(|header| elf::arch_of(&header) == arch)
}

pub fn has_any_resolved_library(modules: &BTreeMap<String, ModuleInfo>, exe: &str) -> bool {
    !libraries_for(modules, exe, Arch::Unknown).is_empty()
}

pub fn has_library_for(modules: &BTreeMap<String, ModuleInfo>, exe: &str, arch: Arch) -> bool {
    !libraries_for(modules, exe, arch).is_empty()
}

pub fn libraries_for(
    modules: &BTreeMap<String, ModuleInfo>,
    exe: &str,
    arch: Arch,
) -> Vec<ModuleLibrary> {
    let mut libraries: Vec<ModuleLibrary> = Vec::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for module in modules.values() {
        let module_dir = PathBuf::from(paths::MODULES_DIR).join(&module.id);
        for declaration in &module.declarations {
            if !declaration.target.matches(exe) {
                continue;
            }
            let Some(path) = resolve_library(&module_dir, &declaration.library) else {
                continue;
            };
            if !library_matches_arch(&path, arch) {
                continue;
            }
            if let Some(index) = seen.get(&path).copied() {
                if declaration.companion {
                    libraries[index].companion = true;
                }
                continue;
            }
            seen.insert(path.clone(), libraries.len());
            libraries.push(ModuleLibrary {
                path,
                companion: declaration.companion,
            });
        }
    }
    libraries
}

impl Daemon {
    pub fn collect_targets(&mut self) -> bool {
        let next_modules = match crate::safe_boot::allowed_modules() {
            Ok(allowed) => collect(&self.modules, allowed.as_ref()),
            Err(error) => {
                logw!("cannot read safe boot state: {error}; pausing ZNNext modules");
                BTreeMap::new()
            }
        };
        let mut next_targets = flatten(&next_modules);
        if crate::config::effective().builtin_zygisk == crate::config::BUILTIN_ZYGISK_TRUE
            && (self.verified.has_zygisk(true) || self.verified.has_zygisk(false))
            && crate::builtin_zygisk::has_installed_modules()
        {
            next_targets.extend(crate::builtin_zygisk::targets());
        }
        let modules_changed = next_modules != self.modules;
        let targets_changed = next_targets != self.targets;
        self.modules = next_modules;
        self.targets = next_targets;
        if targets_changed {
            self.ignored.clear();
            if let Some(tracker) = self.kernel.as_mut() {
                tracker.sync_targets(&self.targets);
            }
        }
        if modules_changed {
            self.state.dirty = true;
        }
        modules_changed || targets_changed
    }

    pub fn prune_zygote_status(&mut self) {
        let mut changed = false;
        for status in &mut self.zygotes {
            if let Some(pid) = status.pid
                && !procfs::same_process(pid, status.start_ticks)
            {
                *status = ZygoteStatus::default();
                changed = true;
            }
        }
        if changed {
            self.state.dirty = true;
        }
    }

    pub fn prune_dead_module_processes(&mut self) {
        let mut changed = false;
        for module in self.modules.values_mut() {
            let before = module.processes.len();
            module.processes.retain(|(pid, _)| procfs::is_alive(*pid));
            if module.processes.len() != before {
                changed = true;
            }
        }
        if changed {
            self.state.dirty = true;
        }
    }

    pub fn record_success(&mut self, pid: Pid, exe: &str, arch: Arch) {
        let name = procfs::process_name(pid, exe);
        let exe_base = basename(exe);
        let same_base = basename(&name) == exe_base;
        let mut changed = false;
        for module in self.modules.values_mut() {
            if !module_matches(module, exe) {
                continue;
            }
            let module_dir = PathBuf::from(paths::MODULES_DIR).join(&module.id);
            let matched_arch = module.declarations.iter().any(|declaration| {
                declaration.target.matches(exe)
                    && resolve_library(&module_dir, &declaration.library)
                        .is_some_and(|path| library_matches_arch(&path, arch))
            });
            if !matched_arch {
                continue;
            }
            let failures = module.failed.len();
            module.failed.retain(|failure| {
                failure.name != name
                    && failure.name != exe
                    && !(same_base && failure.name == exe_base)
            });
            if module.failed.len() != failures {
                changed = true;
            }
            if module.processes.iter().any(|(known, _)| *known == pid) {
                continue;
            }
            module.processes.push((pid, name.clone()));
            changed = true;
        }
        if changed {
            self.state.dirty = true;
        }
    }

    pub fn record_failure(&mut self, pid: Pid, exe: &str, arch: Arch, reason: &str) {
        let name = procfs::process_name(pid, exe);
        let last_seen_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| u64::try_from(duration.as_millis()).ok());
        let mut changed = false;
        for module in self.modules.values_mut() {
            if !module_matches(module, exe) {
                continue;
            }
            if arch != Arch::Unknown {
                let module_dir = PathBuf::from(paths::MODULES_DIR).join(&module.id);
                let matched_arch = module.declarations.iter().any(|declaration| {
                    declaration.target.matches(exe)
                        && resolve_library(&module_dir, &declaration.library)
                            .is_some_and(|path| library_matches_arch(&path, arch))
                });
                if !matched_arch {
                    continue;
                }
            }
            if let Some(failure) = module
                .failed
                .iter_mut()
                .find(|failure| failure.name == name && failure.reason == reason)
            {
                if failure.pid == pid && failure.last_seen_ms == last_seen_ms {
                    continue;
                }
                failure.pid = pid;
                failure.last_seen_ms = last_seen_ms;
            } else {
                module.failed.push(ModuleFailure {
                    name: name.clone(),
                    reason: reason.to_owned(),
                    pid,
                    last_seen_ms,
                });
            }
            changed = true;
        }
        if changed {
            self.state.dirty = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn collect_skips_zygisknextsu_self_module_directory() {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "znn-targets-{}-{}-{}",
            std::process::id(),
            procfs::now_ms(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);

        let self_dir = root.join(MODULE_ID);
        fs::create_dir_all(&self_dir).unwrap();
        fs::write(
            self_dir.join("module.prop"),
            "id=zygisknextsu\nname=ZNNext\nversion=1.0\n",
        )
        .unwrap();
        fs::write(
            self_dir.join("zn_modules.txt"),
            "name=app_process64 lib64/libzn_loader.so\n",
        )
        .unwrap();

        let other_dir = root.join("sample_module");
        fs::create_dir_all(&other_dir).unwrap();
        fs::write(
            other_dir.join("module.prop"),
            "id=sample_module\nname=Sample\nversion=2.0\n",
        )
        .unwrap();
        fs::write(
            other_dir.join("zn_modules.txt"),
            "name=app_process64 lib64/libsample.so\n",
        )
        .unwrap();

        let collected = collect_from_dir(
            &root,
            &BTreeMap::new(),
            None,
            &crate::module_control::ControlState::default(),
        );
        assert!(!collected.contains_key(MODULE_ID));
        assert!(collected.contains_key("sample_module"));
        assert_eq!(collected["sample_module"].name, "Sample");

        let _ = fs::remove_dir_all(&root);
    }
}
