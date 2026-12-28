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

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config;
use crate::paths;
use crate::targets::{self, Declaration, Target};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LibraryControl {
    pub module: String,
    pub library: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServiceControl {
    pub module: String,
    pub library: Option<String>,
    pub service: String,
}

#[derive(Debug, Clone, Default)]
pub struct ControlState {
    modules: BTreeSet<String>,
    libraries: BTreeSet<LibraryControl>,
    services: BTreeSet<ServiceControl>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlScope {
    Module,
    Library,
    Service,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlChange {
    pub changed: bool,
    pub scope: ControlScope,
}

fn valid_module_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == b'/' || byte == b'\\')
        && !id.contains('\0')
}

fn valid_component(value: &str) -> bool {
    !value.is_empty()
        && !value
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == b'\0' || byte == b'\t')
}

fn module_dir(id: &str) -> io::Result<std::path::PathBuf> {
    if !valid_module_id(id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid ZN module ID",
        ));
    }
    let directory = Path::new(paths::MODULES_DIR).join(id);
    if !directory.join("zn_modules.txt").is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "module has no zn_modules.txt declaration",
        ));
    }
    Ok(directory)
}

impl ControlState {
    pub fn module_disabled(&self, module: &str) -> bool {
        self.modules.contains(module)
    }

    pub fn declaration_disabled(&self, module: &str, declaration: &Declaration) -> bool {
        self.module_disabled(module)
            || self.libraries.contains(&LibraryControl {
                module: module.to_owned(),
                library: declaration.library.clone(),
            })
            || self.services.contains(&ServiceControl {
                module: module.to_owned(),
                library: None,
                service: service_key(&declaration.target),
            })
            || self.services.contains(&ServiceControl {
                module: module.to_owned(),
                library: Some(declaration.library.clone()),
                service: service_key(&declaration.target),
            })
    }
}

pub fn read_state() -> io::Result<ControlState> {
    Ok(ControlState {
        modules: read_modules()?,
        libraries: read_libraries()?,
        services: read_services()?,
    })
}

pub fn read_disabled() -> io::Result<BTreeSet<String>> {
    read_modules()
}

pub fn set_target(
    id: &str,
    library_selector: Option<&str>,
    service: Option<&str>,
    disabled: bool,
) -> io::Result<ControlChange> {
    let directory = module_dir(id)?;
    let declarations = targets::declarations(&directory)?;
    let library = library_selector
        .map(|selector| resolve_library(&declarations, selector))
        .transpose()?
        .flatten();

    let service = service.and_then(|selector| {
        declarations
            .iter()
            .find(|entry| {
                library
                    .as_deref()
                    .is_none_or(|library| entry.library == library)
                    && target_matches_selector(&entry.target, selector)
            })
            .map(|entry| service_key(&entry.target))
    });
    let scope = if service.is_some() {
        ControlScope::Service
    } else if library.is_some() {
        ControlScope::Library
    } else {
        ControlScope::Module
    };

    let lock = config::lock_for_update()?;
    let mut state = read_state()?;
    let changed = match scope {
        ControlScope::Module => {
            let mut changed = update_set(&mut state.modules, id, disabled);
            if !disabled {
                let before = state.libraries.len();
                state.libraries.retain(|entry| entry.module != id);
                changed |= state.libraries.len() != before;
                let before = state.services.len();
                state.services.retain(|entry| entry.module != id);
                changed |= state.services.len() != before;
            }
            changed
        }
        ControlScope::Library => {
            let library = library.as_deref().unwrap();
            let mut changed = update_library(&mut state.libraries, id, library, disabled);
            if !disabled {
                let before = state.services.len();
                state.services.retain(|entry| {
                    entry.module != id || entry.library.as_deref() != Some(library)
                });
                changed |= state.services.len() != before;
            }
            changed
        }
        ControlScope::Service => update_service(
            &mut state.services,
            id,
            library.as_deref(),
            service.as_deref().unwrap(),
            disabled,
        ),
    };
    if changed {
        write_all_state(&state)?;
    }
    drop(lock);
    Ok(ControlChange { changed, scope })
}

fn resolve_library(declarations: &[Declaration], selector: &str) -> io::Result<Option<String>> {
    let matches = declarations
        .iter()
        .filter(|entry| library_matches_selector(&entry.library, selector))
        .map(|entry| entry.library.clone())
        .collect::<BTreeSet<_>>();
    match matches.len() {
        0 => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "unknown library for ZN module",
        )),
        1 => Ok(matches.into_iter().next()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "library selector is ambiguous",
        )),
    }
}

fn library_matches_selector(library: &str, selector: &str) -> bool {
    library == selector
        || Path::new(library)
            .file_name()
            .and_then(|name| name.to_str())
            == Some(selector)
}

pub fn library_path(id: &str, selector: &str) -> io::Result<String> {
    let directory = module_dir(id)?;
    let declarations = targets::declarations(&directory)?;
    let library = resolve_library(&declarations, selector)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown library"))?;
    let path = targets::resolve_library(&directory, &library)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "library file is missing"))?;
    Ok(path)
}

fn update_set(set: &mut BTreeSet<String>, id: &str, disabled: bool) -> bool {
    if disabled {
        set.insert(id.to_owned())
    } else {
        set.remove(id)
    }
}

fn update_library(
    set: &mut BTreeSet<LibraryControl>,
    module: &str,
    library: &str,
    disabled: bool,
) -> bool {
    let key = LibraryControl {
        module: module.to_owned(),
        library: library.to_owned(),
    };
    if disabled {
        set.insert(key)
    } else {
        set.remove(&key)
    }
}

fn update_service(
    set: &mut BTreeSet<ServiceControl>,
    module: &str,
    library: Option<&str>,
    service: &str,
    disabled: bool,
) -> bool {
    let key = ServiceControl {
        module: module.to_owned(),
        library: library.map(str::to_owned),
        service: service.to_owned(),
    };
    if disabled {
        set.insert(key)
    } else {
        set.remove(&key)
    }
}

fn service_key(target: &Target) -> String {
    let kind = if target.by_name { "name" } else { "path" };
    format!("{kind}={}", target.value)
}

fn target_matches_selector(target: &Target, selector: &str) -> bool {
    if target.value == selector {
        return true;
    }
    let selector_name = Path::new(selector)
        .file_name()
        .and_then(|name| name.to_str());
    let target_name = Path::new(&target.value)
        .file_name()
        .and_then(|name| name.to_str());
    target_name == selector_name && selector_name.is_some()
}

fn read_modules() -> io::Result<BTreeSet<String>> {
    Ok(read_lines(paths::MODULE_CONTROL_FILE)?
        .into_iter()
        .filter(|id| valid_module_id(id))
        .collect())
}

fn read_libraries() -> io::Result<BTreeSet<LibraryControl>> {
    let mut result = BTreeSet::new();
    for line in read_lines(paths::MODULE_LIBRARY_CONTROL_FILE)? {
        let Some((module, library)) = line.split_once('\t') else {
            continue;
        };
        if valid_module_id(module) && valid_component(library) {
            result.insert(LibraryControl {
                module: module.to_owned(),
                library: library.to_owned(),
            });
        }
    }
    Ok(result)
}

fn read_services() -> io::Result<BTreeSet<ServiceControl>> {
    let mut result = BTreeSet::new();
    for line in read_lines(paths::MODULE_SERVICE_CONTROL_FILE)? {
        let mut fields = line.split('\t');
        let (Some(module), Some(library), Some(service), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if valid_module_id(module)
            && (library == "*" || valid_component(library))
            && valid_component(service)
        {
            result.insert(ServiceControl {
                module: module.to_owned(),
                library: (library != "*").then(|| library.to_owned()),
                service: service.to_owned(),
            });
        }
    }
    Ok(result)
}

fn read_lines(path: &str) -> io::Result<Vec<String>> {
    match fs::read_to_string(path) {
        Ok(contents) => Ok(contents.lines().map(str::trim).map(str::to_owned).collect()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

fn write_state(state: &ControlState, scope: ControlScope) -> io::Result<()> {
    match scope {
        ControlScope::Module => write_lines(
            paths::MODULE_CONTROL_FILE,
            state.modules.iter().map(String::as_str),
        ),
        ControlScope::Library => write_lines(
            paths::MODULE_LIBRARY_CONTROL_FILE,
            state
                .libraries
                .iter()
                .map(|entry| format!("{}\t{}", entry.module, entry.library)),
        ),
        ControlScope::Service => write_lines(
            paths::MODULE_SERVICE_CONTROL_FILE,
            state.services.iter().map(|entry| {
                format!(
                    "{}\t{}\t{}",
                    entry.module,
                    entry.library.as_deref().unwrap_or("*"),
                    entry.service
                )
            }),
        ),
    }
}

fn write_all_state(state: &ControlState) -> io::Result<()> {
    write_state(state, ControlScope::Module)?;
    write_state(state, ControlScope::Library)?;
    write_state(state, ControlScope::Service)
}

fn write_lines(path: &str, lines: impl IntoIterator<Item = impl Into<String>>) -> io::Result<()> {
    let lines: Vec<String> = lines.into_iter().map(Into::into).collect();
    let path = Path::new(path);
    let parent = path.parent().unwrap_or_else(|| Path::new(paths::STATE_DIR));
    fs::create_dir_all(parent)?;
    if lines.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        }
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = parent.join(format!(
        ".{}.tmp.{}.{}",
        path.file_name().unwrap().to_string_lossy(),
        std::process::id(),
        nonce
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        for line in lines {
            writeln!(file, "{line}")?;
        }
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declaration(path: &str, library: &str) -> Declaration {
        Declaration {
            target: Target {
                by_name: false,
                value: path.to_owned(),
                builtin: false,
            },
            companion: false,
            library: library.to_owned(),
        }
    }

    #[test]
    fn service_selector_accepts_basename_for_path_target() {
        let target = Target {
            by_name: false,
            value: "/system/bin/netd".to_owned(),
            builtin: false,
        };
        assert!(target_matches_selector(&target, "netd"));
        assert!(target_matches_selector(&target, "/system/bin/netd"));
        assert!(!target_matches_selector(&target, "installd"));
    }

    #[test]
    fn controls_filter_module_library_and_service_scopes() {
        let mut state = ControlState::default();
        let netd = declaration("/system/bin/netd", "libnet.so");
        let installd = declaration("/system/bin/installd", "libother.so");

        state.services.insert(ServiceControl {
            module: "sample".to_owned(),
            library: None,
            service: service_key(&netd.target),
        });
        assert!(state.declaration_disabled("sample", &netd));
        assert!(!state.declaration_disabled("sample", &installd));

        state.services.clear();
        state.libraries.insert(LibraryControl {
            module: "sample".to_owned(),
            library: "libother.so".to_owned(),
        });
        assert!(!state.declaration_disabled("sample", &netd));
        assert!(state.declaration_disabled("sample", &installd));
    }
}
