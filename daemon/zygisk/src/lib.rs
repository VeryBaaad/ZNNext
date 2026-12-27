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

#![deny(unsafe_code)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use object::{Architecture, Object, ObjectSymbol};
use serde::{Deserialize, Serialize};

pub const API_VERSION: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Specialization {
    App,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    pub id: String,
    pub library: PathBuf,
    pub directory: PathBuf,
    pub abi: String,
    pub companion: bool,
}

pub fn is_supported_abi(abi: &str) -> bool {
    matches!(
        abi,
        "arm64-v8a" | "armeabi-v7a" | "armeabi" | "x86_64" | "x86" | "riscv64" | "mips" | "mips64"
    )
}

pub fn library_path(modules_dir: &Path, module_id: &str, abi: &str) -> PathBuf {
    modules_dir
        .join(module_id)
        .join("zygisk")
        .join(format!("{abi}.so"))
}

pub fn module_directory(modules_dir: &Path, module_id: &str) -> PathBuf {
    modules_dir.join(module_id)
}

fn module_enabled(directory: &Path) -> bool {
    !directory.join("disable").exists() && !directory.join("remove").exists()
}

fn abi_architecture(abi: &str) -> Option<Architecture> {
    match abi {
        "arm64-v8a" => Some(Architecture::Aarch64),
        "armeabi-v7a" | "armeabi" => Some(Architecture::Arm),
        "x86" => Some(Architecture::I386),
        "x86_64" => Some(Architecture::X86_64),
        "riscv64" => Some(Architecture::Riscv64),
        "mips" => Some(Architecture::Mips),
        "mips64" => Some(Architecture::Mips64),
        _ => None,
    }
}

fn exports(library: &Path, abi: &str) -> (bool, bool) {
    let Ok(data) = fs::read(library) else {
        return (false, false);
    };
    let Ok(file) = object::File::parse(&*data) else {
        return (false, false);
    };
    if abi_architecture(abi) != Some(file.architecture()) {
        return (false, false);
    }
    let mut module_entry = false;
    let mut companion = false;
    for symbol in file.dynamic_symbols() {
        if !symbol.is_definition() {
            continue;
        }
        let Ok(name) = symbol.name() else {
            continue;
        };
        match name {
            "zygisk_module_entry" => module_entry = true,
            "zygisk_companion_entry" => companion = true,
            _ => {}
        }
    }
    (module_entry, companion)
}

/// Discover enabled Magisk modules carrying a Zygisk library for `abi`.
///
/// The order is stable (module id order) so the boot plan and companion helper
/// numbering stay deterministic.
pub fn discover(modules_dir: &Path, abi: &str) -> io::Result<Vec<Module>> {
    if !is_supported_abi(abi) {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    let entries = match fs::read_dir(modules_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    for entry in entries.flatten() {
        let Ok(id) = entry.file_name().into_string() else {
            continue;
        };
        if id.starts_with('.') {
            continue;
        }
        let directory = entry.path();
        if !module_enabled(&directory) {
            continue;
        }
        let library = directory.join("zygisk").join(format!("{abi}.so"));
        if !library.is_file() {
            continue;
        }
        let (module_entry, companion) = exports(&library, abi);
        if !module_entry {
            continue;
        }
        found.push(Module {
            id,
            library,
            directory,
            abi: abi.to_owned(),
            companion,
        });
    }
    found.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_names_cover_the_android_abis() {
        for abi in [
            "arm64-v8a",
            "armeabi-v7a",
            "armeabi",
            "x86_64",
            "x86",
            "riscv64",
            "mips",
            "mips64",
        ] {
            assert!(is_supported_abi(abi));
        }
        assert!(!is_supported_abi(""));
        assert!(!is_supported_abi("arm64"));
    }

    #[test]
    fn library_paths_are_module_local() {
        let root = Path::new("/data/adb/modules");
        assert_eq!(
            library_path(root, "demo", "arm64-v8a"),
            PathBuf::from("/data/adb/modules/demo/zygisk/arm64-v8a.so")
        );
        assert_eq!(
            module_directory(root, "demo"),
            PathBuf::from("/data/adb/modules/demo")
        );
    }
}
