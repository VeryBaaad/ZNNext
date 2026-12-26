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

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::path::Path;

use object::{Object, ObjectSection};
use serde::{Deserialize, Serialize};

use crate::sys::fs as raw_fs;

mod catalog;
pub mod install;

pub const ROOT: &str = "/data/adb/zygisknextsu/plugins";
pub const MAX_IMAGE_SIZE: u64 = 128 * 1024 * 1024;
const MAX_METADATA_SIZE: usize = 16 * 1024;
const MAX_PLUGINS_PER_ABI: usize = 256;
pub const ABIS: [&str; 8] = [
    "arm64-v8a",
    "armeabi-v7a",
    "armeabi",
    "x86_64",
    "x86",
    "riscv64",
    "mips64",
    "mips",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginKind {
    Inline,
    Plt,
}

impl fmt::Display for PluginKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Inline => "inline",
            Self::Plt => "plt",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PluginMetadata {
    pub name: String,
    pub version_code: u64,
    pub repository: String,
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_url: Option<String>,
    pub abi: String,
    pub kind: PluginKind,
    pub id: String,
    #[serde(skip_serializing)]
    pub backend_abi: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Plugin {
    #[serde(flatten)]
    pub metadata: PluginMetadata,
    pub lib: String,
}

pub struct PluginImage {
    pub plugin: Plugin,
    pub bytes: Vec<u8>,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id != "disable"
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn valid_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    !authority.is_empty()
        && authority
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-:[]".contains(&byte))
        && url.len() <= 2048
        && !url
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
}

fn parse_metadata(bytes: &[u8]) -> io::Result<PluginMetadata> {
    if bytes.len() as u64 > MAX_IMAGE_SIZE {
        return Err(invalid("unsupported plugin architecture or image size"));
    }
    let elf = object::File::parse(bytes).map_err(|error| invalid(error.to_string()))?;
    if !elf.is_little_endian() {
        return Err(invalid(
            "plugin ELF must use Android little endian encoding",
        ));
    }
    let mut metadata_section = None;
    for section in elf.sections() {
        if section.name().ok() != Some(".znn_plugin") {
            continue;
        }
        if metadata_section.is_some() || section.size() > MAX_METADATA_SIZE as u64 {
            return Err(invalid("duplicate or oversized plugin metadata section"));
        }
        metadata_section = Some(section.data().map_err(|error| invalid(error.to_string()))?);
    }
    let data = metadata_section.ok_or_else(|| invalid("missing .znn_plugin metadata section"))?;
    let json = data
        .strip_suffix(&[0])
        .ok_or_else(|| invalid("plugin metadata is not NUL terminated"))?;
    let metadata: PluginMetadata = serde_json::from_slice(json)
        .map_err(|error| invalid(format!("invalid plugin metadata: {error}")))?;
    if !valid_id(&metadata.id)
        || !ABIS.contains(&metadata.abi.as_str())
        || metadata.backend_abi != 4
        || metadata.version_code == 0
        || metadata.name.trim().is_empty()
        || metadata.name.len() > 128
        || metadata.name.chars().any(char::is_control)
        || metadata.license.trim().is_empty()
        || metadata.license.len() > 512
        || metadata.license.chars().any(char::is_control)
        || !valid_url(&metadata.repository)
        || metadata
            .update_url
            .as_deref()
            .is_some_and(|url| !valid_url(url))
    {
        return Err(invalid("incompatible or invalid plugin metadata fields"));
    }
    Ok(metadata)
}

pub fn parse_image(bytes: &[u8], abi: &str, lib: &str) -> io::Result<PluginMetadata> {
    if bytes.len() as u64 > MAX_IMAGE_SIZE || !ABIS.contains(&abi) {
        return Err(invalid("unsupported plugin architecture or image size"));
    }
    let header = crate::elf::header_of_bytes(bytes).ok_or_else(|| invalid("invalid plugin ELF"))?;
    let expected_arch = match abi {
        "arm64-v8a" => crate::arch::Arch::Arm64,
        "armeabi-v7a" | "armeabi" => crate::arch::Arch::Arm32,
        "x86_64" => crate::arch::Arch::X86_64,
        "x86" => crate::arch::Arch::X86,
        "riscv64" => crate::arch::Arch::Riscv64,
        "mips64" => crate::arch::Arch::Mips64,
        "mips" => crate::arch::Arch::Mips,
        _ => return Err(invalid("unsupported plugin ABI")),
    };
    if !header.is_position_independent() || crate::elf::arch_of(&header) != expected_arch {
        return Err(invalid(
            "plugin ELF architecture does not match its ABI directory",
        ));
    }
    let metadata = parse_metadata(bytes)?;
    if metadata.abi != abi {
        return Err(invalid(
            "plugin metadata ABI does not match its ABI directory",
        ));
    }
    let expected_lib = format!("lib{}_{}.so", metadata.kind, metadata.id);
    if lib != expected_lib {
        return Err(invalid("plugin library name does not match its metadata"));
    }
    Ok(metadata)
}

fn read_bytes(mut file: File) -> io::Result<Vec<u8>> {
    let stat = file.metadata()?;
    if !stat.is_file() || stat.len() > MAX_IMAGE_SIZE {
        return Err(invalid(
            "plugin must be a regular ELF file within the size limit",
        ));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_IMAGE_SIZE + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read_image(file: File, abi: &str, lib: &str) -> io::Result<PluginImage> {
    let bytes = read_bytes(file)?;
    let metadata = parse_image(&bytes, abi, lib)?;
    Ok(PluginImage {
        plugin: Plugin {
            metadata,
            lib: lib.to_owned(),
        },
        bytes,
    })
}

pub(crate) fn read_image_auto(file: File) -> io::Result<PluginImage> {
    let bytes = read_bytes(file)?;
    let metadata = parse_metadata(&bytes)?;
    let lib = format!("lib{}_{}.so", metadata.kind, metadata.id);
    let metadata = parse_image(&bytes, &metadata.abi, &lib)?;
    Ok(PluginImage {
        plugin: Plugin { metadata, lib },
        bytes,
    })
}

pub fn load_from(root: &Path, abi: &str, lib: &str) -> io::Result<PluginImage> {
    if !ABIS.contains(&abi) || lib.contains('/') || lib.contains('\\') {
        return Err(invalid("invalid plugin path"));
    }
    let root_fd = raw_fs::open_dir_nofollow(root)?;
    let abi_fd = raw_fs::openat_dir_nofollow(root_fd.as_fd(), abi.as_ref())?;
    let file = raw_fs::open_file_nofollow_nonblock(abi_fd.as_fd(), lib.as_ref())?;
    read_image(file, abi, lib)
}

pub fn scan_from(root: &Path) -> io::Result<Vec<Plugin>> {
    let mut plugins = Vec::new();
    match raw_fs::open_dir_nofollow(root) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(plugins),
        Err(error) => return Err(error),
    }
    for abi in ABIS {
        match catalog::scan(root, abi) {
            Ok(found) => plugins.extend(found),
            Err(error) => crate::log::logw!("cannot discover {abi} hook plugins: {error}"),
        }
    }
    Ok(plugins)
}

pub fn scan() -> io::Result<Vec<Plugin>> {
    scan_from(Path::new(ROOT))
}

pub fn scan_for(abi: &str) -> io::Result<Vec<Plugin>> {
    if !ABIS.contains(&abi) {
        return Err(invalid("unsupported plugin ABI"));
    }
    catalog::scan(Path::new(ROOT), abi)
}

pub fn options(abi: &str, kind: PluginKind) -> Vec<String> {
    let mut options: Vec<String> = scan_for(abi)
        .unwrap_or_else(|error| {
            crate::log::logw!("cannot discover {abi} hook plugins: {error}");
            Vec::new()
        })
        .into_iter()
        .filter(|plugin| plugin.metadata.kind == kind)
        .map(|plugin| plugin.metadata.id)
        .collect();
    options.sort();
    options.dedup();
    options.push("disable".to_owned());
    options
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn image(json: &str) -> Vec<u8> {
        let names = b"\0.shstrtab\0.znn_plugin\0";
        let data_offset = 64 + 3 * 64;
        let metadata_offset = data_offset + names.len();
        let mut bytes = vec![0; metadata_offset + json.len() + 1];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&183u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
        bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
        bytes[62..64].copy_from_slice(&1u16.to_le_bytes());
        for (index, name, kind, offset, size) in [
            (1usize, 1u32, 3u32, data_offset, names.len()),
            (2usize, 11u32, 1u32, metadata_offset, json.len() + 1),
        ] {
            let section = 64 + index * 64;
            bytes[section..section + 4].copy_from_slice(&name.to_le_bytes());
            bytes[section + 4..section + 8].copy_from_slice(&kind.to_le_bytes());
            bytes[section + 24..section + 32].copy_from_slice(&(offset as u64).to_le_bytes());
            bytes[section + 32..section + 40].copy_from_slice(&(size as u64).to_le_bytes());
            bytes[section + 48..section + 56].copy_from_slice(&1u64.to_le_bytes());
        }
        bytes[data_offset..metadata_offset].copy_from_slice(names);
        bytes[metadata_offset..metadata_offset + json.len()].copy_from_slice(json.as_bytes());
        bytes
    }

    pub(super) fn metadata() -> String {
        r#"{"name":"Test plugin","versionCode":2,"repository":"https://github.com/example/plugin.git","license":"Custom license text; unrestricted test fixture","abi":"arm64-v8a","kind":"inline","id":"test","backendAbi":4}"#.to_owned()
    }

    #[test]
    fn metadata_requires_matching_architecture_filename_and_backend_abi() {
        let bytes = image(&metadata());
        let parsed = parse_image(&bytes, "arm64-v8a", "libinline_test.so").unwrap();
        assert_eq!(parsed.id, "test");
        assert_eq!(parsed.version_code, 2);
        assert_eq!(
            parsed.license,
            "Custom license text; unrestricted test fixture"
        );
        let report = serde_json::to_value(Plugin {
            metadata: parsed,
            lib: "libinline_test.so".to_owned(),
        })
        .unwrap();
        assert_eq!(
            report["license"],
            "Custom license text; unrestricted test fixture"
        );
        assert!(parse_image(&bytes, "x86_64", "libinline_test.so").is_err());
        assert!(parse_image(&bytes, "arm64-v8a", "libplt_test.so").is_err());
        let incompatible = image(&metadata().replace("\"backendAbi\":4", "\"backendAbi\":3"));
        assert!(parse_image(&incompatible, "arm64-v8a", "libinline_test.so").is_err());
    }

    #[test]
    fn metadata_rejects_unterminated_json_invalid_ids_and_urls() {
        let mut bytes = image(&metadata());
        bytes.pop();
        assert!(parse_image(&bytes, "arm64-v8a", "libinline_test.so").is_err());
        for value in [
            metadata().replace("\"test\"", "\"../test\""),
            metadata().replace("https://github.com", "http://github.com"),
            metadata().replace("https://github.com", "https://"),
            metadata().replace("\"versionCode\":2", "\"versionCode\":-1"),
        ] {
            assert!(parse_image(&image(&value), "arm64-v8a", "libinline_test.so").is_err());
        }
    }

    #[test]
    fn license_is_required_free_text_with_a_bounded_nonempty_value() {
        let mut metadata: serde_json::Value = serde_json::from_str(&metadata()).unwrap();
        metadata.as_object_mut().unwrap().remove("license");
        assert!(
            parse_image(
                &image(&metadata.to_string()),
                "arm64-v8a",
                "libinline_test.so"
            )
            .is_err()
        );
        for license in [
            "".to_owned(),
            "   ".to_owned(),
            "test\nlicense".to_owned(),
            "L".repeat(513),
        ] {
            metadata["license"] = serde_json::Value::String(license);
            assert!(
                parse_image(
                    &image(&metadata.to_string()),
                    "arm64-v8a",
                    "libinline_test.so"
                )
                .is_err()
            );
        }
        for license in [
            "MIT OR custom permission".to_owned(),
            "LicenseRef-MyProject".to_owned(),
            "L".repeat(512),
        ] {
            metadata["license"] = serde_json::Value::String(license.clone());
            let parsed = parse_image(
                &image(&metadata.to_string()),
                "arm64-v8a",
                "libinline_test.so",
            )
            .unwrap();
            assert_eq!(parsed.license, license);
        }
    }

    #[test]
    fn discovery_ignores_symlinks_and_loads_the_validated_bytes() {
        let root = std::env::temp_dir().join(format!("znn-plugin-scan-{}", std::process::id()));
        std::fs::create_dir_all(root.join("arm64-v8a")).unwrap();
        let expected = image(&metadata());
        std::fs::write(root.join("arm64-v8a/libinline_test.so"), &expected).unwrap();
        std::os::unix::fs::symlink(
            "libinline_test.so",
            root.join("arm64-v8a/libinline_link.so"),
        )
        .unwrap();
        std::os::unix::fs::symlink("arm64-v8a", root.join("x86_64")).unwrap();
        let plugins = scan_from(&root).unwrap();
        assert_eq!(plugins.len(), 1);
        let loaded = load_from(&root, "arm64-v8a", "libinline_test.so").unwrap();
        assert_eq!(loaded.bytes, expected);
        assert!(load_from(&root, "arm64-v8a", "../libinline_test.so").is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
