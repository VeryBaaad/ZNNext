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
use std::io;
use std::os::fd::AsFd;
use std::path::Path;

use super::{ABIS, Plugin, ROOT, read_image, valid_id, valid_url};
use crate::sys::fs as raw_fs;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn install(
    source: &Path,
    repository: &str,
    abi: &str,
    lib: &str,
    version_code: u64,
) -> io::Result<Plugin> {
    install_into(source, repository, abi, lib, version_code, Path::new(ROOT))
}

pub fn install_auto(source: &Path) -> io::Result<Plugin> {
    install_into_auto(source, Path::new(ROOT))
}

fn open_source(source: &Path) -> io::Result<File> {
    let parent = source
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = source
        .file_name()
        .ok_or_else(|| invalid("plugin download has no filename"))?;
    let source_directory = raw_fs::open_dir_nofollow(parent)?;
    raw_fs::open_file_nofollow_nonblock(source_directory.as_fd(), name)
}

fn install_into_auto(source: &Path, root: &Path) -> io::Result<Plugin> {
    let image = super::read_image_auto(open_source(source)?)?;
    install_image(image, root)
}

fn install_into(
    source: &Path,
    repository: &str,
    abi: &str,
    lib: &str,
    version_code: u64,
    root: &Path,
) -> io::Result<Plugin> {
    let id = lib
        .strip_prefix("libinline_")
        .or_else(|| lib.strip_prefix("libplt_"))
        .and_then(|value| value.strip_suffix(".so"));
    if !ABIS.contains(&abi)
        || !valid_url(repository)
        || !id.is_some_and(valid_id)
        || version_code == 0
    {
        return Err(invalid(
            "invalid expected plugin repository, ABI, library or version",
        ));
    }
    let image = read_image(open_source(source)?, abi, lib)?;
    if image.plugin.metadata.repository != repository
        || image.plugin.metadata.version_code != version_code
    {
        return Err(invalid(
            "plugin metadata does not match the requested repository or version",
        ));
    }

    install_image(image, root)
}

fn install_image(image: super::PluginImage, root: &Path) -> io::Result<Plugin> {
    let abi = image.plugin.metadata.abi.as_str();
    let repository = image.plugin.metadata.repository.as_str();
    let version_code = image.plugin.metadata.version_code;
    let lib = &image.plugin.lib;
    fs::create_dir_all(root)?;
    let lock = File::from(raw_fs::open_dir_nofollow(root)?);
    lock.lock()?;
    match fs::create_dir(root.join(abi)) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let directory = File::from(raw_fs::openat_dir_nofollow(lock.as_fd(), abi.as_ref())?);
    let previous = raw_fs::open_file_nofollow_nonblock(directory.as_fd(), lib.as_ref());
    match previous {
        Ok(file) => {
            let previous = read_image(file, abi, lib)?;
            if previous.plugin.metadata.repository != repository
                || previous.plugin.metadata.version_code >= version_code
            {
                return Err(invalid(
                    "plugin update changes repository or does not increase its version",
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let temporary = format!(".{lib}.update");
    raw_fs::write_file_atomic_in_dir(
        directory.as_fd(),
        lib.as_ref(),
        temporary.as_ref(),
        &image.bytes,
    )?;
    directory.sync_all()?;
    lock.sync_all()?;
    Ok(image.plugin)
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
