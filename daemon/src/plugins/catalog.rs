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

use std::collections::{HashMap, HashSet};
use std::fs::Metadata;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use super::{MAX_PLUGINS_PER_ABI, Plugin, PluginMetadata, invalid, read_image};
use crate::sys::fs as raw_fs;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fingerprint {
    device: u64,
    inode: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl From<&Metadata> for Fingerprint {
    fn from(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

struct CachedMetadata {
    fingerprint: Fingerprint,
    metadata: Option<PluginMetadata>,
}

#[derive(Default)]
struct Catalog {
    entries: HashMap<PathBuf, CachedMetadata>,
    #[cfg(test)]
    reads: HashMap<PathBuf, usize>,
}

fn catalog() -> MutexGuard<'static, Catalog> {
    static CATALOG: OnceLock<Mutex<Catalog>> = OnceLock::new();
    CATALOG
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn discard_missing(directory: &Path, names: &HashSet<PathBuf>) {
    catalog()
        .entries
        .retain(|path, _| path.parent() != Some(directory) || names.contains(path));
}

pub(super) fn scan(root: &Path, abi: &str) -> io::Result<Vec<Plugin>> {
    let directory = root.join(abi);
    let root_fd = match raw_fs::open_dir_nofollow(root) {
        Ok(fd) => fd,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            discard_missing(&directory, &HashSet::new());
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let abi_fd = match raw_fs::openat_dir_nofollow(root_fd.as_fd(), abi.as_ref()) {
        Ok(fd) => fd,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            discard_missing(&directory, &HashSet::new());
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    let mut names = raw_fs::read_dir_names(abi_fd.as_fd())?;
    names.sort();
    let mut present = HashSet::new();
    let mut plugins = Vec::new();
    for name in names {
        let Some(lib) = name.to_str() else { continue };
        if !(lib.starts_with("libinline_") || lib.starts_with("libplt_")) || !lib.ends_with(".so") {
            continue;
        }
        if present.len() >= MAX_PLUGINS_PER_ABI {
            return Err(invalid("too many hook plugins for one ABI"));
        }
        let path = directory.join(&name);
        present.insert(path.clone());
        let result = (|| {
            let file = raw_fs::open_file_nofollow_nonblock(abi_fd.as_fd(), &name)?;
            let fingerprint = Fingerprint::from(&file.metadata()?);
            {
                let cache = catalog();
                if let Some(entry) = cache.entries.get(&path)
                    && entry.fingerprint == fingerprint
                {
                    return Ok(entry.metadata.clone());
                }
            }
            #[cfg(test)]
            {
                *catalog().reads.entry(path.clone()).or_default() += 1;
            }
            let result = read_image(file.try_clone()?, abi, lib).map(|image| image.plugin.metadata);
            if Fingerprint::from(&file.metadata()?) != fingerprint {
                return Err(invalid("hook plugin changed while reading its metadata"));
            }
            let metadata = result.as_ref().ok().cloned();
            catalog().entries.insert(
                path.clone(),
                CachedMetadata {
                    fingerprint,
                    metadata,
                },
            );
            result.map(Some)
        })();
        match result {
            Ok(Some(metadata)) => plugins.push(Plugin {
                metadata,
                lib: lib.to_owned(),
            }),
            Ok(None) => {}
            Err(error) => crate::log::logw!("ignoring hook plugin {abi}/{lib}: {error}"),
        }
    }
    discard_missing(&directory, &present);
    Ok(plugins)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugins::tests::{image, metadata};

    fn reads(path: &Path) -> usize {
        catalog().reads.get(path).copied().unwrap_or_default()
    }

    #[test]
    fn unchanged_catalog_avoids_elf_reads_and_file_changes_are_visible_immediately() {
        let root = std::env::temp_dir().join(format!("znn-catalog-{}", std::process::id()));
        let abi = root.join("arm64-v8a");
        std::fs::create_dir_all(&abi).unwrap();
        let path = abi.join("libinline_test.so");
        std::fs::write(&path, image(&metadata())).unwrap();
        assert_eq!(
            scan(&root, "arm64-v8a").unwrap()[0].metadata.version_code,
            2
        );
        assert_eq!(reads(&path), 1);
        for _ in 0..4 {
            assert_eq!(
                scan(&root, "arm64-v8a").unwrap()[0].metadata.version_code,
                2
            );
        }
        assert_eq!(reads(&path), 1);

        let staged = abi.join("replacement.so");
        std::fs::write(
            &staged,
            image(&metadata().replace("\"versionCode\":2", "\"versionCode\":3")),
        )
        .unwrap();
        std::fs::rename(&staged, &path).unwrap();
        assert_eq!(
            scan(&root, "arm64-v8a").unwrap()[0].metadata.version_code,
            3
        );
        assert_eq!(reads(&path), 2);
        std::fs::write(
            &path,
            image(&metadata().replace("\"versionCode\":2", "\"versionCode\":4")),
        )
        .unwrap();
        assert_eq!(
            scan(&root, "arm64-v8a").unwrap()[0].metadata.version_code,
            4
        );
        assert_eq!(reads(&path), 3);

        let added = abi.join("libinline_added.so");
        std::fs::write(&added, image(&metadata().replace("\"test\"", "\"added\""))).unwrap();
        assert_eq!(scan(&root, "arm64-v8a").unwrap().len(), 2);
        std::fs::remove_file(&path).unwrap();
        let found = scan(&root, "arm64-v8a").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].metadata.id, "added");
        assert!(!catalog().entries.contains_key(&path));
        std::fs::remove_dir_all(root).unwrap();
    }
}
