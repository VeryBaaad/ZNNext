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
use std::io;
use std::os::fd::AsFd;
use std::path::Path;

use crate::sys::fs as raw_fs;

pub fn replace_file(target: &Path, contents: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "target path has no file name")
    })?;
    let dir_fd = raw_fs::open_dir_nofollow(parent)?;
    let mut temp_name = OsStr::new(".").to_os_string();
    temp_name.push(file_name);
    temp_name.push(format!(".tmp.{}", std::process::id()));
    raw_fs::write_file_atomic_in_dir(dir_fd.as_fd(), file_name, &temp_name, contents)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn replace_file_replaces_symlink_without_writing_target() {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().join(format!(
            "znn-fileio-{}-{}-{}",
            std::process::id(),
            crate::procfs::now_ms(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("dir");
        let outside = base.join("outside.txt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&outside, b"untouched").unwrap();
        symlink(&outside, dir.join("config.txt")).unwrap();

        replace_file(&dir.join("config.txt"), b"updated").unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"untouched");
        assert!(
            fs::symlink_metadata(dir.join("config.txt"))
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(fs::read(dir.join("config.txt")).unwrap(), b"updated");

        let sym_dir = base.join("sym_dir");
        symlink(&dir, &sym_dir).unwrap();
        assert!(replace_file(&sym_dir.join("config.txt"), b"blocked").is_err());
        assert_eq!(fs::read(dir.join("config.txt")).unwrap(), b"updated");

        let _ = fs::remove_dir_all(&base);
    }
}
