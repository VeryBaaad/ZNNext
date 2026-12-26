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

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{IntoRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicU64, Ordering};

use nix::sys::memfd::{MFdFlags, memfd_create as nix_memfd_create};

pub const MFD_CLOEXEC: i32 = MFdFlags::MFD_CLOEXEC.bits() as i32;

static FALLBACK_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub fn memfd_create(name: &str, flags: i32) -> io::Result<RawFd> {
    let flags = MFdFlags::from_bits_truncate(flags as libc::c_uint);
    match nix_memfd_create(name, flags) {
        Ok(fd) => Ok(fd.into_raw_fd()),
        Err(error) => {
            let error = io::Error::from(error);
            if !is_unsupported(&error) {
                return Err(error);
            }
            create_unlinked_file(name, flags.contains(MFdFlags::MFD_CLOEXEC))
        }
    }
}

fn is_unsupported(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        code == libc::ENOSYS
            || code == libc::EINVAL
            || code == libc::EOPNOTSUPP
            || code == libc::ENOTSUP
    })
}

fn create_unlinked_file(name: &str, cloexec: bool) -> io::Result<RawFd> {
    let component = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.') {
                character
            } else {
                '_'
            }
        })
        .collect::<String>();
    let component = if component.is_empty() {
        "znn".to_owned()
    } else {
        component
    };
    let sequence = FALLBACK_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut last_error = None;
    for directory in ["/data/local/tmp", "/tmp"] {
        let path = std::path::Path::new(directory).join(format!(
            ".{component}.{}.{}",
            std::process::id(),
            sequence
        ));
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true).mode(0o600);
        if cloexec {
            options.custom_flags(libc::O_CLOEXEC);
        }
        match options.open(&path) {
            Ok(file) => {
                if let Err(error) = std::fs::remove_file(path) {
                    drop(file);
                    return Err(error);
                }
                return Ok(file.into_raw_fd());
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::from(io::ErrorKind::NotFound)))
}
