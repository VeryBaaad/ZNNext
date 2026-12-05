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
 * Copyright (C) 2026 Rouyashiki Developers
 */

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use nix::fcntl::{self, FcntlArg, FdFlag, OFlag};

#[cfg(target_os = "android")]
type WatchDescriptor = u32;
#[cfg(not(target_os = "android"))]
type WatchDescriptor = libc::c_int;

const DIR_MASK: u32 = libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_FROM
    | libc::IN_MOVED_TO
    | libc::IN_CLOSE_WRITE
    | libc::IN_ATTRIB
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF;
const CHILD_CREATE_MASK: u32 = libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_DELETE_SELF;

#[derive(Debug)]
pub struct Inotify {
    fd: OwnedFd,
    watches: HashMap<PathBuf, i32>,
    wd_filters: HashMap<i32, Vec<&'static [u8]>>,
}

impl Inotify {
    pub fn new() -> io::Result<Self> {
        let fd = init_fd()?;
        Ok(Self {
            fd,
            watches: HashMap::new(),
            wd_filters: HashMap::new(),
        })
    }

    pub fn descriptor(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    fn add_watch(
        &mut self,
        path: &Path,
        mask: u32,
        only_child: Option<Vec<&'static [u8]>>,
    ) -> io::Result<()> {
        let c_path = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: `self.fd` is an open inotify descriptor and `c_path` is NUL-terminated.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c_path.as_ptr(), mask) };
        if wd < 0 {
            return Err(io::Error::last_os_error());
        }
        if let Some(prev_wd) = self.watches.insert(path.to_path_buf(), wd)
            && prev_wd != wd
            && !self.watches.values().any(|&other| other == prev_wd)
        {
            self.wd_filters.remove(&prev_wd);
            // SAFETY: `self.fd` is an open inotify descriptor; `prev_wd` came from
            // `inotify_add_watch` and EINVAL for an already removed watch is harmless.
            unsafe {
                libc::inotify_rm_watch(self.fd.as_raw_fd(), prev_wd as WatchDescriptor);
            }
        }
        match only_child {
            Some(expected) => {
                self.wd_filters.insert(wd, expected);
            }
            None => {
                self.wd_filters.remove(&wd);
            }
        }
        Ok(())
    }

    pub fn sync_watches(
        &mut self,
        desired_dirs: &HashSet<PathBuf>,
        child_watches: &[(PathBuf, &'static [u8])],
    ) {
        let fd = self.fd.as_raw_fd();
        let removed: Vec<PathBuf> = self
            .watches
            .keys()
            .filter(|path| {
                !desired_dirs.contains(*path)
                    && !child_watches.iter().any(|(parent, _)| parent == *path)
            })
            .cloned()
            .collect();
        for path in removed {
            if let Some(wd) = self.watches.remove(&path)
                && !self.watches.values().any(|&other| other == wd)
            {
                self.wd_filters.remove(&wd);
                // SAFETY: `fd` is owned by `self` and `wd` came from `inotify_add_watch`.
                unsafe {
                    libc::inotify_rm_watch(fd, wd as WatchDescriptor);
                }
            }
        }
        for (parent, names) in grouped_child_watches(child_watches) {
            if !desired_dirs.contains(parent) {
                let _ = self.add_watch(parent, CHILD_CREATE_MASK, Some(names));
            }
        }
        for path in desired_dirs {
            let _ = self.add_watch(path, DIR_MASK, None);
        }
    }

    pub fn drain(&self) -> bool {
        let fd = self.fd.as_raw_fd();
        let mut buffer = [0u8; 4096];
        let mut changed = false;
        loop {
            // SAFETY: `fd` is owned by `self` and `buffer` is valid for writes.
            let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if read > 0 {
                if !changed {
                    changed = self.buffer_has_relevant_event(&buffer[..read as usize]);
                }
                continue;
            }
            if read == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        changed
    }

    fn buffer_has_relevant_event(&self, bytes: &[u8]) -> bool {
        let header_size = size_of::<libc::inotify_event>();
        let mut offset = 0usize;
        while let Some(end) = offset.checked_add(header_size) {
            if end > bytes.len() {
                break;
            }
            // SAFETY: `bytes[offset..end]` has exact size of `libc::inotify_event`;
            // `read_unaligned` handles arbitrary byte offsets safely.
            let event = unsafe {
                std::ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<libc::inotify_event>())
            };
            let Some(record_end) = end.checked_add(event.len as usize) else {
                break;
            };
            if record_end > bytes.len() {
                break;
            }
            let relevant_mask = event.mask & !libc::IN_IGNORED;
            if relevant_mask != 0 {
                if (relevant_mask & libc::IN_Q_OVERFLOW) != 0 {
                    return true;
                }
                if let Some(expected) = self.wd_filters.get(&event.wd) {
                    let raw_name = &bytes[end..record_end];
                    let actual = raw_name.split(|&b| b == 0).next().unwrap_or(&[]);
                    if expected.contains(&actual)
                        || (relevant_mask & (libc::IN_DELETE_SELF | libc::IN_UNMOUNT)) != 0
                    {
                        return true;
                    }
                } else {
                    return true;
                }
            }
            offset = record_end;
        }
        false
    }
}

fn grouped_child_watches<'a>(
    child_watches: &'a [(PathBuf, &'static [u8])],
) -> HashMap<&'a PathBuf, Vec<&'static [u8]>> {
    let mut grouped: HashMap<&'a PathBuf, Vec<&'static [u8]>> = HashMap::new();
    for (parent, name) in child_watches {
        grouped.entry(parent).or_default().push(*name);
    }
    grouped
}

fn init_fd() -> io::Result<OwnedFd> {
    // SAFETY: `inotify_init1` takes integer flags and returns a new file descriptor.
    let raw = unsafe {
        libc::syscall(
            libc::SYS_inotify_init1,
            libc::IN_NONBLOCK | libc::IN_CLOEXEC,
        )
    };
    if raw >= 0 {
        // SAFETY: syscall succeeded and returned a freshly owned descriptor.
        return Ok(unsafe { OwnedFd::from_raw_fd(raw as RawFd) });
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(libc::ENOSYS) {
        return Err(error);
    }
    // SAFETY: `inotify_init` takes no arguments and returns a new descriptor.
    let fallback = unsafe { libc::inotify_init() };
    if fallback < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `inotify_init` succeeded and returned a freshly owned descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(fallback) };
    let flags = fcntl::fcntl(&owned, FcntlArg::F_GETFD).map_err(io::Error::from)?;
    let mut fd_flags = FdFlag::from_bits_truncate(flags);
    fd_flags.insert(FdFlag::FD_CLOEXEC);
    fcntl::fcntl(&owned, FcntlArg::F_SETFD(fd_flags)).map_err(io::Error::from)?;
    let status = fcntl::fcntl(&owned, FcntlArg::F_GETFL).map_err(io::Error::from)?;
    let mut oflags = OFlag::from_bits_truncate(status);
    oflags.insert(OFlag::O_NONBLOCK);
    fcntl::fcntl(&owned, FcntlArg::F_SETFL(oflags)).map_err(io::Error::from)?;
    Ok(owned)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn notices_directory_changes_and_ignores_rm_watch_events() {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "znn-inotify-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut watcher = Inotify::new().unwrap();
        let mut desired = HashSet::new();
        desired.insert(dir.clone());
        watcher.sync_watches(&desired, &[]);
        assert!(!watcher.drain());

        fs::write(dir.join("disable"), b"").unwrap();
        assert!(watcher.drain());
        assert!(!watcher.drain());

        let child_watches = [(dir.clone(), b"modules_update".as_slice())];
        watcher.sync_watches(&HashSet::new(), &child_watches);
        assert!(!watcher.drain());
        fs::write(dir.join("magisk.db-journal"), b"").unwrap();
        assert!(!watcher.drain());
        fs::create_dir(dir.join("modules_update")).unwrap();
        assert!(watcher.drain());

        // Removing a watch produces IN_IGNORED which must not report a real fs change.
        watcher.sync_watches(&HashSet::new(), &[]);
        assert!(!watcher.drain());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_watch_descriptor_survives_dropping_one_alias() {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "znn-inotify-alias-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        let real = root.join("real");
        let link = root.join("link");
        fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let mut watcher = Inotify::new().unwrap();
        let mut desired = HashSet::new();
        desired.insert(real.clone());
        desired.insert(link.clone());
        watcher.sync_watches(&desired, &[]);
        assert_eq!(watcher.watches[&real], watcher.watches[&link]);
        assert!(!watcher.drain());

        desired.remove(&link);
        watcher.sync_watches(&desired, &[]);
        assert!(!watcher.drain());

        fs::write(real.join("disable"), b"").unwrap();
        assert!(watcher.drain());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn child_watch_reports_every_name_registered_for_one_parent() {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "znn-inotify-children-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut watcher = Inotify::new().unwrap();
        let child_watches = [
            (dir.clone(), b"alpha".as_slice()),
            (dir.clone(), b"beta".as_slice()),
        ];
        watcher.sync_watches(&HashSet::new(), &child_watches);
        assert!(!watcher.drain());

        fs::write(dir.join("unrelated"), b"").unwrap();
        assert!(!watcher.drain());
        fs::write(dir.join("alpha"), b"").unwrap();
        assert!(watcher.drain());
        fs::write(dir.join("beta"), b"").unwrap();
        assert!(watcher.drain());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replaced_directory_drops_the_stale_kernel_watch() {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "znn-inotify-replace-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        let watched = root.join("a");
        let moved = root.join("b");
        fs::create_dir_all(&watched).unwrap();

        let mut watcher = Inotify::new().unwrap();
        let mut desired = HashSet::new();
        desired.insert(watched.clone());
        watcher.sync_watches(&desired, &[]);

        fs::rename(&watched, &moved).unwrap();
        fs::create_dir_all(&watched).unwrap();
        watcher.sync_watches(&desired, &[]);
        watcher.drain();

        fs::write(moved.join("stale"), b"").unwrap();
        assert!(!watcher.drain());
        fs::write(watched.join("fresh"), b"").unwrap();
        assert!(watcher.drain());

        let _ = fs::remove_dir_all(&root);
    }
}
