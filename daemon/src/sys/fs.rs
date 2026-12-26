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

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use nix::errno::Errno;
use nix::unistd::{AccessFlags, access as nix_access, write as nix_write};
use xattr::FileExt;

pub const F_OK: i32 = AccessFlags::empty().bits();
pub const R_OK: i32 = AccessFlags::R_OK.bits();
pub const X_OK: i32 = AccessFlags::X_OK.bits();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Other,
}

pub fn access(path: impl AsRef<Path>, mode: i32) -> bool {
    nix_access(path.as_ref(), AccessFlags::from_bits_truncate(mode)).is_ok()
}

pub fn fgetxattr(file: &File, name: &str) -> io::Result<Vec<u8>> {
    file.get_xattr(name)?
        .ok_or_else(|| io::Error::from(Errno::ENODATA))
}

/// Write a whole buffer to a descriptor that the caller keeps owning.
pub fn write_all(fd: RawFd, mut buffer: &[u8]) -> io::Result<()> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: `fd >= 0` and the descriptor stays open for the whole call and is
    // never dropped through this borrow.
    let descriptor = unsafe { BorrowedFd::borrow_raw(fd) };
    while !buffer.is_empty() {
        match nix_write(descriptor, buffer) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(written) => buffer = &buffer[written..],
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(io::Error::from(error)),
        }
    }
    Ok(())
}

/// Close a raw descriptor, ignoring the result: once the descriptor is gone a
/// `close(2)` failure cannot be retried meaningfully.
pub fn close(fd: RawFd) {
    if fd < 0 {
        return;
    }
    // SAFETY: `fd >= 0` and the caller hands over its only reference to `fd`,
    // so taking ownership performs exactly one `close(2)` when the value drops.
    drop(unsafe { OwnedFd::from_raw_fd(fd) });
}

/// Wrap a freshly created raw descriptor (such as from `memfd_create`) in a `File`.
pub fn file_from_owned(fd: RawFd) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: `fd >= 0` and caller transfers sole ownership of the fresh descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub fn lseek_start(fd: RawFd) -> io::Result<()> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    let offset = unsafe { libc::lseek(fd, 0, libc::SEEK_SET) };
    if offset < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn set_nonblocking(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let updated = if nonblocking {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    if unsafe { libc::fcntl(fd, libc::F_SETFL, updated) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn c_component(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid path component",
        ));
    }
    CString::new(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component contains NUL byte",
        )
    })
}

fn c_path(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))
}

pub fn open_dir_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let path = c_path(path)?;
    loop {
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            // SAFETY: `open` succeeded and returned a freshly owned descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

pub fn openat_dir_nofollow(dir_fd: BorrowedFd<'_>, name: &OsStr) -> io::Result<OwnedFd> {
    let name = c_component(name)?;
    loop {
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            // SAFETY: `openat` succeeded and returned a freshly owned descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

pub fn open_file_nofollow_nonblock(dir_fd: BorrowedFd<'_>, name: &OsStr) -> io::Result<File> {
    let name = c_component(name)?;
    let fd = loop {
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            break fd;
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    };
    // SAFETY: `openat` succeeded and returned a freshly owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    Ok(file)
}

pub fn open_path_nofollow_components(
    root_fd: BorrowedFd<'_>,
    relative_path: &str,
) -> io::Result<File> {
    let mut parts = relative_path.split('/').peekable();
    let mut current: Option<OwnedFd> = None;
    while let Some(part) = parts.next() {
        let dir = current.as_ref().map_or(root_fd, AsFd::as_fd);
        if parts.peek().is_none() {
            return open_file_nofollow_nonblock(dir, OsStr::new(part));
        }
        current = Some(openat_dir_nofollow(dir, OsStr::new(part))?);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "empty relative path",
    ))
}

pub fn stat_at_nofollow(dir_fd: BorrowedFd<'_>, name: &OsStr) -> io::Result<EntryKind> {
    let name = c_component(name)?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc >= 0 {
            break;
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
    let file_type = (stat.st_mode as libc::mode_t) & libc::S_IFMT;
    if file_type == libc::S_IFDIR {
        Ok(EntryKind::Dir)
    } else if file_type == libc::S_IFREG {
        Ok(EntryKind::File)
    } else {
        Ok(EntryKind::Other)
    }
}

pub fn unlink_at(dir_fd: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
    let name = c_component(name)?;
    loop {
        let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), name.as_ptr(), 0) };
        if rc >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

pub fn read_dir_names(dir_fd: BorrowedFd<'_>) -> io::Result<Vec<OsString>> {
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            unsafe {
                libc::rewinddir(self.0);
                libc::closedir(self.0);
            }
        }
    }

    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let raw_dir = unsafe { libc::fdopendir(dup_fd) };
    if raw_dir.is_null() {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(dup_fd);
        }
        return Err(error);
    }
    let guard = DirGuard(raw_dir);
    unsafe {
        libc::rewinddir(guard.0);
    }
    let mut names = Vec::new();
    loop {
        Errno::clear();
        let entry = unsafe { libc::readdir(guard.0) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error().unwrap_or(0) != 0 {
                return Err(error);
            }
            break;
        }
        let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(OsStr::from_bytes(bytes).to_os_string());
    }
    Ok(names)
}

fn existing_regular_mode(dir_fd: BorrowedFd<'_>, target: &CStr) -> Option<libc::mode_t> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe {
            libc::fstatat(
                dir_fd.as_raw_fd(),
                target.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc >= 0 {
            let mode = stat.st_mode as libc::mode_t;
            return ((mode & libc::S_IFMT) == libc::S_IFREG).then_some(mode & 0o7777);
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return None;
        }
    }
}

pub fn write_file_atomic_in_dir(
    dir_fd: BorrowedFd<'_>,
    target_name: &OsStr,
    temp_name: &OsStr,
    bytes: &[u8],
) -> io::Result<()> {
    let target = c_component(target_name)?;
    let temp = c_component(temp_name)?;
    let target_mode = existing_regular_mode(dir_fd, &target);
    let create_mode = target_mode.map_or(0o644 as libc::c_uint, |m| (m & 0o777) as libc::c_uint);
    let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), temp.as_ptr(), 0) };
    let fd = loop {
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                temp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                create_mode,
            )
        };
        if fd >= 0 {
            break fd;
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    };
    if let Some(mode) = target_mode {
        let _ = unsafe { libc::fchmod(fd, mode) };
    }
    // SAFETY: `openat` succeeded and returned a freshly owned descriptor.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = write_result {
        let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), temp.as_ptr(), 0) };
        return Err(error);
    }
    loop {
        let renamed = unsafe {
            libc::renameat(
                dir_fd.as_raw_fd(),
                temp.as_ptr(),
                dir_fd.as_raw_fd(),
                target.as_ptr(),
            )
        };
        if renamed >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        let _ = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), temp.as_ptr(), 0) };
        return Err(error);
    }
}

fn is_liblog_fd(fd: RawFd) -> bool {
    let mut storage: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    let rc = unsafe {
        libc::getpeername(
            fd,
            std::ptr::addr_of_mut!(storage).cast::<libc::sockaddr>(),
            &mut len,
        )
    };
    if rc == 0 && i32::from(storage.sun_family) == libc::AF_UNIX {
        let path_offset = std::mem::offset_of!(libc::sockaddr_un, sun_path);
        let total = len as usize;
        if total > path_offset {
            let raw_len = (total - path_offset).min(storage.sun_path.len());
            // SAFETY: `raw_len <= storage.sun_path.len()` and `storage` is initialized.
            let bytes = unsafe {
                std::slice::from_raw_parts(storage.sun_path.as_ptr().cast::<u8>(), raw_len)
            };
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            if bytes[..end].starts_with(b"/dev/socket/logd") {
                return true;
            }
        }
    }
    if let Ok(target) = std::fs::read_link(format!("/proc/self/fd/{fd}")) {
        let bytes = target.as_os_str().as_encoded_bytes();
        if bytes.starts_with(b"/dev/log/")
            || bytes == b"/dev/pmsg0"
            || bytes.starts_with(b"/dev/pmsg0 ")
        {
            return true;
        }
    }
    false
}

/// Close all inherited file descriptors `>= min_fd` except an optional preserved
/// descriptor, while keeping liblog's cached logd/dev-log descriptor open to
/// avoid fdsan aborts or corrupting newly opened child IPC sockets.
pub fn close_fds_from_except(min_fd: RawFd, keep_fd: Option<RawFd>) {
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return;
    };
    let mut fds = Vec::new();
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && let Ok(fd) = name.parse::<RawFd>()
            && fd >= min_fd
        {
            fds.push(fd);
        }
    }
    for fd in fds {
        if keep_fd == Some(fd) || is_liblog_fd(fd) {
            continue;
        }
        // SAFETY: after dropping `entries`, every remaining valid fd in `fds`
        // is an inherited non-liblog descriptor owned by this process; EBADF
        // on the already-closed directory fd is harmless.
        let _ = unsafe { libc::close(fd) };
    }
}

pub fn close_fds_from(min_fd: RawFd) {
    close_fds_from_except(min_fd, None);
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn negative_fds_are_rejected_safely() {
        let err = write_all(-1, b"abc").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
        let err = lseek_start(-1).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
        let err = set_nonblocking(-1, true).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
        close(-1);
    }

    #[test]
    fn read_dir_names_rewinds_and_atomic_write_preserves_mode() {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "znn-sys-fs-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("config");
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();

        let dir_fd = open_dir_nofollow(&dir).unwrap();
        let mut first = read_dir_names(dir_fd.as_fd()).unwrap();
        let mut second = read_dir_names(dir_fd.as_fd()).unwrap();
        first.sort();
        second.sort();
        assert_eq!(first, vec![OsString::from("config")]);
        assert_eq!(second, first);

        write_file_atomic_in_dir(
            dir_fd.as_fd(),
            OsStr::new("config"),
            OsStr::new(".config.tmp"),
            b"new",
        )
        .unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
