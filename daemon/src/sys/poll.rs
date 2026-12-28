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

use std::io;
use std::os::fd::{BorrowedFd, RawFd};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

pub struct Poller {
    fds: Vec<libc::pollfd>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEvent {
    MountChanged,
    TargetExited,
    Timeout,
}

pub fn watch_mount_and_target(
    mountinfo_fd: RawFd,
    target_fd: Option<RawFd>,
    timeout_ms: i32,
) -> io::Result<WatchEvent> {
    let mut fds = [
        libc::pollfd {
            fd: mountinfo_fd,
            events: libc::POLLPRI,
            revents: 0,
        },
        libc::pollfd {
            fd: target_fd.unwrap_or(-1),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if rc == 0 {
            return Ok(WatchEvent::Timeout);
        }
        if fds[1].revents != 0 {
            return Ok(WatchEvent::TargetExited);
        }
        if fds[0].revents != 0 {
            return Ok(WatchEvent::MountChanged);
        }
        return Ok(WatchEvent::Timeout);
    }
}

impl Default for Poller {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Poller {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Poller")
            .field("len", &self.fds.len())
            .finish()
    }
}

impl Poller {
    pub fn new() -> Self {
        Self {
            fds: Vec::with_capacity(16),
        }
    }

    pub fn clear(&mut self) {
        self.fds.clear();
    }

    pub fn add_readable(&mut self, fd: RawFd) {
        self.add(fd, libc::POLLIN);
    }

    pub fn add_writable(&mut self, fd: RawFd) {
        self.add(fd, libc::POLLOUT);
    }

    fn add(&mut self, fd: RawFd, events: libc::c_short) {
        if fd < 0 {
            return;
        }
        if let Some(entry) = self.fds.iter_mut().find(|entry| entry.fd == fd) {
            entry.events |= events;
            return;
        }
        self.fds.push(libc::pollfd {
            fd,
            events,
            revents: 0,
        });
    }

    pub fn wait(&mut self, timeout_ms: Option<u64>) -> io::Result<usize> {
        let timeout: libc::c_int = match timeout_ms {
            None => -1,
            Some(ms) => ms.min(i32::MAX as u64) as libc::c_int,
        };
        let ptr = if self.fds.is_empty() {
            std::ptr::null_mut()
        } else {
            self.fds.as_mut_ptr()
        };
        // SAFETY: `ptr` is either null with `nfds == 0` or points to `self.fds.len()` valid entries.
        let rc = unsafe { libc::poll(ptr, self.fds.len() as libc::nfds_t, timeout) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            for entry in &mut self.fds {
                entry.revents = 0;
            }
            return Err(error);
        }
        Ok(rc as usize)
    }

    pub fn is_ready(&self, fd: RawFd) -> bool {
        if fd < 0 {
            return false;
        }
        self.fds
            .iter()
            .any(|entry| entry.fd == fd && entry.revents != 0)
    }
}

pub fn poll_readable(descriptors: &[RawFd], timeout_ms: i32) -> io::Result<Vec<RawFd>> {
    let valid: Vec<RawFd> = descriptors.iter().copied().filter(|&fd| fd >= 0).collect();
    if valid.is_empty() {
        return Ok(Vec::new());
    }

    let mut poll_descriptors: Vec<PollFd> = valid
        .iter()
        .map(|&descriptor| {
            // SAFETY: `descriptor >= 0` and the caller keeps every descriptor open for the whole call.
            PollFd::new(
                unsafe { BorrowedFd::borrow_raw(descriptor) },
                PollFlags::POLLIN,
            )
        })
        .collect();

    let timeout = PollTimeout::try_from(timeout_ms).unwrap_or(PollTimeout::ZERO);
    poll(&mut poll_descriptors, timeout).map_err(io::Error::from)?;

    Ok(poll_descriptors
        .iter()
        .enumerate()
        .filter(|(_, descriptor)| {
            descriptor
                .revents()
                .is_some_and(|events| !events.is_empty())
        })
        .map(|(index, _)| valid[index])
        .collect())
}

pub fn poll_writable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    if fd < 0 {
        return Ok(false);
    }
    // SAFETY: `fd >= 0` and the caller keeps the descriptor open for the whole call.
    let mut poll_descriptors = [PollFd::new(
        unsafe { BorrowedFd::borrow_raw(fd) },
        PollFlags::POLLOUT,
    )];
    let timeout = PollTimeout::try_from(timeout_ms).unwrap_or(PollTimeout::ZERO);
    poll(&mut poll_descriptors, timeout).map_err(io::Error::from)?;
    Ok(poll_descriptors[0]
        .revents()
        .is_some_and(|events| !events.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_negative_descriptors() {
        assert_eq!(poll_readable(&[-1, -42], 0).unwrap(), Vec::<RawFd>::new());
        assert!(!poll_writable(-1, 0).unwrap());
    }

    #[test]
    fn mount_watch_times_out_without_descriptors() {
        assert_eq!(
            watch_mount_and_target(-1, None, 1).unwrap(),
            WatchEvent::Timeout
        );
    }
}
