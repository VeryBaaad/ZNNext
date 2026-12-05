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

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use super::{process, signal};

#[derive(Debug)]
pub struct Wakeup {
    reader: OwnedFd,
    writer: OwnedFd,
}

impl Wakeup {
    pub fn new() -> io::Result<Self> {
        let (reader, writer) = process::create_pipe_cloexec_nonblock()?;
        signal::set_wake_fd(writer.as_raw_fd());
        Ok(Self { reader, writer })
    }

    pub fn descriptor(&self) -> RawFd {
        self.reader.as_raw_fd()
    }

    pub fn drain(&self) {
        let fd = self.reader.as_raw_fd();
        let mut buffer = [0u8; 64];
        loop {
            // SAFETY: `fd` is owned by `self.reader` and `buffer` is valid for writes.
            let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if read > 0 {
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
    }
}

impl Drop for Wakeup {
    fn drop(&mut self) {
        signal::clear_wake_fd_if(self.writer.as_raw_fd());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::poll::Poller;

    #[test]
    fn wakes_poller_and_drains() {
        let first = Wakeup::new().unwrap();
        let wakeup = Wakeup::new().unwrap();
        drop(first);
        let mut poller = Poller::new();
        poller.add_readable(wakeup.descriptor());
        assert_eq!(poller.wait(Some(0)).unwrap(), 0);

        signal::wake();
        poller.clear();
        poller.add_readable(wakeup.descriptor());
        assert_eq!(poller.wait(Some(100)).unwrap(), 1);
        assert!(poller.is_ready(wakeup.descriptor()));

        wakeup.drain();
        poller.clear();
        poller.add_readable(wakeup.descriptor());
        assert_eq!(poller.wait(Some(0)).unwrap(), 0);
    }
}
