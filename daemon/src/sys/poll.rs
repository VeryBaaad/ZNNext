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

use std::io;
use std::os::fd::{BorrowedFd, RawFd};

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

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
}
