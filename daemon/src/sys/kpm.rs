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

#[cfg(target_pointer_width = "64")]
pub const MAGIC: u64 = 0x5A4E4E4B504D0001;
pub const MAX_PAYLOAD: usize = 4096;

#[cfg(target_pointer_width = "64")]
pub fn read_records(buffer: &mut [u8], since_seq: u64) -> io::Result<usize> {
    if buffer.is_empty() || buffer.len() > MAX_PAYLOAD {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    loop {
        // SAFETY: all 5 prctl arguments are passed as register-width `c_ulong`
        // values, and `buffer` stays valid and mutable for `buffer.len()` bytes.
        let result = unsafe {
            libc::syscall(
                libc::SYS_prctl,
                MAGIC as libc::c_ulong,
                buffer.as_mut_ptr() as libc::c_ulong,
                buffer.len() as libc::c_ulong,
                since_seq as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if result >= 0 {
            return Ok(result as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

#[cfg(not(target_pointer_width = "64"))]
pub fn read_records(buffer: &mut [u8], _since_seq: u64) -> io::Result<usize> {
    if buffer.is_empty() || buffer.len() > MAX_PAYLOAD {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Err(io::Error::from_raw_os_error(libc::ENOSYS))
}
