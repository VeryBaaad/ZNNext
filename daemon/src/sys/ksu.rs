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

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::OnceLock;

const KSU_INSTALL_MAGIC1: u32 = 0xDEADBEEF;
const KSU_INSTALL_MAGIC2: u32 = 0xCAFEBABE;
const KSU_IOCTL_UID_SHOULD_UMOUNT: u32 = 0xC0004B09;
const KSU_IOCTL_GET_ALLOW_LIST: u32 = 0xC0004B06;
const KSU_IOCTL_NEW_GET_ALLOW_LIST: u32 = 0xC0044B06;
const ALLOWLIST_CAPACITY: usize = 512;

#[repr(C)]
struct UidShouldUmount {
    uid: u32,
    should_umount: u8,
}

fn open_driver() -> Option<OwnedFd> {
    let mut fd: RawFd = -1;
    unsafe {
        libc::syscall(
            libc::SYS_reboot,
            KSU_INSTALL_MAGIC1 as libc::c_ulong,
            KSU_INSTALL_MAGIC2 as libc::c_ulong,
            0 as libc::c_ulong,
            (&raw mut fd) as libc::c_ulong,
        );
    }
    if fd < 0 {
        return None;
    }
    unsafe {
        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        Some(OwnedFd::from_raw_fd(fd))
    }
}

fn driver() -> Option<&'static OwnedFd> {
    static DRIVER: OnceLock<Option<OwnedFd>> = OnceLock::new();
    DRIVER.get_or_init(open_driver).as_ref()
}

pub fn uid_should_umount(uid: u32) -> bool {
    let Some(fd) = driver() else {
        return false;
    };
    let mut command = UidShouldUmount {
        uid,
        should_umount: 0,
    };
    let result = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            KSU_IOCTL_UID_SHOULD_UMOUNT as _,
            &mut command,
        )
    };
    result == 0 && command.should_umount != 0
}

#[repr(C)]
struct LegacyAllowList {
    uids: [u32; 128],
    count: u32,
    allow: u8,
}

fn parse_allow_list(buffer: &[u32]) -> Vec<u32> {
    buffer.iter().copied().filter(|uid| *uid != 0).collect()
}

pub fn allowed_uids() -> Vec<u32> {
    let Some(fd) = driver() else {
        return Vec::new();
    };
    let mut header = [0u8; 4];
    let capacity = u16::try_from(ALLOWLIST_CAPACITY).unwrap_or(u16::MAX);
    unsafe {
        std::ptr::write_unaligned(header.as_mut_ptr().cast::<u16>(), capacity);
    }
    let mut request = Vec::with_capacity(4 + ALLOWLIST_CAPACITY * 4);
    request.extend_from_slice(&header);
    request.resize(4 + ALLOWLIST_CAPACITY * 4, 0);
    let result = unsafe {
        libc::ioctl(
            fd.as_raw_fd(),
            KSU_IOCTL_NEW_GET_ALLOW_LIST as _,
            request.as_mut_ptr(),
        )
    };
    if result == 0 {
        let count = unsafe { std::ptr::read_unaligned(request.as_ptr().cast::<u16>()) } as usize;
        let total =
            unsafe { std::ptr::read_unaligned(request.as_ptr().add(2).cast::<u16>()) } as usize;
        let length = count.min(total).min(ALLOWLIST_CAPACITY);
        let start = 4;
        let mut uids = Vec::with_capacity(length);
        for index in 0..length {
            let offset = start + index * 4;
            if offset + 4 > request.len() {
                break;
            }
            let uid =
                unsafe { std::ptr::read_unaligned(request.as_ptr().add(offset).cast::<u32>()) };
            uids.push(uid);
        }
        return parse_allow_list(&uids);
    }

    let mut legacy = LegacyAllowList {
        uids: [0; 128],
        count: 0,
        allow: 1,
    };
    let result = unsafe { libc::ioctl(fd.as_raw_fd(), KSU_IOCTL_GET_ALLOW_LIST as _, &mut legacy) };
    if result != 0 {
        return Vec::new();
    }
    let length = (legacy.count as usize).min(legacy.uids.len());
    parse_allow_list(&legacy.uids[..length])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_list_drops_unset_entries() {
        assert_eq!(parse_allow_list(&[0, 2000, 0, 10233]), vec![2000, 10233]);
    }
}
