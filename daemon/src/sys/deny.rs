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

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering, fence};

pub const PATH: &str = "/data/adb/zygisknextsu/.znn_settings";
pub const MAGIC: u32 = 0x5A4E4459;
pub const SIZE: usize = 4096;
pub const POLICY_DISABLED: u32 = 0;
pub const POLICY_ENFORCED: u32 = 1;
pub const POLICY_UMOUNT_ONLY: u32 = 2;
pub const BITMAP_OFFSET: usize = 16;
pub const BITMAP_BYTES: usize = 1250;
pub const GRANTED_COUNT_OFFSET: usize = 1268;
pub const GRANTED_UIDS_OFFSET: usize = 1272;
pub const GRANTED_MAX: usize = 512;

const VERSION_OFFSET: usize = 4;
const POLICY_OFFSET: usize = 8;

pub struct SharedDeny {
    file: File,
    reader: File,
    mapping: NonNull<u8>,
}

// The mapping is owned by this value and only one daemon instance owns it.
unsafe impl Send for SharedDeny {}

impl SharedDeny {
    pub fn open_or_create() -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(PATH)?;
        let length = file.metadata()?.len();
        if length < SIZE as u64 {
            file.set_len(SIZE as u64)?;
        }
        let reader = OpenOptions::new().read(true).open(PATH)?;
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let mapping = NonNull::new(address.cast::<u8>())
            .ok_or_else(|| io::Error::other("deny state mapping is null"))?;
        let mut state = Self {
            file,
            reader,
            mapping,
        };
        if state.magic() != MAGIC {
            state.initialize();
        }
        Ok(state)
    }

    fn magic(&self) -> u32 {
        unsafe { (self.mapping.as_ptr() as *const u32).read_volatile() }
    }

    fn initialize(&mut self) {
        unsafe {
            std::ptr::write_bytes(self.mapping.as_ptr(), 0, SIZE);
            (self.mapping.as_ptr() as *mut u32).write_volatile(MAGIC);
        }
    }

    pub fn publish(&mut self, policy: u32, bitmap: &[u8], granted_uids: &[u32]) -> io::Result<()> {
        if bitmap.len() < BITMAP_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "deny bitmap is too small",
            ));
        }
        let base = self.mapping.as_ptr();
        let granted_count = granted_uids.len().min(GRANTED_MAX);
        unsafe {
            let version = &*(base.add(VERSION_OFFSET) as *const AtomicU32);
            let policy_slot = &*(base.add(POLICY_OFFSET) as *const AtomicU32);
            let granted_count_slot = &*(base.add(GRANTED_COUNT_OFFSET) as *const AtomicU32);
            let current = version.load(Ordering::Relaxed);
            let odd = if current.is_multiple_of(2) {
                current.wrapping_add(1)
            } else {
                current.wrapping_add(2)
            };
            version.store(odd, Ordering::Relaxed);
            fence(Ordering::SeqCst);
            policy_slot.store(policy, Ordering::Relaxed);
            std::ptr::copy_nonoverlapping(bitmap.as_ptr(), base.add(BITMAP_OFFSET), BITMAP_BYTES);
            granted_count_slot.store(granted_count as u32, Ordering::Relaxed);
            std::ptr::copy_nonoverlapping(
                granted_uids.as_ptr(),
                base.add(GRANTED_UIDS_OFFSET).cast::<u32>(),
                granted_count,
            );
            fence(Ordering::SeqCst);
            version.store(odd.wrapping_add(1), Ordering::Release);
        }
        let _ = &self.file;
        Ok(())
    }

    pub fn readonly_fd(&self) -> i32 {
        self.reader.as_raw_fd()
    }
}

impl Drop for SharedDeny {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.mapping.as_ptr().cast(), SIZE);
        }
    }
}
