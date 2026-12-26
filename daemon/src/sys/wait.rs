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

use super::process::Pid;

pub const WNOHANG: i32 = libc::WNOHANG;
pub const ECHILD: i32 = libc::ECHILD;
pub const WALL: i32 = libc::__WALL;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status(libc::c_int);

impl Status {
    #[cfg(test)]
    pub(crate) const fn from_raw(raw: libc::c_int) -> Self {
        Self(raw)
    }

    pub fn is_exited(self) -> bool {
        libc::WIFEXITED(self.0)
    }

    pub fn is_signaled(self) -> bool {
        libc::WIFSIGNALED(self.0)
    }

    pub fn is_stopped(self) -> bool {
        libc::WIFSTOPPED(self.0)
    }

    pub fn stop_signal(self) -> i32 {
        if !self.is_stopped() {
            return 0;
        }
        let signal = libc::WSTOPSIG(self.0);
        if signal == (libc::SIGTRAP | 0x80) {
            libc::SIGTRAP
        } else {
            signal
        }
    }

    pub fn trap_event(self) -> i32 {
        if !self.is_stopped() {
            return 0;
        }
        (self.0 >> 16) & 0xffff
    }
}

pub fn waitpid(pid: Pid, options: i32) -> io::Result<Option<(Pid, Status)>> {
    let mut raw_status: libc::c_int = 0;
    let result = unsafe { libc::waitpid(pid, &mut raw_status, options) };
    if result == 0 {
        Ok(None)
    } else if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(Some((result, Status(raw_status))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_realtime_stop_signals() {
        for sig in 32..=64 {
            let status = Status::from_raw((sig << 8) | 0x7f);
            assert!(status.is_stopped());
            assert!(!status.is_exited());
            assert!(!status.is_signaled());
            assert_eq!(status.stop_signal(), sig);
            assert_eq!(status.trap_event(), 0);
        }
    }

    #[test]
    fn decodes_ptrace_events_and_syscall_traps() {
        let fork_event = (libc::PTRACE_EVENT_FORK << 16) | (libc::SIGTRAP << 8) | 0x7f;
        let status = Status::from_raw(fork_event);
        assert!(status.is_stopped());
        assert_eq!(status.stop_signal(), libc::SIGTRAP);
        assert_eq!(status.trap_event(), libc::PTRACE_EVENT_FORK);

        let syscall_trap = ((libc::SIGTRAP | 0x80) << 8) | 0x7f;
        let status = Status::from_raw(syscall_trap);
        assert!(status.is_stopped());
        assert_eq!(status.stop_signal(), libc::SIGTRAP);
        assert_eq!(status.trap_event(), 0);

        let exited = Status::from_raw(0);
        assert!(exited.is_exited());
        assert!(!exited.is_stopped());
        assert_eq!(exited.stop_signal(), 0);
        assert_eq!(exited.trap_event(), 0);

        let signaled = Status::from_raw(libc::SIGKILL);
        assert!(signaled.is_signaled());
        assert!(!signaled.is_stopped());
        assert_eq!(signaled.stop_signal(), 0);
        assert_eq!(signaled.trap_event(), 0);
    }
}
