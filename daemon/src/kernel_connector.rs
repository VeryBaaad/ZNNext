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

use std::fmt;
use std::io;
use std::os::fd::RawFd;

use crate::kernel::{EventKind, KernelEvent};
use crate::log::logw;
use crate::sys::netlink::{Connector, ProcEvent};

pub struct ConnectorTracker {
    connector: Connector,
    pending: Vec<ProcEvent>,
    reported_error: bool,
    lost_pending: bool,
}

impl fmt::Debug for ConnectorTracker {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConnectorTracker")
    }
}

impl ConnectorTracker {
    pub fn start() -> io::Result<Self> {
        Ok(Self {
            connector: Connector::open()?,
            pending: Vec::new(),
            reported_error: false,
            lost_pending: false,
        })
    }

    pub fn descriptor(&self) -> RawFd {
        self.connector.descriptor()
    }

    pub fn take_lost(&mut self) -> bool {
        std::mem::take(&mut self.lost_pending)
    }

    pub fn drain(&mut self, events: &mut Vec<KernelEvent>) {
        self.pending.clear();
        match self.connector.drain(&mut self.pending) {
            Ok(overflowed) => {
                self.lost_pending |= overflowed;
            }
            Err(error) => {
                if !self.reported_error {
                    self.reported_error = true;
                    logw!("kernel tracking: proc connector subscription failed: {error}");
                }
            }
        }

        for event in &self.pending {
            let (kind, pid, ppid) = match *event {
                ProcEvent::Fork { parent, child } => (EventKind::Fork, child, parent),
                ProcEvent::Exec { pid } => (EventKind::Exec, pid, 0),
                ProcEvent::Exit { pid } => (EventKind::Exit, pid, 0),
            };
            events.push(KernelEvent {
                kind,
                pid,
                uid: 0,
                ppid,
                comm: [0; 16],
                filename: None,
                pre_exec: false,
            });
        }
    }
}
