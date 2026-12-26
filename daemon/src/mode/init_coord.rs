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

pub(crate) const INIT_COORD_POLL_MS: u64 = 25;
const BOOT_GRACE_MS: u64 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InitProbe {
    pub now_ms: u64,
    pub boot_completed: bool,
    pub has_init_holder: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitDecision {
    Wait,
    SeizeInit,
    GiveUpPermanentHolder,
}

#[derive(Debug, Clone)]
pub struct InitCoord {
    started_ms: u64,
    last_poll_ms: u64,
    for_forced_ptrace: bool,
}

impl InitCoord {
    pub(crate) fn new(now_ms: u64, for_forced_ptrace: bool) -> Self {
        Self {
            started_ms: now_ms,
            last_poll_ms: now_ms,
            for_forced_ptrace,
        }
    }

    pub(crate) fn for_forced_ptrace(&self) -> bool {
        self.for_forced_ptrace
    }

    pub(crate) fn set_for_forced_ptrace(&mut self, for_forced_ptrace: bool) {
        self.for_forced_ptrace = for_forced_ptrace;
    }

    pub(crate) fn next_deadline_ms(&self) -> u64 {
        self.last_poll_ms.saturating_add(INIT_COORD_POLL_MS)
    }

    pub(crate) fn is_due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_deadline_ms()
    }

    pub(crate) fn step(&mut self, probe: InitProbe) -> InitDecision {
        self.last_poll_ms = probe.now_ms;
        if probe.has_init_holder {
            return InitDecision::GiveUpPermanentHolder;
        }
        if probe.boot_completed || probe.now_ms.saturating_sub(self.started_ms) >= BOOT_GRACE_MS {
            return InitDecision::SeizeInit;
        }
        InitDecision::Wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_grace_seizes_when_nobody_traces_init_and_yields_immediately_when_traced() {
        let mut free_coord = InitCoord::new(100, false);
        assert_eq!(
            free_coord.step(InitProbe {
                now_ms: 599,
                boot_completed: false,
                has_init_holder: false,
            }),
            InitDecision::Wait
        );
        assert_eq!(
            free_coord.step(InitProbe {
                now_ms: 600,
                boot_completed: false,
                has_init_holder: false,
            }),
            InitDecision::SeizeInit
        );

        let mut booted_coord = InitCoord::new(100, false);
        assert_eq!(
            booted_coord.step(InitProbe {
                now_ms: 150,
                boot_completed: true,
                has_init_holder: false,
            }),
            InitDecision::SeizeInit
        );

        let mut raced_coord = InitCoord::new(100, false);
        assert_eq!(
            raced_coord.step(InitProbe {
                now_ms: 200,
                boot_completed: false,
                has_init_holder: true,
            }),
            InitDecision::GiveUpPermanentHolder
        );
    }
}
