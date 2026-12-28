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

#![allow(unsafe_code)]

pub mod deny;
pub mod dlfcn;
pub mod fanotify;
pub mod fs;
pub mod inotify;
pub mod ksu;
pub mod log;
pub mod memfd;
pub mod mount;
pub mod netlink;
pub mod page;
pub mod poll;
pub mod process;
pub mod prop;
pub mod ptrace;
pub mod signal;
pub mod socket;
pub mod wait;
pub mod wakeup;

pub use process::Pid;
