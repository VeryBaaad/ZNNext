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

use std::ffi::c_int;
#[cfg(target_os = "android")]
use std::ffi::{CString, c_char};

pub const INFO: c_int = 4; // info
pub const WARN: c_int = 5; // warn
pub const ERROR: c_int = 6; // error

#[cfg(target_os = "android")]
const TAG: &std::ffi::CStr = c"znndaemon";
#[cfg(target_os = "android")]
const FORMAT: &std::ffi::CStr = c"%s";

#[cfg(target_os = "android")]
// SAFETY: export the __android_log_print
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_print(prio: c_int, tag: *const c_char, fmt: *const c_char, ...) -> c_int;
}

#[cfg(target_os = "android")]
pub fn print(prio: c_int, message: &str) {
    let Ok(message) = CString::new(message.replace('\0', " ")) else {
        return;
    };
    unsafe {
        __android_log_print(prio, TAG.as_ptr(), FORMAT.as_ptr(), message.as_ptr());
    }
}

#[cfg(not(target_os = "android"))]
pub fn print(_prio: c_int, _message: &str) {}
