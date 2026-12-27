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

#[cfg(target_os = "android")]
use std::ffi::c_char;
use std::ffi::{CStr, CString, c_int, c_void};
use std::marker::PhantomData;
use std::os::fd::RawFd;

#[cfg(target_os = "android")]
const ANDROID_DLEXT_USE_LIBRARY_FD: u64 = 0x10;
#[cfg(target_os = "android")]
const ANDROID_DLEXT_FORCE_LOAD: u64 = 0x40;
const COMPANION_API_MIN: c_int = 3;
const COMPANION_API_MAX: c_int = 4;

#[cfg(target_os = "android")]
#[repr(C)]
struct AndroidDlextinfo {
    flags: u64,
    reserved_addr: *mut c_void,
    reserved_size: usize,
    relro_fd: c_int,
    library_fd: c_int,
    library_fd_offset: i64,
    library_namespace: *mut c_void,
}

#[cfg(target_os = "android")]
// SAFETY: export the android_dlopen_ext
unsafe extern "C" {
    fn android_dlopen_ext(
        filename: *const c_char,
        flag: c_int,
        extinfo: *const AndroidDlextinfo,
    ) -> *mut c_void;
}

pub struct Library {
    handle: *mut c_void,
}

impl Library {
    pub fn open(path: &str) -> Option<Self> {
        let path = CString::new(path).ok()?;
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW) };
        Self::from_handle(handle)
    }

    #[cfg(target_os = "android")]
    pub fn open_from_fd(path: &str, fd: RawFd) -> Option<Self> {
        let path = CString::new(path).ok();
        let handle = match &path {
            Some(path) => {
                let mut flags = ANDROID_DLEXT_USE_LIBRARY_FD;
                let sdk = crate::sys::prop::system_property("ro.build.version.sdk")
                    .and_then(|value| value.parse::<i32>().ok())
                    .unwrap_or(0);
                if sdk >= 23 {
                    flags |= ANDROID_DLEXT_FORCE_LOAD;
                }
                let extinfo = AndroidDlextinfo {
                    flags,
                    reserved_addr: std::ptr::null_mut(),
                    reserved_size: 0,
                    relro_fd: -1,
                    library_fd: fd,
                    library_fd_offset: 0,
                    library_namespace: std::ptr::null_mut(),
                };
                unsafe { android_dlopen_ext(path.as_ptr(), libc::RTLD_NOW, &extinfo) }
            }
            None => std::ptr::null_mut(),
        };
        crate::sys::fs::close(fd);
        Self::from_handle(handle)
    }

    #[cfg(not(target_os = "android"))]
    pub fn open_from_fd(_path: &str, fd: RawFd) -> Option<Self> {
        crate::sys::fs::close(fd);
        None
    }

    pub fn zygisk_companion(&self) -> Option<ZygiskCompanion<'_>> {
        let symbol = unsafe { libc::dlsym(self.handle, c"zygisk_companion_entry".as_ptr()) };
        if symbol.is_null() {
            return None;
        }
        let entry =
            unsafe { std::mem::transmute::<*mut c_void, unsafe extern "C" fn(c_int)>(symbol) };
        Some(ZygiskCompanion {
            entry,
            _library: PhantomData,
        })
    }

    pub fn companion(&self) -> Option<Companion<'_>> {
        let symbol = unsafe { libc::dlsym(self.handle, c"zn_companion_module".as_ptr()) };
        if symbol.is_null() {
            return None;
        }
        let module = unsafe { &*symbol.cast::<CompanionModule>() };
        let companion = Companion {
            module,
            _library: PhantomData,
        };
        if !(COMPANION_API_MIN..=COMPANION_API_MAX).contains(&companion.module.target_api_version) {
            return None;
        }
        if companion.module.on_companion_loaded.is_none()
            || companion.module.on_module_connected.is_none()
        {
            return None;
        }
        Some(companion)
    }

    fn from_handle(handle: *mut c_void) -> Option<Self> {
        if handle.is_null() {
            None
        } else {
            Some(Self { handle })
        }
    }
}

#[repr(C)]
struct CompanionModule {
    target_api_version: c_int,
    on_companion_loaded: Option<unsafe extern "C" fn()>,
    on_module_connected: Option<unsafe extern "C" fn(c_int)>,
}

pub struct Companion<'a> {
    module: &'a CompanionModule,
    _library: PhantomData<&'a Library>,
}

pub struct ZygiskCompanion<'a> {
    entry: unsafe extern "C" fn(c_int),
    _library: PhantomData<&'a Library>,
}

impl ZygiskCompanion<'_> {
    pub fn notify_connected(&self, fd: RawFd) {
        let entry = self.entry;
        std::thread::spawn(move || unsafe { entry(fd) });
    }
}

impl Companion<'_> {
    pub fn notify_loaded(&self) {
        if let Some(callback) = self.module.on_companion_loaded {
            unsafe { callback() };
        }
    }

    pub fn notify_connected(&self, fd: RawFd) {
        if let Some(callback) = self.module.on_module_connected {
            unsafe { callback(fd) };
        }
    }
}

pub fn last_error() -> String {
    let error = unsafe { libc::dlerror() };
    if error.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(error) }
        .to_string_lossy()
        .into_owned()
}
