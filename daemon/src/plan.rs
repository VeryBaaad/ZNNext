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

use std::fmt::Write as _;
use std::io::Read;

pub const PLAN_MAGIC: u32 = 0x5A4E_4E31; //"ZNN1"
pub const PLAN_VERSION: u32 = 8;
pub const PLAN_ALLOW_INLINE_CHAIN: u32 = 1 << 0;
pub const PLAN_BUILTIN_ZYGISK: u32 = 1 << 1;
pub const PLAN_ANONYMOUS_MEMORY: u32 = 1 << 2;
pub const MODULE_COMPANION: u32 = 1 << 0;
pub const MODULE_ZYGISK: u32 = 1 << 1;
pub const MAX_MODULES: usize = 64;
pub const MAX_BYTES: usize = 32 * 1024;
pub const HEADER_SIZE: usize = 112;
pub const MODULE_SIZE: usize = 20;

const CHANNEL_PREFIX: &str = "znn";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanModule {
    pub index: u32,
    pub path: String,
    pub companion: bool,
    pub zygisk: bool,
    pub fd: i32,
}

impl PlanModule {
    pub fn new(index: u32, path: String, companion: bool) -> Self {
        Self {
            index,
            path,
            companion,
            zygisk: false,
            fd: -1,
        }
    }

    pub fn zygisk(index: u32, path: String, companion: bool) -> Self {
        Self {
            index,
            path,
            companion,
            zygisk: true,
            fd: -1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Plan {
    pub modules: Vec<PlanModule>,
    pub loader_fd: i32,
    pub zygisk_fd: i32,
    pub inline_engine: String,
    pub inline_fallback_engine: String,
    pub inline_fd: i32,
    pub inline_fallback_fd: i32,
    pub plt_engine: String,
    pub plt_fallback_engine: String,
    pub plt_fd: i32,
    pub plt_fallback_fd: i32,
    pub debugdata: String,
    pub linker: String,
    pub options: u32,
    pub nonce: u32,
    pub token: [u8; 16],
}

fn push_string(blob: &mut Vec<u8>, value: &str) -> (u32, u32) {
    let offset = blob.len() as u32;
    blob.extend_from_slice(value.as_bytes());
    blob.push(0);
    (offset, value.len() as u32)
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_ne_bytes());
}

fn push_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_ne_bytes());
}

fn push_string_ref(out: &mut Vec<u8>, reference: (u32, u32)) {
    push_u32(out, reference.0);
    push_u32(out, reference.1);
}

pub fn fits_budget(
    inline_engine: &str,
    inline_fallback_engine: &str,
    plt_engine: &str,
    plt_fallback_engine: &str,
    debugdata: &str,
    linker: &str,
    modules: &[PlanModule],
) -> bool {
    if modules.len() > MAX_MODULES
        || modules
            .iter()
            .any(|module| module.index as usize >= MAX_MODULES)
    {
        return false;
    }

    let str_bytes = |value: &str| value.len().checked_add(1);
    let mut total = HEADER_SIZE.checked_add(MODULE_SIZE.saturating_mul(modules.len()));
    for s in [
        inline_engine,
        inline_fallback_engine,
        plt_engine,
        plt_fallback_engine,
        debugdata,
        linker,
    ] {
        total = total.and_then(|acc| str_bytes(s).and_then(|n| acc.checked_add(n)));
    }
    for module in modules {
        total = total.and_then(|acc| str_bytes(&module.path).and_then(|n| acc.checked_add(n)));
    }
    total.is_some_and(|size| size <= MAX_BYTES)
}

impl Plan {
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.modules.len() > MAX_MODULES {
            return None;
        }
        if self.options & !(PLAN_ALLOW_INLINE_CHAIN | PLAN_BUILTIN_ZYGISK | PLAN_ANONYMOUS_MEMORY)
            != 0
        {
            return None;
        }
        if self
            .modules
            .iter()
            .any(|module| module.index as usize >= MAX_MODULES || module.fd < 0)
        {
            return None;
        }

        let mut seen_fds = Vec::with_capacity(5 + self.modules.len());
        for fd in [
            self.loader_fd,
            self.zygisk_fd,
            self.inline_fd,
            self.inline_fallback_fd,
            self.plt_fd,
            self.plt_fallback_fd,
        ]
        .into_iter()
        .chain(self.modules.iter().map(|module| module.fd))
        {
            if fd < 0 {
                continue;
            }
            if seen_fds.contains(&fd) {
                return None;
            }
            seen_fds.push(fd);
        }

        let mut blob = Vec::new();
        let inline = push_string(&mut blob, &self.inline_engine);
        let inline_fallback = push_string(&mut blob, &self.inline_fallback_engine);
        let plt = push_string(&mut blob, &self.plt_engine);
        let plt_fallback = push_string(&mut blob, &self.plt_fallback_engine);
        let debugdata = push_string(&mut blob, &self.debugdata);
        let linker = push_string(&mut blob, &self.linker);
        let paths: Vec<(u32, u32)> = self
            .modules
            .iter()
            .map(|module| push_string(&mut blob, &module.path))
            .collect();

        let size = HEADER_SIZE + MODULE_SIZE * self.modules.len() + blob.len();
        if size > MAX_BYTES {
            return None;
        }

        let mut out = Vec::with_capacity(size);
        push_u32(&mut out, PLAN_MAGIC);
        push_u32(&mut out, PLAN_VERSION);
        push_u32(&mut out, size as u32);
        push_u32(&mut out, self.modules.len() as u32);
        push_u32(&mut out, self.nonce);
        out.extend_from_slice(&self.token);
        push_i32(&mut out, self.loader_fd);
        push_i32(&mut out, self.zygisk_fd);
        push_i32(&mut out, self.inline_fd);
        push_i32(&mut out, self.inline_fallback_fd);
        push_i32(&mut out, self.plt_fd);
        push_i32(&mut out, self.plt_fallback_fd);
        push_string_ref(&mut out, inline);
        push_string_ref(&mut out, inline_fallback);
        push_string_ref(&mut out, plt);
        push_string_ref(&mut out, plt_fallback);
        push_string_ref(&mut out, debugdata);
        push_string_ref(&mut out, linker);
        push_u32(&mut out, self.options);

        for (module, path) in self.modules.iter().zip(paths) {
            let mut flags = 0u32;
            if module.companion {
                flags |= MODULE_COMPANION;
            }
            if module.zygisk {
                flags |= MODULE_ZYGISK;
            }
            push_i32(&mut out, module.fd);
            push_u32(&mut out, flags);
            push_u32(&mut out, module.index);
            push_string_ref(&mut out, path);
        }
        out.extend_from_slice(&blob);

        debug_assert_eq!(out.len(), size);
        Some(out)
    }

    pub fn companions(&self) -> impl Iterator<Item = &PlanModule> {
        self.modules.iter().filter(|module| module.companion)
    }
}

pub fn channel_name(nonce: u32, index: u32) -> String {
    let mut name = String::with_capacity(32);
    let _ = write!(name, "{CHANNEL_PREFIX}.{nonce:08x}.{index}");
    name
}

pub fn directory_channel_name(nonce: u32) -> String {
    format!("{CHANNEL_PREFIX}.d.{nonce:08x}")
}

pub fn direct_channel_name(nonce: u32, index: u32) -> String {
    let mut name = String::with_capacity(32);
    let _ = write!(name, "{CHANNEL_PREFIX}.c.{nonce:08x}.{index}");
    name
}

pub fn fresh_token() -> [u8; 16] {
    let mut token = [0u8; 16];
    if let Ok(mut urandom) = std::fs::File::open("/dev/urandom")
        && urandom.read_exact(&mut token).is_ok()
    {
        return token;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let mut state = now ^ ((std::process::id() as u128) << 32);
    for chunk in token.chunks_mut(8) {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let bytes = (state as u64).to_ne_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    token
}

pub fn fresh_nonce() -> u32 {
    if let Ok(mut urandom) = std::fs::File::open("/dev/urandom") {
        let mut bytes = [0u8; 4];
        if urandom.read_exact(&mut bytes).is_ok() {
            return u32::from_ne_bytes(bytes);
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    now ^ (std::process::id() << 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_matches_the_loader_layout() {
        let plan = Plan {
            modules: vec![
                PlanModule {
                    index: 0,
                    path: "/data/adb/modules/a/liba.so".to_owned(),
                    companion: true,
                    zygisk: false,
                    fd: 12,
                },
                PlanModule {
                    index: 1,
                    path: "/data/adb/modules/b/libb.so".to_owned(),
                    companion: false,
                    zygisk: true,
                    fd: 13,
                },
            ],
            loader_fd: 7,
            zygisk_fd: -1,
            inline_engine: "shadowhook".to_owned(),
            inline_fallback_engine: "dobby".to_owned(),
            inline_fd: 8,
            inline_fallback_fd: 9,
            plt_engine: "yukiplt".to_owned(),
            plt_fallback_engine: "lsplt".to_owned(),
            plt_fd: 10,
            plt_fallback_fd: 11,
            debugdata: "xz".to_owned(),
            linker: "dynamic".to_owned(),
            options: 0,
            nonce: 0x1234_5678,
            token: [0xAB; 16],
        };

        let bytes = plan.encode().expect("plan must fit");
        let word =
            |offset: usize| u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let signed =
            |offset: usize| i32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let blob = HEADER_SIZE + 2 * MODULE_SIZE;

        assert_eq!(word(0), PLAN_MAGIC);
        assert_eq!(word(4), PLAN_VERSION);
        assert_eq!(word(8) as usize, bytes.len());
        assert_eq!(word(12), 2);
        assert_eq!(word(16), 0x1234_5678);

        assert_eq!(&bytes[20..36], &[0xAB; 16]);
        assert_eq!(signed(36), 7);
        assert_eq!(signed(40), -1);
        assert_eq!(signed(44), 8);
        assert_eq!(signed(48), 9);
        assert_eq!(signed(52), 10);
        assert_eq!(signed(56), 11);

        assert_eq!(word(60), 0);
        assert_eq!(word(64), 10);
        assert_eq!(&bytes[blob..blob + 10], b"shadowhook");
        assert_eq!(word(68), 11);
        assert_eq!(word(72), 5);
        assert_eq!(&bytes[blob + 11..blob + 16], b"dobby");
        assert_eq!(word(76), 17);
        assert_eq!(word(80), 7);
        assert_eq!(&bytes[blob + 17..blob + 24], b"yukiplt");
        assert_eq!(word(84), 25);
        assert_eq!(word(88), 5);
        assert_eq!(&bytes[blob + 25..blob + 30], b"lsplt");
        assert_eq!(word(92), 31);
        assert_eq!(word(96), 2);
        assert_eq!(&bytes[blob + 31..blob + 33], b"xz");
        assert_eq!(word(100), 34);
        assert_eq!(word(104), 7);
        assert_eq!(&bytes[blob + 34..blob + 41], b"dynamic");

        assert_eq!(signed(HEADER_SIZE), 12);
        assert_eq!(word(HEADER_SIZE + 4), MODULE_COMPANION);
        assert_eq!(word(HEADER_SIZE + 8), 0);
        let offset = word(HEADER_SIZE + 12) as usize;
        let length = word(HEADER_SIZE + 16) as usize;
        assert_eq!(
            &bytes[blob + offset..blob + offset + length],
            b"/data/adb/modules/a/liba.so"
        );
        assert_eq!(bytes[blob + offset + length], 0);

        assert_eq!(signed(HEADER_SIZE + MODULE_SIZE), 13);
        assert_eq!(word(HEADER_SIZE + MODULE_SIZE + 4), MODULE_ZYGISK);
        assert_eq!(word(HEADER_SIZE + MODULE_SIZE + 8), 1);
    }

    #[test]
    fn directory_channel_name_is_stable() {
        assert_eq!(directory_channel_name(0x1234_abcd), "znn.d.1234abcd");
    }

    #[test]
    fn oversized_and_duplicate_fd_plans_are_rejected() {
        let oversized = Plan {
            modules: (0..MAX_MODULES + 1)
                .map(|index| PlanModule {
                    index: index as u32,
                    path: "/x".to_owned(),
                    companion: false,
                    zygisk: false,
                    fd: 100 + index as i32,
                })
                .collect(),
            loader_fd: -1,
            zygisk_fd: -1,
            inline_engine: String::new(),
            inline_fallback_engine: String::new(),
            inline_fd: -1,
            inline_fallback_fd: -1,
            plt_engine: String::new(),
            plt_fallback_engine: String::new(),
            plt_fd: -1,
            plt_fallback_fd: -1,
            debugdata: String::new(),
            linker: "dynamic".to_owned(),
            options: 0,
            nonce: 1,
            token: [0; 16],
        };
        assert!(oversized.encode().is_none());

        let duplicate_fd = Plan {
            modules: vec![PlanModule {
                index: 0,
                path: "/data/adb/modules/a/liba.so".to_owned(),
                companion: false,
                zygisk: false,
                fd: 7,
            }],
            loader_fd: -1,
            zygisk_fd: -1,
            inline_engine: "dobby".to_owned(),
            inline_fallback_engine: "disable".to_owned(),
            inline_fd: 7,
            inline_fallback_fd: -1,
            plt_engine: "disable".to_owned(),
            plt_fallback_engine: "disable".to_owned(),
            plt_fd: -1,
            plt_fallback_fd: -1,
            debugdata: "xz".to_owned(),
            linker: "dynamic".to_owned(),
            options: 0,
            nonce: 1,
            token: [0; 16],
        };
        assert!(duplicate_fd.encode().is_none());
    }

    #[test]
    fn fits_budget_rejects_oversized_module_count_and_byte_budget() {
        let ok_modules = vec![PlanModule::new(
            0,
            "/data/adb/modules/a/liba.so".to_owned(),
            false,
        )];
        assert!(fits_budget(
            "shadowhook",
            "dobby",
            "yukiplt",
            "lsplt",
            "xz",
            "dynamic",
            &ok_modules
        ));

        let too_many: Vec<PlanModule> = (0..MAX_MODULES + 1)
            .map(|i| PlanModule::new(i as u32, "/x".to_owned(), false))
            .collect();
        assert!(!fits_budget(
            "dobby", "disable", "lsplt", "disable", "xz", "dynamic", &too_many
        ));

        let huge_path = "/".repeat(MAX_BYTES);
        let too_large = vec![PlanModule::new(0, huge_path, false)];
        assert!(!fits_budget(
            "dobby", "disable", "lsplt", "disable", "xz", "dynamic", &too_large
        ));
    }

    #[test]
    fn channel_names_match_the_loader_format() {
        // codeql[rust/hard-coded-cryptographic-value]
        assert_eq!(channel_name(0x00ab_cdef, 7), "znn.00abcdef.7");
        // codeql[rust/hard-coded-cryptographic-value]
        assert_eq!(direct_channel_name(0x00ab_cdef, 7), "znn.c.00abcdef.7");
    }
}
