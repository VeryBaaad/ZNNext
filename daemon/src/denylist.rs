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

use std::collections::HashMap;
use std::fs;
use std::time::{Duration, Instant};

use crate::config;
use crate::log::logw;
use crate::sys::deny::{
    BITMAP_BYTES, GRANTED_MAX, POLICY_DISABLED, POLICY_ENFORCED, POLICY_UMOUNT_ONLY, SharedDeny,
};
use crate::system::{self, SystemInfo};

const APATCH_PACKAGE_CONFIG: &str = "/data/adb/ap/package_config";
const PACKAGES_LIST: &str = "/data/system/packages.list";
const MAGISK_BINARY: &str = "/data/adb/magisk/magisk";
const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

pub struct DenyManager {
    shared: Option<SharedDeny>,
    policy: u32,
    bitmap: [u8; BITMAP_BYTES],
    granted_uids: Vec<u32>,
    initialized: bool,
    last_refresh: Option<Instant>,
}

impl std::fmt::Debug for DenyManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DenyManager")
            .field("shared", &self.shared.is_some())
            .field("policy", &self.policy)
            .field("initialized", &self.initialized)
            .finish()
    }
}

impl DenyManager {
    pub fn new() -> Self {
        Self {
            shared: None,
            policy: POLICY_DISABLED,
            bitmap: [0; BITMAP_BYTES],
            granted_uids: Vec::new(),
            initialized: false,
            last_refresh: None,
        }
    }

    pub fn readonly_fd(&self) -> Option<i32> {
        self.shared.as_ref().map(SharedDeny::readonly_fd)
    }

    pub fn refresh(&mut self, system: &SystemInfo, host_available: bool, force: bool) {
        let settings = config::effective();
        let state_needed = deny_state_needed(
            &settings,
            host_available,
            crate::builtin_zygisk::has_installed_modules(),
        );
        if !force
            && self
                .last_refresh
                .is_some_and(|last| last.elapsed() < REFRESH_INTERVAL)
        {
            return;
        }
        self.last_refresh = Some(Instant::now());
        if !state_needed {
            self.shared = None;
            let _ = fs::remove_file(crate::sys::deny::PATH);
            self.policy = POLICY_DISABLED;
            self.bitmap = [0; BITMAP_BYTES];
            self.granted_uids.clear();
            self.initialized = false;
            return;
        }
        let opened_now = if self.shared.is_none() {
            match SharedDeny::open_or_create() {
                Ok(shared) => {
                    self.shared = Some(shared);
                    true
                }
                Err(error) => {
                    logw!("cannot prepare denylist state: {error}");
                    return;
                }
            }
        } else {
            false
        };
        let policy = match settings.denylist_policy.as_str() {
            config::DENYLIST_ENFORCED => POLICY_ENFORCED,
            config::DENYLIST_UMOUNT_ONLY => POLICY_UMOUNT_ONLY,
            _ => POLICY_DISABLED,
        };
        let bitmap = collect_denied_apps(system);
        let granted_uids = collect_granted_uids(system);
        if !opened_now
            && self.initialized
            && policy == self.policy
            && bitmap == self.bitmap
            && granted_uids == self.granted_uids
        {
            return;
        }
        if let Some(shared) = self.shared.as_mut()
            && shared.publish(policy, &bitmap, &granted_uids).is_err()
        {
            logw!("cannot publish denylist state");
            return;
        }
        self.policy = policy;
        self.bitmap = bitmap;
        self.granted_uids = granted_uids;
        self.initialized = true;
    }
}

fn deny_state_needed(
    settings: &config::HookConfig,
    host_available: bool,
    has_modules: bool,
) -> bool {
    settings.builtin_zygisk == config::BUILTIN_ZYGISK_TRUE
        && (settings.inject_zygote == config::INJECT_ZYGOTE_TRUE
            || settings.inject_zygote_secondary == config::INJECT_ZYGOTE_TRUE)
        && host_available
        && has_modules
}

#[derive(Clone, Copy)]
enum RootKind {
    KernelSu,
    Magisk,
    Apatch,
}

fn root_kind(system: &SystemInfo) -> Option<RootKind> {
    let mut kinds = Vec::new();
    if !system.root.kernel_su.is_empty() {
        kinds.push(RootKind::KernelSu);
    }
    if !system.root.magisk.is_empty() {
        kinds.push(RootKind::Magisk);
    }
    if !system.root.apatch.is_empty() {
        kinds.push(RootKind::Apatch);
    }
    if kinds.len() == 1 { kinds.pop() } else { None }
}

fn collect_denied_apps(system: &SystemInfo) -> [u8; BITMAP_BYTES] {
    let mut bitmap = [0; BITMAP_BYTES];
    match root_kind(system) {
        Some(RootKind::Apatch) => mark_apatch(&mut bitmap),
        Some(RootKind::Magisk) => mark_magisk(&mut bitmap),
        Some(RootKind::KernelSu) => mark_kernelsu(&mut bitmap),
        None => {}
    }
    bitmap
}

fn collect_granted_uids(system: &SystemInfo) -> Vec<u32> {
    let mut uids = match root_kind(system) {
        Some(RootKind::Apatch) => apatch_allowed_uids(),
        Some(RootKind::Magisk) => magisk_allowed_uids(),
        Some(RootKind::KernelSu) => crate::sys::ksu::allowed_uids(),
        None => Vec::new(),
    };
    uids.sort_unstable();
    uids.dedup();
    uids.truncate(GRANTED_MAX);
    uids
}

fn parse_apatch_allowed(contents: &str) -> Vec<u32> {
    let mut uids = Vec::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("pkg,") {
            continue;
        }
        let fields: Vec<&str> = line.split(',').collect();
        if fields.len() < 6 || fields[2].trim() != "1" {
            continue;
        }
        if let Ok(uid) = fields[3].trim().parse::<u32>() {
            uids.push(uid);
        }
    }
    uids
}

fn apatch_allowed_uids() -> Vec<u32> {
    fs::read_to_string(APATCH_PACKAGE_CONFIG)
        .map(|contents| parse_apatch_allowed(&contents))
        .unwrap_or_default()
}

fn parse_magisk_policies(output: &str) -> Vec<u32> {
    let mut uids = Vec::new();
    for line in output.lines() {
        let mut uid = None;
        let mut policy = None;
        let fields: Vec<&str> = line.split('|').collect();
        for field in &fields {
            let field = field.trim();
            if let Some(value) = field.strip_prefix("uid=") {
                uid = value.parse::<u32>().ok();
            } else if let Some(value) = field.strip_prefix("policy=") {
                policy = value.parse::<u32>().ok();
            }
        }
        if uid.is_none() && policy.is_none() && fields.len() >= 2 {
            uid = fields[0].trim().parse::<u32>().ok();
            policy = fields[1].trim().parse::<u32>().ok();
        }
        if policy == Some(2)
            && let Some(uid) = uid
        {
            uids.push(uid);
        }
    }
    uids
}

fn magisk_allowed_uids() -> Vec<u32> {
    let Some(output) = system::capture_output(
        MAGISK_BINARY,
        &[
            "--sqlite",
            "SELECT uid, policy FROM policies WHERE policy=2",
        ],
    ) else {
        return Vec::new();
    };
    parse_magisk_policies(&output)
}

fn mark_uid(bitmap: &mut [u8; BITMAP_BYTES], uid: u32) {
    let app_id = uid % 100_000;
    if !(10_000..20_000).contains(&app_id) {
        return;
    }
    let bit = (app_id - 10_000) as usize;
    bitmap[bit >> 3] |= 1 << (bit & 7);
}

fn mark_apatch(bitmap: &mut [u8; BITMAP_BYTES]) {
    let Ok(contents) = fs::read_to_string(APATCH_PACKAGE_CONFIG) else {
        return;
    };
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("pkg,") {
            continue;
        }
        let fields: Vec<&str> = line.split(',').collect();
        if fields.len() < 6 {
            continue;
        }
        let excluded = fields[1].trim();
        let uid = fields[3].trim().parse::<u32>().ok();
        if excluded == "1"
            && let Some(uid) = uid
        {
            mark_uid(bitmap, uid);
        }
    }
}

fn mark_magisk(bitmap: &mut [u8; BITMAP_BYTES]) {
    let Some(output) = system::capture_output(
        MAGISK_BINARY,
        &["--sqlite", "SELECT package_name FROM denylist"],
    ) else {
        return;
    };
    let packages: Vec<String> = output
        .lines()
        .filter_map(|line| line.trim().strip_prefix("package_name="))
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    if packages.is_empty() {
        return;
    }
    let Ok(contents) = fs::read_to_string(PACKAGES_LIST) else {
        return;
    };
    let mut by_package: HashMap<&str, u32> = HashMap::new();
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let (Some(name), Some(uid)) = (fields.next(), fields.next()) else {
            continue;
        };
        if let Ok(uid) = uid.parse::<u32>() {
            by_package.entry(name).or_insert(uid);
        }
    }
    for package in packages {
        if let Some(uid) = by_package.get(package.as_str()) {
            mark_uid(bitmap, *uid);
        }
    }
}

fn mark_kernelsu(bitmap: &mut [u8; BITMAP_BYTES]) {
    let Ok(contents) = fs::read_to_string(PACKAGES_LIST) else {
        return;
    };
    let mut uids_by_app: HashMap<u32, Vec<u32>> = HashMap::new();
    for line in contents.lines() {
        let mut fields = line.split_whitespace();
        let (Some(_name), Some(uid)) = (fields.next(), fields.next()) else {
            continue;
        };
        if let Ok(uid) = uid.parse::<u32>() {
            let app_id = uid % 100_000;
            uids_by_app.entry(app_id).or_default().push(uid);
        }
    }
    for (app_id, uids) in uids_by_app {
        if uids
            .iter()
            .any(|uid| crate::sys::ksu::uid_should_umount(*uid))
        {
            mark_uid(bitmap, app_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_ids_map_into_the_bitmap() {
        let mut bitmap = [0; BITMAP_BYTES];
        mark_uid(&mut bitmap, 10233);
        assert_eq!(bitmap[233 >> 3], 1 << (233 & 7));
        mark_uid(&mut bitmap, 1010233);
        assert_eq!(bitmap[233 >> 3], 1 << (233 & 7));
        let before = bitmap;
        mark_uid(&mut bitmap, 1000);
        assert_eq!(bitmap, before);
    }

    #[test]
    fn apatch_parser_marks_only_excluded_real_apps() {
        let contents = "pkg,exclude,allow,uid,to_uid,sctx\n\
            com.example,1,0,10233,0,u:r:untrusted_app:s0\n\
            com.granted,0,1,10234,0,u:r:magisk:s0\n\
            malformed\n";
        let mut bitmap = [0; BITMAP_BYTES];
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("pkg,") {
                continue;
            }
            let fields: Vec<&str> = line.split(',').collect();
            if fields.len() >= 6
                && fields[1] == "1"
                && let Ok(uid) = fields[3].parse::<u32>()
            {
                mark_uid(&mut bitmap, uid);
            }
        }
        assert_ne!(bitmap[233 >> 3], 0);
    }

    #[test]
    fn root_granted_parsers_keep_only_allowed_entries() {
        let apatch = "pkg,exclude,allow,uid,to_uid,sctx\n\
            com.example,1,0,10233,0,u:r:untrusted_app:s0\n\
            com.granted,0,1,10234,0,u:r:magisk:s0\n";
        assert_eq!(parse_apatch_allowed(apatch), vec![10234]);

        let magisk = "uid=2000|policy=2|until=0|logging=1|notification=1\n\
            uid=10047|policy=1|until=0|logging=1|notification=1\n";
        assert_eq!(parse_magisk_policies(magisk), vec![2000]);
        assert_eq!(
            parse_magisk_policies("2000|2|0|1|1\n10047|1|0|1|1\n"),
            vec![2000]
        );
    }

    #[test]
    fn deny_state_is_only_needed_when_builtin_injection_is_enabled() {
        let mut settings = config::defaults();
        settings.builtin_zygisk = config::BUILTIN_ZYGISK_TRUE.to_owned();
        assert!(deny_state_needed(&settings, true, true));

        settings.inject_zygote = config::INJECT_ZYGOTE_FALSE.to_owned();
        settings.inject_zygote_secondary = config::INJECT_ZYGOTE_FALSE.to_owned();
        assert!(!deny_state_needed(&settings, true, true));

        settings.inject_zygote_secondary = config::INJECT_ZYGOTE_TRUE.to_owned();
        assert!(deny_state_needed(&settings, true, true));
        assert!(!deny_state_needed(&settings, true, false));
        assert!(!deny_state_needed(&settings, false, true));

        settings.builtin_zygisk = config::BUILTIN_ZYGISK_FALSE.to_owned();
        assert!(!deny_state_needed(&settings, true, true));
    }
}
