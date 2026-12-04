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

use std::fs;
use std::io;

use serde::{Deserialize, Serialize};

use crate::paths;
use crate::system::{runtime_abi, secondary_abi, sibling_abi};

pub mod undo;

pub const MODE_AUTO: &str = "auto";
/// Follow kernel fork/exec/exit events.
pub const MODE_KERNEL: &str = "kernel";
/// Trace init and follow every fork.
pub const MODE_PTRACE: &str = "ptrace";
/// Poll `/proc` and never trace init.
pub const MODE_PROC: &str = "proc";
/// Never trace init: seize targets late and defer to another tracer.
pub const MODE_LATE: &str = "late";

pub const DEBUGDATA_LZMA: &str = "lzma";
pub const DEBUGDATA_XZ: &str = "xz";
pub const DEBUGDATA_LIBARCHIVE: &str = "libarchive";

pub const DISABLE_ZN_TRUE: &str = "true";
pub const DISABLE_ZN_FALSE: &str = "false";

pub const HOT_UPDATE_TRUE: &str = "true";
pub const HOT_UPDATE_FALSE: &str = "false";

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct HookConfig {
    #[serde(rename = "inline")]
    pub inline_hook: String,
    #[serde(rename = "inline32", skip_serializing_if = "Option::is_none")]
    pub inline_hook32: Option<String>,
    #[serde(rename = "plt")]
    pub plt_hook: String,
    #[serde(rename = "plt32", skip_serializing_if = "Option::is_none")]
    pub plt_hook32: Option<String>,
    pub mode: String,
    pub debugdata: String,
    pub disable_zn: String,
    pub hot_update: String,
}

#[derive(Debug, Serialize)]
pub struct HookOption {
    value: String,
    options: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct HookConfigReport {
    #[serde(rename = "inlineHook")]
    inline_hook: HookOption,
    #[serde(rename = "inlineHook32", skip_serializing_if = "Option::is_none")]
    inline_hook32: Option<HookOption>,
    #[serde(rename = "pltHook")]
    plt_hook: HookOption,
    #[serde(rename = "pltHook32", skip_serializing_if = "Option::is_none")]
    plt_hook32: Option<HookOption>,
    mode: HookOption,
    debugdata: HookOption,
    #[serde(rename = "disableZn")]
    disable_zn: HookOption,
    #[serde(rename = "hotUpdate")]
    hot_update: HookOption,
}

pub(crate) fn inline_hook_options_for(abi: &str) -> Vec<&'static str> {
    match abi {
        "arm64-v8a" => vec![
            "dobby",
            "shadowhook",
            "and64inlinehook",
            "frida-gum",
            "hookzz",
            "urhook",
            "whale",
            "baaadhook",
            "yukiihook",
            "sandhook",
            "srxinlinehook",
            "disable",
        ],
        "armeabi-v7a" => vec![
            "dobby",
            "shadowhook",
            "frida-gum",
            "hookzz",
            "whale",
            "baaadhook",
            "yukiihook",
            "sandhook",
            "disable",
        ],
        "x86_64" => vec![
            "dobby",
            "frida-gum",
            "hookzz",
            "whale",
            "baaadhook",
            "srxinlinehook",
            "disable",
        ],
        "x86" => vec!["dobby", "frida-gum", "whale", "baaadhook", "disable"],
        "riscv64" => vec!["rv64hook", "baaadhook", "disable"],
        "armeabi" => vec!["frida-gum", "sandhook", "disable"],
        "mips" | "mips64" => vec!["disable"],
        _ => vec!["dobby", "frida-gum", "whale", "baaadhook", "disable"],
    }
}

pub(crate) fn plt_hook_options_for(abi: &str) -> Vec<&'static str> {
    match abi {
        "arm64-v8a" => vec![
            "lsplt",
            "plti",
            "bytehook",
            "xhook",
            "plthook",
            "urhook",
            "baaadhook",
            "yukiplt",
            "profilo",
            "srxhook",
            "disable",
        ],
        "x86_64" => vec![
            "lsplt",
            "plti",
            "bytehook",
            "xhook",
            "plthook",
            "baaadhook",
            "yukiplt",
            "profilo",
            "srxhook",
            "disable",
        ],
        "riscv64" => vec!["lsplt", "plti", "baaadhook", "yukiplt", "disable"],
        "armeabi" => vec!["xhook", "disable"],
        "mips" | "mips64" => vec!["disable"],
        _ => vec![
            "lsplt",
            "plti",
            "bytehook",
            "xhook",
            "plthook",
            "baaadhook",
            "yukiplt",
            "profilo",
            "disable",
        ],
    }
}

pub(crate) fn inline_fallback_candidates_for(abi: &str) -> Vec<&'static str> {
    let mut candidates = Vec::new();
    if matches!(abi, "arm64-v8a" | "armeabi-v7a") {
        candidates.push("yukiihook");
    }
    for option in inline_hook_options_for(abi) {
        if option != "disable" && !candidates.contains(&option) {
            candidates.push(option);
        }
    }
    candidates
}

pub fn inline_hook_options() -> Vec<&'static str> {
    inline_hook_options_for(runtime_abi())
}

pub fn plt_hook_options() -> Vec<&'static str> {
    plt_hook_options_for(runtime_abi())
}

pub(crate) fn target_abi(is_64: bool) -> &'static str {
    if is_64 {
        return runtime_abi();
    }
    sibling_abi().unwrap_or_else(runtime_abi)
}

fn sibling_inline_options() -> Vec<&'static str> {
    sibling_abi()
        .map(inline_hook_options_for)
        .unwrap_or_default()
}

fn sibling_plt_options() -> Vec<&'static str> {
    sibling_abi().map(plt_hook_options_for).unwrap_or_default()
}

pub fn tracking_mode_options() -> Vec<&'static str> {
    vec![MODE_AUTO, MODE_KERNEL, MODE_PTRACE, MODE_PROC, MODE_LATE]
}

pub fn debugdata_options() -> Vec<&'static str> {
    vec![DEBUGDATA_LZMA, DEBUGDATA_XZ, DEBUGDATA_LIBARCHIVE]
}

pub fn disable_zn_options() -> Vec<&'static str> {
    vec![DISABLE_ZN_TRUE, DISABLE_ZN_FALSE]
}

pub fn hot_update_options() -> Vec<&'static str> {
    vec![HOT_UPDATE_TRUE, HOT_UPDATE_FALSE]
}

pub fn option_in(options: &[&str], value: &str) -> bool {
    options.contains(&value)
}

impl HookConfig {
    pub fn options(kind: &str) -> Option<Vec<&'static str>> {
        if matches!(kind, "inline32" | "plt32") && secondary_abi().is_none() {
            return None;
        }
        Self::stored_options(kind)
    }

    pub fn stored_options(kind: &str) -> Option<Vec<&'static str>> {
        match kind {
            "inline" => Some(inline_hook_options()),
            "inline32" => sibling_abi().map(inline_hook_options_for),
            "plt" => Some(plt_hook_options()),
            "plt32" => sibling_abi().map(plt_hook_options_for),
            "mode" => Some(tracking_mode_options()),
            "debugdata" => Some(debugdata_options()),
            "disable-zn" => Some(disable_zn_options()),
            "hot-update" => Some(hot_update_options()),
            _ => None,
        }
    }

    pub fn set(&mut self, kind: &str, value: &str) {
        match kind {
            "inline" => self.inline_hook = value.to_owned(),
            "inline32" => self.inline_hook32 = Some(value.to_owned()),
            "plt" => self.plt_hook = value.to_owned(),
            "plt32" => self.plt_hook32 = Some(value.to_owned()),
            "mode" => self.mode = value.to_owned(),
            "debugdata" => self.debugdata = value.to_owned(),
            "disable-zn" => self.disable_zn = value.to_owned(),
            "hot-update" => self.hot_update = value.to_owned(),
            _ => {}
        }
    }

    pub fn engines_for(&self, is_64: bool) -> (String, String) {
        if is_64 || sibling_abi().is_none() {
            return (self.inline_hook.clone(), self.plt_hook.clone());
        }
        (
            sibling_engine(
                self.inline_hook32.as_deref(),
                &sibling_inline_options(),
                &self.inline_hook,
            ),
            sibling_engine(
                self.plt_hook32.as_deref(),
                &sibling_plt_options(),
                &self.plt_hook,
            ),
        )
    }

    pub fn report(&self) -> HookConfigReport {
        let (inline_hook32, plt_hook32) = self.engines_for(false);
        HookConfigReport {
            inline_hook: HookOption {
                value: self.inline_hook.clone(),
                options: inline_hook_options(),
            },
            inline_hook32: secondary_abi().map(|abi| HookOption {
                value: inline_hook32,
                options: inline_hook_options_for(abi),
            }),
            plt_hook: HookOption {
                value: self.plt_hook.clone(),
                options: plt_hook_options(),
            },
            plt_hook32: secondary_abi().map(|abi| HookOption {
                value: plt_hook32,
                options: plt_hook_options_for(abi),
            }),
            mode: HookOption {
                value: self.mode.clone(),
                options: tracking_mode_options(),
            },
            debugdata: HookOption {
                value: self.debugdata.clone(),
                options: debugdata_options(),
            },
            disable_zn: HookOption {
                value: self.disable_zn.clone(),
                options: disable_zn_options(),
            },
            hot_update: HookOption {
                value: self.hot_update.clone(),
                options: hot_update_options(),
            },
        }
    }
}

fn sibling_engine(stored: Option<&str>, options: &[&str], primary: &str) -> String {
    if let Some(value) = stored {
        return value.to_owned();
    }
    if options.contains(&primary) {
        return primary.to_owned();
    }
    options
        .first()
        .map_or_else(|| primary.to_owned(), |value| (*value).to_owned())
}

pub fn effective() -> HookConfig {
    effective_from(read_file().ok())
}

pub fn defaults() -> HookConfig {
    effective_from(None)
}

pub fn for_export() -> io::Result<HookConfig> {
    match read_file() {
        Ok(stored) => Ok(effective_from(Some(stored))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(defaults()),
        Err(error) => Err(error),
    }
}

pub fn lock_for_update() -> io::Result<fs::File> {
    fs::create_dir_all(paths::STATE_DIR)?;
    let directory = fs::File::open(paths::STATE_DIR)?;
    directory.lock()?;
    Ok(directory)
}

fn effective_from(stored: Option<StoredConfig>) -> HookConfig {
    let inline_options = inline_hook_options();
    let plt_options = plt_hook_options();
    let mode_options = tracking_mode_options();
    let debugdata_choices = debugdata_options();
    let disable_zn_choices = disable_zn_options();
    let hot_update_choices = hot_update_options();
    let mut config = HookConfig {
        inline_hook: inline_options
            .first()
            .copied()
            .unwrap_or_default()
            .to_owned(),
        inline_hook32: None,
        plt_hook: plt_options.first().copied().unwrap_or_default().to_owned(),
        plt_hook32: None,
        mode: MODE_AUTO.to_owned(),
        debugdata: debugdata_choices
            .first()
            .copied()
            .unwrap_or_default()
            .to_owned(),
        disable_zn: DISABLE_ZN_TRUE.to_owned(),
        hot_update: HOT_UPDATE_FALSE.to_owned(),
    };

    let Some(stored) = stored else {
        return config;
    };
    if option_in(&inline_options, &stored.inline_hook) {
        config.inline_hook = stored.inline_hook;
    }
    if option_in(&plt_options, &stored.plt_hook) {
        config.plt_hook = stored.plt_hook;
    }
    if let Some(abi) = sibling_abi() {
        let inline32_options = inline_hook_options_for(abi);
        if option_in(&inline32_options, &stored.inline_hook32) {
            config.inline_hook32 = Some(stored.inline_hook32);
        }
        let plt32_options = plt_hook_options_for(abi);
        if option_in(&plt32_options, &stored.plt_hook32) {
            config.plt_hook32 = Some(stored.plt_hook32);
        }
    }
    if option_in(&mode_options, &stored.mode) {
        config.mode = stored.mode;
    }
    if option_in(&debugdata_choices, &stored.debugdata) {
        config.debugdata = stored.debugdata;
    }
    if option_in(&disable_zn_choices, &stored.disable_zn) {
        config.disable_zn = stored.disable_zn;
    }
    if option_in(&hot_update_choices, &stored.hot_update) {
        config.hot_update = stored.hot_update;
    }
    config
}

pub fn write(config: &HookConfig, previous: Option<&HookConfig>) -> io::Result<()> {
    let mut contents = file_contents(config);
    if let Some(previous) = previous {
        undo::append(&mut contents, previous, config)?;
    }
    crate::fileio::replace_file(paths::CONFIG_FILE.as_ref(), contents.as_bytes())
}

fn file_contents(config: &HookConfig) -> String {
    let mut contents = format!("inline_hook={}\n", config.inline_hook);
    if let Some(value) = &config.inline_hook32 {
        contents.push_str(&format!("inline_hook32={value}\n"));
    }
    contents.push_str(&format!("plt_hook={}\n", config.plt_hook));
    if let Some(value) = &config.plt_hook32 {
        contents.push_str(&format!("plt_hook32={value}\n"));
    }
    contents.push_str(&format!(
        "mode={}\ndebugdata={}\ndisable_zn={}\nhot_update={}\n",
        config.mode, config.debugdata, config.disable_zn, config.hot_update
    ));
    contents
}

struct StoredConfig {
    inline_hook: String,
    inline_hook32: String,
    plt_hook: String,
    plt_hook32: String,
    mode: String,
    debugdata: String,
    disable_zn: String,
    hot_update: String,
}

fn read_file() -> io::Result<StoredConfig> {
    fs::read_to_string(paths::CONFIG_FILE).map(|contents| parse_file(&contents))
}

fn parse_file(contents: &str) -> StoredConfig {
    let mut stored = StoredConfig {
        inline_hook: String::new(),
        inline_hook32: String::new(),
        plt_hook: String::new(),
        plt_hook32: String::new(),
        mode: String::new(),
        debugdata: String::new(),
        disable_zn: String::new(),
        hot_update: String::new(),
    };

    for line in contents.lines() {
        let line = line.trim_end_matches(['\n', '\r']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.is_empty() {
            continue;
        }
        match key {
            "inline_hook" => stored.inline_hook = value.to_owned(),
            "inline_hook32" => stored.inline_hook32 = value.to_owned(),
            "plt_hook" => stored.plt_hook = value.to_owned(),
            "plt_hook32" => stored.plt_hook32 = value.to_owned(),
            "mode" => stored.mode = value.to_owned(),
            "debugdata" => stored.debugdata = value.to_owned(),
            "disable_zn" => stored.disable_zn = value.to_owned(),
            "hot_update" => stored.hot_update = value.to_owned(),
            _ => {}
        }
    }
    stored
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hot_update_switch_is_reported_and_settable() {
        let mut config = HookConfig {
            inline_hook: "dobby".to_owned(),
            inline_hook32: None,
            plt_hook: "lsplt".to_owned(),
            plt_hook32: None,
            mode: MODE_AUTO.to_owned(),
            debugdata: DEBUGDATA_LZMA.to_owned(),
            disable_zn: DISABLE_ZN_TRUE.to_owned(),
            hot_update: HOT_UPDATE_FALSE.to_owned(),
        };

        assert_eq!(
            HookConfig::options("hot-update"),
            Some(hot_update_options())
        );
        config.set("hot-update", HOT_UPDATE_TRUE);
        assert_eq!(config.hot_update, HOT_UPDATE_TRUE);
        assert_eq!(config.report().hot_update.value, HOT_UPDATE_TRUE);
    }

    #[test]
    fn arm_inline_fallback_prefers_memfd_capable_yukiihook() {
        let arm64 = inline_fallback_candidates_for("arm64-v8a");
        assert_eq!(arm64.first().copied(), Some("yukiihook"));
        assert_eq!(
            arm64.iter().copied().find(|&c| c != "yukiihook"),
            Some("dobby")
        );

        let arm32 = inline_fallback_candidates_for("armeabi-v7a");
        assert_eq!(arm32.first().copied(), Some("yukiihook"));
        assert_eq!(
            arm32.iter().copied().find(|&c| c != "yukiihook"),
            Some("dobby")
        );

        let x64 = inline_fallback_candidates_for("x86_64");
        assert_eq!(x64.first().copied(), Some("dobby"));
        assert!(!x64.contains(&"disable"));
    }
}
