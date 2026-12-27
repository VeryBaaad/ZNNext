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

pub const CHAIN_INLINE_HOOK_TRUE: &str = "true";
pub const CHAIN_INLINE_HOOK_FALSE: &str = "false";

pub const BUILTIN_ZYGISK_TRUE: &str = "true";
pub const BUILTIN_ZYGISK_FALSE: &str = "false";

pub const ISOLATE_ZYGOTE_NEXT_TRUE: &str = "true";
pub const ISOLATE_ZYGOTE_NEXT_FALSE: &str = "false";

pub const ANONYMOUS_MEMORY_TRUE: &str = "true";
pub const ANONYMOUS_MEMORY_FALSE: &str = "false";

pub const INJECT_ZYGOTE_TRUE: &str = "true";
pub const INJECT_ZYGOTE_FALSE: &str = "false";

pub const DENYLIST_DISABLED: &str = "disabled";
pub const DENYLIST_ENFORCED: &str = "enforced";
pub const DENYLIST_UMOUNT_ONLY: &str = "umount_only";

pub const LINKER_DYNAMIC: &str = "dynamic";
pub const LINKER_CSOLOADER: &str = "csoloader";
pub const LINKER_YUKILINKER: &str = "yukilinker";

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
    #[serde(default = "linker_default")]
    pub linker: String,
    pub debugdata: String,
    pub disable_zn: String,
    pub hot_update: String,
    #[serde(default = "plugin_updates_default")]
    pub plugin_updates: String,
    #[serde(default = "chain_inline_hook_default")]
    pub chain_inline_hook: String,
    #[serde(default = "builtin_zygisk_default")]
    pub builtin_zygisk: String,
    #[serde(default = "isolate_zygote_next_default")]
    pub isolate_zygote_next: String,
    #[serde(default = "anonymous_memory_default")]
    pub anonymous_memory: String,
    #[serde(default = "inject_zygote_default")]
    pub inject_zygote: String,
    #[serde(default = "inject_zygote_default")]
    pub inject_zygote_secondary: String,
    #[serde(default = "denylist_policy_default")]
    pub denylist_policy: String,
}

#[derive(Debug, Serialize)]
pub struct HookOption {
    value: String,
    options: Vec<String>,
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
    linker: HookOption,
    debugdata: HookOption,
    #[serde(rename = "disableZn")]
    disable_zn: HookOption,
    #[serde(rename = "hotUpdate")]
    hot_update: HookOption,
    #[serde(rename = "pluginUpdates")]
    plugin_updates: HookOption,
    #[serde(rename = "chainInlineHook")]
    chain_inline_hook: HookOption,
    #[serde(rename = "builtinZygisk")]
    builtin_zygisk: HookOption,
    #[serde(rename = "isolateZygoteNext")]
    isolate_zygote_next: HookOption,
    #[serde(rename = "anonymousMemory")]
    anonymous_memory: HookOption,
    #[serde(rename = "injectZygote")]
    inject_zygote: HookOption,
    #[serde(rename = "injectZygoteSecondary")]
    inject_zygote_secondary: HookOption,
    #[serde(rename = "denylistPolicy")]
    denylist_policy: HookOption,
}

pub(crate) fn inline_hook_options_for(abi: &str) -> Vec<String> {
    crate::plugins::options(abi, crate::plugins::PluginKind::Inline)
}

pub(crate) fn plt_hook_options_for(abi: &str) -> Vec<String> {
    crate::plugins::options(abi, crate::plugins::PluginKind::Plt)
}

pub fn inline_hook_options() -> Vec<String> {
    inline_hook_options_for(runtime_abi())
}

pub fn plt_hook_options() -> Vec<String> {
    plt_hook_options_for(runtime_abi())
}

pub(crate) fn target_abi(is_64: bool) -> &'static str {
    if is_64 {
        return runtime_abi();
    }
    sibling_abi().unwrap_or_else(runtime_abi)
}

fn sibling_inline_options() -> Vec<String> {
    sibling_abi()
        .map(inline_hook_options_for)
        .unwrap_or_default()
}

fn sibling_plt_options() -> Vec<String> {
    sibling_abi().map(plt_hook_options_for).unwrap_or_default()
}

pub fn tracking_mode_options() -> Vec<String> {
    [MODE_AUTO, MODE_KERNEL, MODE_PTRACE, MODE_PROC, MODE_LATE]
        .map(str::to_owned)
        .to_vec()
}

pub fn debugdata_options() -> Vec<String> {
    [DEBUGDATA_LZMA, DEBUGDATA_XZ, DEBUGDATA_LIBARCHIVE]
        .map(str::to_owned)
        .to_vec()
}

pub fn linker_options() -> Vec<String> {
    linker_options_for(runtime_abi(), sdk_level())
}

fn sdk_level() -> i32 {
    crate::sys::prop::system_property("ro.build.version.sdk")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn linker_options_for(abi: &str, sdk: i32) -> Vec<String> {
    let mut options = vec![LINKER_DYNAMIC.to_owned()];
    if supports_csoloader(abi) {
        options.push(LINKER_CSOLOADER.to_owned());
    }
    if supports_yukilinker(abi, sdk) {
        options.push(LINKER_YUKILINKER.to_owned());
    }
    options
}

fn supports_csoloader(abi: &str) -> bool {
    matches!(abi, "arm64-v8a" | "armeabi-v7a" | "x86" | "x86_64")
}

fn supports_yukilinker(abi: &str, sdk: i32) -> bool {
    match abi {
        "arm64-v8a" | "armeabi-v7a" | "x86" | "x86_64" => sdk >= 26,
        "riscv64" => sdk >= 37,
        _ => false,
    }
}

pub fn disable_zn_options() -> Vec<String> {
    [DISABLE_ZN_TRUE, DISABLE_ZN_FALSE]
        .map(str::to_owned)
        .to_vec()
}

pub fn hot_update_options() -> Vec<String> {
    [HOT_UPDATE_TRUE, HOT_UPDATE_FALSE]
        .map(str::to_owned)
        .to_vec()
}

pub fn plugin_updates_options() -> Vec<String> {
    hot_update_options()
}

pub fn chain_inline_hook_options() -> Vec<String> {
    [CHAIN_INLINE_HOOK_TRUE, CHAIN_INLINE_HOOK_FALSE]
        .map(str::to_owned)
        .to_vec()
}

pub fn builtin_zygisk_options() -> Vec<String> {
    [BUILTIN_ZYGISK_TRUE, BUILTIN_ZYGISK_FALSE]
        .map(str::to_owned)
        .to_vec()
}

pub fn isolate_zygote_next_options() -> Vec<String> {
    [ISOLATE_ZYGOTE_NEXT_TRUE, ISOLATE_ZYGOTE_NEXT_FALSE]
        .map(str::to_owned)
        .to_vec()
}

pub fn anonymous_memory_options() -> Vec<String> {
    [ANONYMOUS_MEMORY_TRUE, ANONYMOUS_MEMORY_FALSE]
        .map(str::to_owned)
        .to_vec()
}

pub fn inject_zygote_options() -> Vec<String> {
    [INJECT_ZYGOTE_TRUE, INJECT_ZYGOTE_FALSE]
        .map(str::to_owned)
        .to_vec()
}

pub fn denylist_policy_options() -> Vec<String> {
    [DENYLIST_DISABLED, DENYLIST_ENFORCED, DENYLIST_UMOUNT_ONLY]
        .map(str::to_owned)
        .to_vec()
}

fn plugin_updates_default() -> String {
    "false".to_owned()
}

fn chain_inline_hook_default() -> String {
    CHAIN_INLINE_HOOK_FALSE.to_owned()
}

fn builtin_zygisk_default() -> String {
    BUILTIN_ZYGISK_FALSE.to_owned()
}

fn isolate_zygote_next_default() -> String {
    ISOLATE_ZYGOTE_NEXT_FALSE.to_owned()
}

fn anonymous_memory_default() -> String {
    ANONYMOUS_MEMORY_FALSE.to_owned()
}

fn inject_zygote_default() -> String {
    INJECT_ZYGOTE_TRUE.to_owned()
}

fn denylist_policy_default() -> String {
    DENYLIST_DISABLED.to_owned()
}

fn linker_default() -> String {
    LINKER_DYNAMIC.to_owned()
}

pub fn option_in(options: &[String], value: &str) -> bool {
    options.iter().any(|option| option == value)
}

impl HookConfig {
    pub fn options(kind: &str) -> Option<Vec<String>> {
        if matches!(kind, "inline32" | "plt32") && secondary_abi().is_none() {
            return None;
        }
        Self::stored_options(kind)
    }

    pub fn stored_options(kind: &str) -> Option<Vec<String>> {
        match kind {
            "inline" => Some(inline_hook_options()),
            "inline32" => sibling_abi().map(inline_hook_options_for),
            "plt" => Some(plt_hook_options()),
            "plt32" => sibling_abi().map(plt_hook_options_for),
            "mode" => Some(tracking_mode_options()),
            "linker" => Some(linker_options()),
            "debugdata" => Some(debugdata_options()),
            "disable-zn" => Some(disable_zn_options()),
            "hot-update" => Some(hot_update_options()),
            "plugin-updates" => Some(plugin_updates_options()),
            "chain-inline-hook" => Some(chain_inline_hook_options()),
            "builtin-zygisk" => Some(builtin_zygisk_options()),
            "isolate-zygote-next" => Some(isolate_zygote_next_options()),
            "anonymous-memory" => Some(anonymous_memory_options()),
            "inject-zygote" => Some(inject_zygote_options()),
            "inject-zygote-secondary" => Some(inject_zygote_options()),
            "denylist-policy" => Some(denylist_policy_options()),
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
            "linker" => self.linker = value.to_owned(),
            "debugdata" => self.debugdata = value.to_owned(),
            "disable-zn" => self.disable_zn = value.to_owned(),
            "hot-update" => self.hot_update = value.to_owned(),
            "plugin-updates" => self.plugin_updates = value.to_owned(),
            "chain-inline-hook" => self.chain_inline_hook = value.to_owned(),
            "builtin-zygisk" => self.builtin_zygisk = value.to_owned(),
            "isolate-zygote-next" => self.isolate_zygote_next = value.to_owned(),
            "anonymous-memory" => self.anonymous_memory = value.to_owned(),
            "inject-zygote" => self.inject_zygote = value.to_owned(),
            "inject-zygote-secondary" => self.inject_zygote_secondary = value.to_owned(),
            "denylist-policy" => self.denylist_policy = value.to_owned(),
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
            linker: HookOption {
                value: self.linker.clone(),
                options: linker_options(),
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
            plugin_updates: HookOption {
                value: self.plugin_updates.clone(),
                options: plugin_updates_options(),
            },
            chain_inline_hook: HookOption {
                value: self.chain_inline_hook.clone(),
                options: chain_inline_hook_options(),
            },
            builtin_zygisk: HookOption {
                value: self.builtin_zygisk.clone(),
                options: builtin_zygisk_options(),
            },
            isolate_zygote_next: HookOption {
                value: self.isolate_zygote_next.clone(),
                options: isolate_zygote_next_options(),
            },
            anonymous_memory: HookOption {
                value: self.anonymous_memory.clone(),
                options: anonymous_memory_options(),
            },
            inject_zygote: HookOption {
                value: self.inject_zygote.clone(),
                options: inject_zygote_options(),
            },
            inject_zygote_secondary: HookOption {
                value: self.inject_zygote_secondary.clone(),
                options: inject_zygote_options(),
            },
            denylist_policy: HookOption {
                value: self.denylist_policy.clone(),
                options: denylist_policy_options(),
            },
        }
    }
}

fn sibling_engine(stored: Option<&str>, options: &[String], primary: &str) -> String {
    if let Some(value) = stored {
        return value.to_owned();
    }
    if option_in(options, primary) {
        return primary.to_owned();
    }
    options
        .first()
        .map_or_else(|| primary.to_owned(), |value| value.to_owned())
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
    let linker_choices = linker_options();
    let disable_zn_choices = disable_zn_options();
    let hot_update_choices = hot_update_options();
    let mut config = HookConfig {
        inline_hook: inline_options
            .first()
            .cloned()
            .unwrap_or_default()
            .to_owned(),
        inline_hook32: None,
        plt_hook: plt_options.first().cloned().unwrap_or_default().to_owned(),
        plt_hook32: None,
        mode: MODE_AUTO.to_owned(),
        linker: linker_default(),
        debugdata: debugdata_choices
            .first()
            .cloned()
            .unwrap_or_default()
            .to_owned(),
        disable_zn: DISABLE_ZN_TRUE.to_owned(),
        hot_update: HOT_UPDATE_FALSE.to_owned(),
        plugin_updates: plugin_updates_default(),
        chain_inline_hook: chain_inline_hook_default(),
        builtin_zygisk: builtin_zygisk_default(),
        isolate_zygote_next: isolate_zygote_next_default(),
        anonymous_memory: anonymous_memory_default(),
        inject_zygote: inject_zygote_default(),
        inject_zygote_secondary: inject_zygote_default(),
        denylist_policy: denylist_policy_default(),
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
    if option_in(&linker_choices, &stored.linker) {
        config.linker = stored.linker;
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
    if option_in(&plugin_updates_options(), &stored.plugin_updates) {
        config.plugin_updates = stored.plugin_updates;
    }
    if option_in(&chain_inline_hook_options(), &stored.chain_inline_hook) {
        config.chain_inline_hook = stored.chain_inline_hook;
    }
    if option_in(&builtin_zygisk_options(), &stored.builtin_zygisk) {
        config.builtin_zygisk = stored.builtin_zygisk;
    }
    if option_in(&isolate_zygote_next_options(), &stored.isolate_zygote_next) {
        config.isolate_zygote_next = stored.isolate_zygote_next;
    }
    if option_in(&anonymous_memory_options(), &stored.anonymous_memory) {
        config.anonymous_memory = stored.anonymous_memory;
    }
    if option_in(&inject_zygote_options(), &stored.inject_zygote) {
        config.inject_zygote = stored.inject_zygote;
    }
    if option_in(&inject_zygote_options(), &stored.inject_zygote_secondary) {
        config.inject_zygote_secondary = stored.inject_zygote_secondary;
    }
    if option_in(&denylist_policy_options(), &stored.denylist_policy) {
        config.denylist_policy = stored.denylist_policy;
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
        "mode={}\nlinker={}\ndebugdata={}\ndisable_zn={}\nhot_update={}\nplugin_updates={}\nchain_inline_hook={}\nbuiltin_zygisk={}\nisolate_zygote_next={}\nanonymous_memory={}\ninject_zygote={}\ninject_zygote_secondary={}\ndenylist_policy={}\n",
        config.mode,
        config.linker,
        config.debugdata,
        config.disable_zn,
        config.hot_update,
        config.plugin_updates,
        config.chain_inline_hook,
        config.builtin_zygisk,
        config.isolate_zygote_next,
        config.anonymous_memory,
        config.inject_zygote,
        config.inject_zygote_secondary,
        config.denylist_policy
    ));
    contents
}

struct StoredConfig {
    inline_hook: String,
    inline_hook32: String,
    plt_hook: String,
    plt_hook32: String,
    mode: String,
    linker: String,
    debugdata: String,
    disable_zn: String,
    hot_update: String,
    plugin_updates: String,
    chain_inline_hook: String,
    builtin_zygisk: String,
    isolate_zygote_next: String,
    anonymous_memory: String,
    inject_zygote: String,
    inject_zygote_secondary: String,
    denylist_policy: String,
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
        linker: String::new(),
        debugdata: String::new(),
        disable_zn: String::new(),
        hot_update: String::new(),
        plugin_updates: String::new(),
        chain_inline_hook: String::new(),
        builtin_zygisk: String::new(),
        isolate_zygote_next: String::new(),
        anonymous_memory: String::new(),
        inject_zygote: String::new(),
        inject_zygote_secondary: String::new(),
        denylist_policy: String::new(),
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
            "linker" => stored.linker = value.to_owned(),
            "debugdata" => stored.debugdata = value.to_owned(),
            "disable_zn" => stored.disable_zn = value.to_owned(),
            "hot_update" => stored.hot_update = value.to_owned(),
            "plugin_updates" => stored.plugin_updates = value.to_owned(),
            "chain_inline_hook" => stored.chain_inline_hook = value.to_owned(),
            "builtin_zygisk" => stored.builtin_zygisk = value.to_owned(),
            "isolate_zygote_next" => stored.isolate_zygote_next = value.to_owned(),
            "anonymous_memory" => stored.anonymous_memory = value.to_owned(),
            "inject_zygote" => stored.inject_zygote = value.to_owned(),
            "inject_zygote_secondary" => stored.inject_zygote_secondary = value.to_owned(),
            "denylist_policy" => stored.denylist_policy = value.to_owned(),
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
            linker: LINKER_DYNAMIC.to_owned(),
            debugdata: DEBUGDATA_LZMA.to_owned(),
            disable_zn: DISABLE_ZN_TRUE.to_owned(),
            hot_update: HOT_UPDATE_FALSE.to_owned(),
            plugin_updates: plugin_updates_default(),
            chain_inline_hook: chain_inline_hook_default(),
            builtin_zygisk: builtin_zygisk_default(),
            isolate_zygote_next: isolate_zygote_next_default(),
            anonymous_memory: anonymous_memory_default(),
            inject_zygote: inject_zygote_default(),
            inject_zygote_secondary: inject_zygote_default(),
            denylist_policy: denylist_policy_default(),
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
    fn anonymous_memory_defaults_off_and_round_trips() {
        let mut config = defaults();
        assert_eq!(config.anonymous_memory, ANONYMOUS_MEMORY_FALSE);
        assert_eq!(
            HookConfig::options("anonymous-memory"),
            Some(anonymous_memory_options())
        );
        config.set("anonymous-memory", ANONYMOUS_MEMORY_TRUE);
        assert_eq!(
            config.report().anonymous_memory.value,
            ANONYMOUS_MEMORY_TRUE
        );
        let persisted = effective_from(Some(parse_file(&file_contents(&config))));
        assert_eq!(persisted.anonymous_memory, ANONYMOUS_MEMORY_TRUE);
    }

    #[test]
    fn isolate_zygote_next_defaults_off_and_round_trips() {
        let mut config = defaults();
        assert_eq!(config.isolate_zygote_next, ISOLATE_ZYGOTE_NEXT_FALSE);
        assert_eq!(
            HookConfig::options("isolate-zygote-next"),
            Some(isolate_zygote_next_options())
        );
        config.set("isolate-zygote-next", ISOLATE_ZYGOTE_NEXT_TRUE);
        assert_eq!(
            config.report().isolate_zygote_next.value,
            ISOLATE_ZYGOTE_NEXT_TRUE
        );
        let persisted = effective_from(Some(parse_file(&file_contents(&config))));
        assert_eq!(persisted.isolate_zygote_next, ISOLATE_ZYGOTE_NEXT_TRUE);
    }

    #[test]
    fn zygote_injection_defaults_on_and_round_trips() {
        let mut config = defaults();
        assert_eq!(config.inject_zygote, INJECT_ZYGOTE_TRUE);
        assert_eq!(config.inject_zygote_secondary, INJECT_ZYGOTE_TRUE);
        assert_eq!(
            HookConfig::options("inject-zygote"),
            Some(inject_zygote_options())
        );
        assert_eq!(
            HookConfig::options("inject-zygote-secondary"),
            Some(inject_zygote_options())
        );
        config.set("inject-zygote", INJECT_ZYGOTE_FALSE);
        config.set("inject-zygote-secondary", INJECT_ZYGOTE_FALSE);
        assert_eq!(config.report().inject_zygote.value, INJECT_ZYGOTE_FALSE);
        assert_eq!(
            config.report().inject_zygote_secondary.value,
            INJECT_ZYGOTE_FALSE
        );
        let persisted = effective_from(Some(parse_file(&file_contents(&config))));
        assert_eq!(persisted.inject_zygote, INJECT_ZYGOTE_FALSE);
        assert_eq!(persisted.inject_zygote_secondary, INJECT_ZYGOTE_FALSE);
    }

    #[test]
    fn denylist_policy_defaults_disabled_and_round_trips() {
        let mut config = defaults();
        assert_eq!(config.denylist_policy, DENYLIST_DISABLED);
        assert_eq!(
            HookConfig::options("denylist-policy"),
            Some(denylist_policy_options())
        );
        config.set("denylist-policy", DENYLIST_ENFORCED);
        assert_eq!(config.report().denylist_policy.value, DENYLIST_ENFORCED);
        let persisted = effective_from(Some(parse_file(&file_contents(&config))));
        assert_eq!(persisted.denylist_policy, DENYLIST_ENFORCED);
        config.set("denylist-policy", DENYLIST_UMOUNT_ONLY);
        assert_eq!(config.report().denylist_policy.value, DENYLIST_UMOUNT_ONLY);
    }

    #[test]
    fn plugin_updates_survive_file_and_json_snapshots() {
        let mut config = defaults();
        assert_eq!(config.plugin_updates, "false");
        config.set("plugin-updates", "true");
        assert_eq!(config.report().plugin_updates.value, "true");
        let persisted = effective_from(Some(parse_file(&file_contents(&config))));
        assert_eq!(persisted.plugin_updates, "true");
        let mut json = serde_json::to_value(&config).unwrap();
        assert_eq!(json["plugin-updates"], "true");
        json.as_object_mut().unwrap().remove("plugin-updates");
        let older: HookConfig = serde_json::from_value(json).unwrap();
        assert_eq!(older.plugin_updates, "false");
        let diff = crate::config_diff::compare(older, &config, HookConfig::stored_options).unwrap();
        assert!(diff.changes.contains_key("plugin-updates"));
    }

    #[test]
    fn chained_inline_hook_defaults_off_and_round_trips() {
        let mut config = defaults();
        assert_eq!(config.chain_inline_hook, CHAIN_INLINE_HOOK_FALSE);
        assert_eq!(
            HookConfig::options("chain-inline-hook"),
            Some(chain_inline_hook_options())
        );
        config.set("chain-inline-hook", CHAIN_INLINE_HOOK_TRUE);
        assert_eq!(config.report().chain_inline_hook.value, "true");
        let persisted = effective_from(Some(parse_file(&file_contents(&config))));
        assert_eq!(persisted.chain_inline_hook, CHAIN_INLINE_HOOK_TRUE);
    }

    #[test]
    fn linker_defaults_dynamic_and_round_trips() {
        let mut config = defaults();
        assert_eq!(config.linker, LINKER_DYNAMIC);
        assert_eq!(
            linker_options_for("arm64-v8a", 25),
            vec![LINKER_DYNAMIC, LINKER_CSOLOADER]
        );
        assert_eq!(
            linker_options_for("arm64-v8a", 26),
            vec![LINKER_DYNAMIC, LINKER_CSOLOADER, LINKER_YUKILINKER]
        );
        assert_eq!(linker_options_for("riscv64", 36), vec![LINKER_DYNAMIC]);
        assert_eq!(
            linker_options_for("riscv64", 37),
            vec![LINKER_DYNAMIC, LINKER_YUKILINKER]
        );
        assert_eq!(linker_options_for("mips64", 37), vec![LINKER_DYNAMIC]);
        assert_eq!(linker_options_for("armeabi", 37), vec![LINKER_DYNAMIC]);
        for value in [LINKER_DYNAMIC, LINKER_CSOLOADER, LINKER_YUKILINKER] {
            config.set("linker", value);
            assert_eq!(parse_file(&file_contents(&config)).linker, value);
        }
    }

    #[test]
    fn old_config_and_snapshot_default_to_dynamic_linker() {
        let old = parse_file("mode=auto\ndebugdata=lzma\n");
        assert_eq!(effective_from(Some(old)).linker, LINKER_DYNAMIC);

        let mut snapshot = serde_json::to_value(defaults()).unwrap();
        snapshot.as_object_mut().unwrap().remove("linker");
        let old_snapshot: HookConfig = serde_json::from_value(snapshot).unwrap();
        assert_eq!(old_snapshot.linker, LINKER_DYNAMIC);
    }

    #[test]
    fn missing_plugins_offer_only_disable() {
        assert_eq!(inline_hook_options_for("invalid-abi"), vec!["disable"]);
        assert_eq!(plt_hook_options_for("invalid-abi"), vec!["disable"]);
    }
}
