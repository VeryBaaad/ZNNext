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

use std::collections::BTreeMap;
use std::io::{self, Read};

use serde::Serialize;

use crate::config::{self, HookConfig};

#[derive(Serialize)]
pub struct ConfigDiff {
    pub changes: BTreeMap<&'static str, Change>,
}

#[derive(Serialize)]
pub struct Change {
    from: Option<String>,
    to: Option<String>,
}

pub fn read_snapshot(command: &str, arguments: &[String]) -> Result<HookConfig, String> {
    let mut stdin = String::new();
    let json = match arguments {
        [] => {
            io::stdin()
                .read_to_string(&mut stdin)
                .map_err(|error| format!("cannot read configuration from stdin: {error}"))?;
            &stdin
        }
        [json] => json,
        _ => return Err(format!("usage: znnd --ctl {command} [JSON]")),
    };
    if !json.trim_start().starts_with('{') {
        return Err("expected a configuration JSON object".into());
    }
    serde_json::from_str(json).map_err(|error| format!("invalid configuration: {error}"))
}

pub fn compare(
    current: HookConfig,
    proposed: &HookConfig,
    options_for: fn(&str) -> Option<Vec<String>>,
) -> Result<ConfigDiff, String> {
    let fields = [
        (
            "inline",
            Some(current.inline_hook),
            Some(proposed.inline_hook.as_str()),
        ),
        (
            "inline32",
            current.inline_hook32,
            proposed.inline_hook32.as_deref(),
        ),
        (
            "plt",
            Some(current.plt_hook),
            Some(proposed.plt_hook.as_str()),
        ),
        ("plt32", current.plt_hook32, proposed.plt_hook32.as_deref()),
        ("mode", Some(current.mode), Some(proposed.mode.as_str())),
        (
            "linker",
            Some(current.linker),
            Some(proposed.linker.as_str()),
        ),
        (
            "debugdata",
            Some(current.debugdata),
            Some(proposed.debugdata.as_str()),
        ),
        (
            "disable-zn",
            Some(current.disable_zn),
            Some(proposed.disable_zn.as_str()),
        ),
        (
            "hot-update",
            Some(current.hot_update),
            Some(proposed.hot_update.as_str()),
        ),
        (
            "plugin-updates",
            Some(current.plugin_updates),
            Some(proposed.plugin_updates.as_str()),
        ),
        (
            "chain-inline-hook",
            Some(current.chain_inline_hook),
            Some(proposed.chain_inline_hook.as_str()),
        ),
        (
            "builtin-zygisk",
            Some(current.builtin_zygisk),
            Some(proposed.builtin_zygisk.as_str()),
        ),
        (
            "isolate-zygote-next",
            Some(current.isolate_zygote_next),
            Some(proposed.isolate_zygote_next.as_str()),
        ),
        (
            "anonymous-memory",
            Some(current.anonymous_memory),
            Some(proposed.anonymous_memory.as_str()),
        ),
        (
            "inject-zygote",
            Some(current.inject_zygote),
            Some(proposed.inject_zygote.as_str()),
        ),
        (
            "inject-zygote-secondary",
            Some(current.inject_zygote_secondary),
            Some(proposed.inject_zygote_secondary.as_str()),
        ),
        (
            "denylist-policy",
            Some(current.denylist_policy),
            Some(proposed.denylist_policy.as_str()),
        ),
    ];
    let mut changes = BTreeMap::new();
    for (key, from, to) in fields {
        if from.as_deref() == to {
            continue;
        }
        if let Some(value) = to {
            let options = options_for(key)
                .ok_or_else(|| format!("this device has no secondary 32-bit ABI for {key}"))?;
            if !config::option_in(&options, value) {
                return Err(format!("invalid {key} value {value:?} for this device"));
            }
        }
        changes.insert(
            key,
            Change {
                from,
                to: to.map(str::to_owned),
            },
        );
    }
    Ok(ConfigDiff { changes })
}
