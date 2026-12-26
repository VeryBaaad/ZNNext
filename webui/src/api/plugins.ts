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

import { apiBinary, execJson, execText, shellQuote } from "./ksu";
import {
  CURL_MISSING_MARKER,
  parsePluginRelease,
  parsePlugins,
  pluginLibraryUrl,
  type HookPlugin,
  type PluginRelease,
} from "./plugin-model";

export async function getPlugins(): Promise<HookPlugin[]> {
  return parsePlugins(await execJson<unknown>(`${apiBinary()} --ctl plugins`));
}

export async function installPluginUpdate(
  plugin: HookPlugin,
  release: PluginRelease,
): Promise<void> {
  parsePlugins([plugin]);
  const validated = parsePluginRelease(release);
  const libUrl = pluginLibraryUrl(plugin, validated);
  if (!libUrl || validated.versionCode <= plugin.versionCode)
    throw new Error("invalid plugin update");
  const script = [
    "set -eu",
    "umask 077",
    `command -v curl >/dev/null 2>&1 || { echo ${CURL_MISSING_MARKER} >&2; exit 127; }`,
    "plugin_lib=$(mktemp /data/local/tmp/znn-plugin.XXXXXX)",
    "trap 'rm -f \"$plugin_lib\"' EXIT HUP INT TERM",
    `curl --fail --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 --max-filesize 134217728 --output "$plugin_lib" ${shellQuote(libUrl)}`,
    `${apiBinary()} --ctl plugin-install "$plugin_lib" ${shellQuote(plugin.repository)} ${shellQuote(plugin.abi)} ${shellQuote(plugin.lib)} ${validated.versionCode}`,
  ].join("\n");
  await execText(script, 210_000);
}
