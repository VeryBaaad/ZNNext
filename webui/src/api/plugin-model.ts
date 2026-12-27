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

export interface HookPlugin {
  id: string;
  kind: "inline" | "plt";
  abi: string;
  lib: string;
  name: string;
  versionCode: number;
  repository: string;
  license: string;
  updateUrl?: string;
}

export const CURL_MISSING_MARKER = "ZNN_CURL_MISSING";

export function isCurlMissing(error: unknown): boolean {
  // The bridge includes the command itself, which also contains the marker.
  return (
    error instanceof Error &&
    error.message.split(/\r?\n/).includes(CURL_MISSING_MARKER)
  );
}

export interface PluginRelease {
  version: string;
  versionCode: number;
  libUrl: Partial<
    Record<AndroidAbi, Partial<Record<HookPlugin["kind"], string>>>
  >;
  changelog?: string;
}

const ANDROID_ABIS = [
  "arm64-v8a",
  "armeabi-v7a",
  "armeabi",
  "x86_64",
  "x86",
  "riscv64",
  "mips64",
  "mips",
] as const;

type AndroidAbi = (typeof ANDROID_ABIS)[number];

function isAndroidAbi(value: string): value is AndroidAbi {
  return (ANDROID_ABIS as readonly string[]).includes(value);
}

export function httpsUrl(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 4096) return null;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password
      ? url.href
      : null;
  } catch {
    return null;
  }
}

export function repositoryLink(repository: string): string | null {
  return httpsUrl(repository.replace(/\.git\/?$/, ""));
}

export function pluginKey(plugin: HookPlugin): string {
  return `${plugin.abi}/${plugin.lib}`;
}

export function parsePlugins(raw: unknown): HookPlugin[] {
  if (!Array.isArray(raw)) throw new Error("unexpected plugins response");
  const seen = new Set<string>();
  return raw.map((value) => {
    if (typeof value !== "object" || value === null) {
      throw new Error("invalid plugin metadata");
    }
    const plugin = value as HookPlugin;
    if (
      typeof plugin.id !== "string" ||
      !/^[a-z0-9]{1,48}$/.test(plugin.id) ||
      (plugin.kind !== "inline" && plugin.kind !== "plt") ||
      !/^(arm64-v8a|armeabi-v7a|armeabi|x86_64|x86|riscv64|mips64|mips)$/.test(
        plugin.abi,
      ) ||
      plugin.lib !== `lib${plugin.kind}_${plugin.id}.so` ||
      typeof plugin.name !== "string" ||
      !plugin.name.trim() ||
      plugin.name.length > 128 ||
      !Number.isSafeInteger(plugin.versionCode) ||
      plugin.versionCode <= 0 ||
      typeof plugin.repository !== "string" ||
      !plugin.repository ||
      plugin.repository.length > 4096 ||
      typeof plugin.license !== "string" ||
      !plugin.license.trim() ||
      plugin.license.length > 512 ||
      /[\u0000-\u001f\u007f-\u009f]/.test(plugin.license) ||
      (plugin.updateUrl !== undefined && !httpsUrl(plugin.updateUrl)) ||
      seen.has(pluginKey(plugin))
    )
      throw new Error("invalid plugin metadata");
    seen.add(pluginKey(plugin));
    return plugin;
  });
}

export function parsePluginRelease(raw: unknown): PluginRelease {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw))
    throw new Error("invalid update JSON");
  const release = raw as PluginRelease;
  if (
    typeof release.version !== "string" ||
    !release.version.trim() ||
    release.version.length > 128 ||
    !Number.isSafeInteger(release.versionCode) ||
    release.versionCode <= 0 ||
    typeof release.libUrl !== "object" ||
    release.libUrl === null ||
    Array.isArray(release.libUrl) ||
    !Object.keys(release.libUrl).length ||
    (release.changelog !== undefined && !httpsUrl(release.changelog))
  )
    throw new Error("invalid update JSON");
  const libUrl: PluginRelease["libUrl"] = {};
  for (const [abi, libraries] of Object.entries(release.libUrl)) {
    if (
      !isAndroidAbi(abi) ||
      typeof libraries !== "object" ||
      libraries === null ||
      Array.isArray(libraries) ||
      !Object.keys(libraries).length
    )
      throw new Error("invalid update JSON");
    const urls: Partial<Record<HookPlugin["kind"], string>> = {};
    for (const [kind, value] of Object.entries(libraries)) {
      const url = httpsUrl(value);
      if ((kind !== "inline" && kind !== "plt") || !url)
        throw new Error("invalid update JSON");
      urls[kind] = url;
    }
    libUrl[abi] = urls;
  }
  return {
    version: release.version,
    versionCode: release.versionCode,
    libUrl,
    ...(release.changelog === undefined
      ? {}
      : { changelog: httpsUrl(release.changelog)! }),
  };
}

export function pluginLibraryUrl(
  plugin: HookPlugin,
  release: PluginRelease,
): string | null {
  return isAndroidAbi(plugin.abi)
    ? httpsUrl(release.libUrl[plugin.abi]?.[plugin.kind])
    : null;
}

export function pluginOptionLabel(
  kind: string,
  id: string,
  plugins: HookPlugin[],
  primaryAbi?: string,
  abilist?: string,
): string {
  const isSecondary = kind.endsWith("32");
  const engineKind = kind.startsWith("inline") ? "inline" : "plt";
  const secondaryAbi = abilist
    ?.split(",")
    .find((abi) =>
      ["armeabi-v7a", "armeabi", "x86", "mips"].includes(abi.trim()),
    )
    ?.trim();
  const targetAbi = isSecondary ? secondaryAbi : primaryAbi;
  const candidates = plugins.filter(
    (plugin) => plugin.kind === engineKind && plugin.id === id,
  );
  const match = targetAbi
    ? candidates.find((plugin) => plugin.abi === targetAbi)
    : candidates.find(
        (plugin) =>
          !isSecondary ||
          ["armeabi-v7a", "armeabi", "x86", "mips"].includes(plugin.abi),
      );
  return match ? `${match.name} (${id})` : id;
}
