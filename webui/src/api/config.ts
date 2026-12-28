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

import { apiBinary, execJson, shellQuote } from "./ksu";

export interface HookEngineEntry {
  value: string;
  options: string[];
}

export interface HookConfig {
  inlineHook: HookEngineEntry;
  inlineHook32?: HookEngineEntry;
  pltHook: HookEngineEntry;
  pltHook32?: HookEngineEntry;
  mode: HookEngineEntry;
  linker: HookEngineEntry;
  debugdata: HookEngineEntry;
  disableZn: HookEngineEntry;
  hotUpdate: HookEngineEntry;
  pluginUpdates: HookEngineEntry;
  chainInlineHook: HookEngineEntry;
  builtinZygisk: HookEngineEntry;
  isolateZygoteNext: HookEngineEntry;
  anonymousMemory: HookEngineEntry;
  injectZygote: HookEngineEntry;
  injectZygoteSecondary: HookEngineEntry;
  denylistPolicy: HookEngineEntry;
}

export type HookKind =
  | "inline"
  | "inline32"
  | "plt"
  | "plt32"
  | "mode"
  | "linker"
  | "debugdata"
  | "disable-zn"
  | "hot-update"
  | "plugin-updates"
  | "chain-inline-hook"
  | "builtin-zygisk"
  | "isolate-zygote-next"
  | "anonymous-memory"
  | "inject-zygote"
  | "inject-zygote-secondary"
  | "denylist-policy";

function isHookEngineEntry(value: unknown): value is HookEngineEntry {
  if (typeof value !== "object" || value === null) return false;
  const entry = value as { value?: unknown; options?: unknown };
  return (
    typeof entry.value === "string" &&
    Array.isArray(entry.options) &&
    entry.options.every((option) => typeof option === "string")
  );
}

interface LegacyHookConfig {
  inlineHook: HookEngineEntry;
  inlineHook32?: HookEngineEntry;
  pltHook: HookEngineEntry;
  pltHook32?: HookEngineEntry;
  mode: HookEngineEntry;
  linker?: HookEngineEntry;
  debugdata: HookEngineEntry;
  disableZn?: HookEngineEntry;
  hotUpdate?: HookEngineEntry;
  pluginUpdates?: HookEngineEntry;
  chainInlineHook?: HookEngineEntry;
  builtinZygisk?: HookEngineEntry;
  isolateZygoteNext?: HookEngineEntry;
  anonymousMemory?: HookEngineEntry;
  injectZygote?: HookEngineEntry;
  injectZygoteSecondary?: HookEngineEntry;
  denylistPolicy?: HookEngineEntry;
}

const DEFAULT_DISABLE_ZN: HookEngineEntry = {
  value: "true",
  options: ["true", "false"],
};

const DEFAULT_HOT_UPDATE: HookEngineEntry = {
  value: "false",
  options: ["true", "false"],
};

const DEFAULT_CHAIN_INLINE_HOOK: HookEngineEntry = {
  value: "false",
  options: ["true", "false"],
};

const DEFAULT_BUILTIN_ZYGISK: HookEngineEntry = {
  value: "false",
  options: ["true", "false"],
};

const DEFAULT_ISOLATE_ZYGOTE_NEXT: HookEngineEntry = {
  value: "false",
  options: ["true", "false"],
};

const DEFAULT_ANONYMOUS_MEMORY: HookEngineEntry = {
  value: "false",
  options: ["true", "false"],
};

const DEFAULT_INJECT_ZYGOTE: HookEngineEntry = {
  value: "true",
  options: ["true", "false"],
};

const DEFAULT_DENYLIST_POLICY: HookEngineEntry = {
  value: "disabled",
  options: ["disabled", "enforced", "umount_only"],
};

const DEFAULT_LINKER: HookEngineEntry = {
  value: "dynamic",
  options: ["dynamic", "csoloader", "yukilinker"],
};

function isHookConfig(value: unknown): value is LegacyHookConfig {
  if (typeof value !== "object" || value === null) return false;
  const config = value as Record<string, unknown>;
  return (
    isHookEngineEntry(config.inlineHook) &&
    (config.inlineHook32 === undefined ||
      isHookEngineEntry(config.inlineHook32)) &&
    isHookEngineEntry(config.pltHook) &&
    (config.pltHook32 === undefined || isHookEngineEntry(config.pltHook32)) &&
    isHookEngineEntry(config.mode) &&
    (config.linker === undefined || isHookEngineEntry(config.linker)) &&
    isHookEngineEntry(config.debugdata) &&
    (config.disableZn === undefined || isHookEngineEntry(config.disableZn)) &&
    (config.hotUpdate === undefined || isHookEngineEntry(config.hotUpdate)) &&
    (config.pluginUpdates === undefined ||
      isHookEngineEntry(config.pluginUpdates)) &&
    (config.chainInlineHook === undefined ||
      isHookEngineEntry(config.chainInlineHook)) &&
    (config.builtinZygisk === undefined ||
      isHookEngineEntry(config.builtinZygisk)) &&
    (config.isolateZygoteNext === undefined ||
      isHookEngineEntry(config.isolateZygoteNext)) &&
    (config.anonymousMemory === undefined ||
      isHookEngineEntry(config.anonymousMemory)) &&
    (config.injectZygote === undefined ||
      isHookEngineEntry(config.injectZygote)) &&
    (config.injectZygoteSecondary === undefined ||
      isHookEngineEntry(config.injectZygoteSecondary)) &&
    (config.denylistPolicy === undefined ||
      isHookEngineEntry(config.denylistPolicy))
  );
}

function parseHookConfig(raw: unknown): HookConfig {
  if (!isHookConfig(raw)) throw new Error("unexpected config response");
  return {
    inlineHook: raw.inlineHook,
    inlineHook32: raw.inlineHook32,
    pltHook: raw.pltHook,
    pltHook32: raw.pltHook32,
    mode: raw.mode,
    linker: raw.linker ?? DEFAULT_LINKER,
    debugdata: raw.debugdata,
    disableZn: raw.disableZn ?? DEFAULT_DISABLE_ZN,
    hotUpdate: raw.hotUpdate ?? DEFAULT_HOT_UPDATE,
    pluginUpdates: raw.pluginUpdates ?? DEFAULT_HOT_UPDATE,
    chainInlineHook: raw.chainInlineHook ?? DEFAULT_CHAIN_INLINE_HOOK,
    builtinZygisk: raw.builtinZygisk ?? DEFAULT_BUILTIN_ZYGISK,
    isolateZygoteNext: raw.isolateZygoteNext ?? DEFAULT_ISOLATE_ZYGOTE_NEXT,
    anonymousMemory: raw.anonymousMemory ?? DEFAULT_ANONYMOUS_MEMORY,
    injectZygote: raw.injectZygote ?? DEFAULT_INJECT_ZYGOTE,
    injectZygoteSecondary: raw.injectZygoteSecondary ?? DEFAULT_INJECT_ZYGOTE,
    denylistPolicy: raw.denylistPolicy ?? DEFAULT_DENYLIST_POLICY,
  };
}

export async function getHookConfig(): Promise<HookConfig> {
  return parseHookConfig(
    await execJson<unknown>(`${apiBinary()} --ctl config`),
  );
}

export async function setHookConfig(
  kind: HookKind,
  value: string,
): Promise<HookConfig> {
  return parseHookConfig(
    await execJson<unknown>(
      `${apiBinary()} --ctl config-set ${shellQuote(kind)} ${shellQuote(value)}`,
    ),
  );
}
