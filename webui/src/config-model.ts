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

import type { HookConfig, HookEngineEntry, HookKind } from "./api/config";
import { isActiveMode, type DaemonStatus } from "./api/daemon";
import { t } from "./i18n";
import { pluginOptionLabel, type HookPlugin } from "./api/plugin-model";
import type { SystemInfo } from "./api/system";

export interface HookRow {
  kind: HookKind;
  field: keyof HookConfig;
  labelKey: string;
  toggle?: boolean;
}

export const HOOK_ROWS: HookRow[] = [
  { kind: "inline", field: "inlineHook", labelKey: "config.inlineHook" },
  { kind: "inline32", field: "inlineHook32", labelKey: "config.inlineHook32" },
  { kind: "plt", field: "pltHook", labelKey: "config.pltHook" },
  { kind: "plt32", field: "pltHook32", labelKey: "config.pltHook32" },
  { kind: "mode", field: "mode", labelKey: "config.mode" },
  { kind: "linker", field: "linker", labelKey: "config.linker" },
  { kind: "debugdata", field: "debugdata", labelKey: "config.debugdata" },
  {
    kind: "hot-update",
    field: "hotUpdate",
    labelKey: "config.hotUpdate",
    toggle: true,
  },
  {
    kind: "plugin-updates",
    field: "pluginUpdates",
    labelKey: "config.pluginUpdates",
    toggle: true,
  },
  {
    kind: "chain-inline-hook",
    field: "chainInlineHook",
    labelKey: "config.chainInlineHook",
    toggle: true,
  },
  {
    kind: "disable-zn",
    field: "disableZn",
    labelKey: "config.disableZn",
    toggle: true,
  },
  {
    kind: "builtin-zygisk",
    field: "builtinZygisk",
    labelKey: "config.builtinZygisk",
    toggle: true,
  },
  {
    kind: "isolate-zygote-next",
    field: "isolateZygoteNext",
    labelKey: "config.isolateZygoteNext",
    toggle: true,
  },
  {
    kind: "anonymous-memory",
    field: "anonymousMemory",
    labelKey: "config.anonymousMemory",
    toggle: true,
  },
  {
    kind: "inject-zygote",
    field: "injectZygote",
    labelKey: "config.injectZygote",
    toggle: true,
  },
  {
    kind: "inject-zygote-secondary",
    field: "injectZygoteSecondary",
    labelKey: "config.injectZygoteSecondary",
    toggle: true,
  },
  {
    kind: "denylist-policy",
    field: "denylistPolicy",
    labelKey: "config.denylistPolicy",
  },
];

export const UI_ROW_LABEL_KEY = "config.uiStyle";

export function configRows<T>(
  config: HookConfig,
  map: (row: HookRow, entry: HookEngineEntry) => T,
  uiRow: T,
): T[] {
  const upper: T[] = [];
  const lower: T[] = [];
  for (const row of HOOK_ROWS) {
    const entry = config[row.field];
    if (!entry) continue;
    (row.toggle ? lower : upper).push(map(row, entry));
  }
  upper.push(uiRow);
  upper.push(...lower);
  return upper;
}

export function hookOptionLabel(
  kind: HookKind,
  id: string,
  plugins: HookPlugin[] = [],
  system?: SystemInfo | null,
): string {
  if (kind === "mode") return t(`config.mode.${id}`);
  if (kind === "linker") return t(`config.linker.${id}`);
  if (kind === "debugdata") return t(`config.debugdata.${id}`);
  if (kind === "disable-zn") return t(`config.disableZn.${id}`);
  if (kind === "hot-update") return t(`config.hotUpdate.${id}`);
  if (id === "disable") return t("config.disable");
  if (kind === "plugin-updates") return t(`config.pluginUpdates.${id}`);
  if (kind === "chain-inline-hook") return t(`config.chainInlineHook.${id}`);
  if (kind === "builtin-zygisk") return t(`config.builtinZygisk.${id}`);
  if (kind === "isolate-zygote-next")
    return t(`config.isolateZygoteNext.${id}`);
  if (kind === "anonymous-memory") return t(`config.anonymousMemory.${id}`);
  if (kind === "inject-zygote") return t(`config.injectZygote.${id}`);
  if (kind === "inject-zygote-secondary")
    return t(`config.injectZygoteSecondary.${id}`);
  if (kind === "denylist-policy") return t(`config.denylistPolicy.${id}`);
  return pluginOptionLabel(kind, id, plugins, system?.abi, system?.abilist);
}

export function activeModeLabel(
  status: DaemonStatus | null,
): string | undefined {
  return status?.running && isActiveMode(status.mode)
    ? hookOptionLabel("mode", status.mode)
    : undefined;
}

export function modeReasonText(
  status: DaemonStatus | null,
): string | undefined {
  return status?.running && status.modeReason
    ? t(`info.modeReason.${status.modeReason}`)
    : undefined;
}

export function modeSaveMessage(
  requested: string,
  status: DaemonStatus | null,
): string {
  if (status && !status.running) return t("config.modeSavedStopped");
  const mode = activeModeLabel(status);
  const reportedRequest = status?.requestedMode;
  if (!mode || (reportedRequest && reportedRequest !== requested)) {
    return t("config.modeSavedUnconfirmed");
  }
  const message = t("config.modeSavedCurrent", { mode });
  const reason = reportedRequest ? modeReasonText(status) : undefined;
  return reason ? `${message} ${reason}` : message;
}

export function uiModeLabel(mode: string): string {
  if (mode === "miuix") return t("ui.miuix");
  if (mode === "zn") return t("ui.zn");
  if (mode === "ios") return t("ui.ios");
  return t("ui.material");
}
