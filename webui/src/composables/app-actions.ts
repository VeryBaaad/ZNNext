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

import { inject, provide, type InjectionKey } from "vue";

import type { HookKind } from "../api/config";
import type { HookPlugin } from "../api/plugin-model";
import type { AppData } from "./use-app-data";

export interface AppActions {
  refresh: () => void;
  plugins: AppData["plugins"];
  pluginReleases: AppData["pluginReleases"];
  pluginUpdateErrors: AppData["pluginUpdateErrors"];
  checkingPluginUpdates: AppData["checkingPluginUpdates"];
  retryPluginUpdate: AppData["retryPluginUpdate"];
  updatingPlugin: AppData["updatingPlugin"];
  updatePlugin: (plugin: HookPlugin) => Promise<void>;
  hookOptionLabel: (kind: HookKind, id: string) => string;
  diagnosticSummary: () => string;
  sections: AppData["sections"];
  retrySection: AppData["retrySection"];
  applyHookConfig: (kind: HookKind, value: string) => Promise<string>;
  setModuleEnabled: (id: string, enabled: boolean) => Promise<void>;
  setDeclarationEnabled: AppData["setDeclarationEnabled"];
  reloadDeclaration: AppData["reloadDeclaration"];
}

const APP_ACTIONS: InjectionKey<AppActions> = Symbol("znn-app-actions");

export function provideAppActions(actions: AppActions): void {
  provide(APP_ACTIONS, actions);
}

export function useAppActions(): AppActions {
  const actions = inject(APP_ACTIONS);
  if (!actions) throw new Error("app actions were not provided");
  return actions;
}
