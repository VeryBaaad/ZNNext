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

import { reactive, ref, watch, type Ref } from "vue";
import { getPlugins, installPluginUpdate } from "../api/plugins";
import {
  pluginKey,
  pluginLibraryUrl,
  type HookPlugin,
  type PluginRelease,
} from "../api/plugin-model";
import {
  cachedPluginRelease,
  cachedPluginUpdateError,
  checkPluginUpdate,
  type PluginUpdateError,
} from "../api/plugin-updates";

import {
  getHookConfig,
  setHookConfig,
  type HookConfig,
  type HookKind,
} from "../api/config";
import { getDaemonStatus, type DaemonStatus } from "../api/daemon";
import { isKsuAvailable } from "../api/ksu";
import {
  getModules,
  getZygiskModules,
  reloadDeclaration as reloadDeclarationApi,
  setDeclarationEnabled as setDeclarationEnabledApi,
  setModuleEnabled as setModuleEnabledApi,
  type ZnnModule,
  type ZygiskModulesReport,
} from "../api/modules";
import { getSystemInfo, type SystemInfo } from "../api/system";

const DATA_SECTIONS = [
  "status",
  "system",
  "modules",
  "zygiskModules",
  "config",
  "plugins",
] as const;

export type DataSection = (typeof DATA_SECTIONS)[number];

interface SectionData {
  status: DaemonStatus;
  system: SystemInfo;
  modules: ZnnModule[];
  zygiskModules: ZygiskModulesReport;
  config: HookConfig;
  plugins: HookPlugin[];
}

interface SectionState {
  loading: boolean;
  failed: boolean;
  lastSuccess: number | null;
}

const readers: {
  [Section in DataSection]: () => Promise<SectionData[Section]>;
} = {
  status: getDaemonStatus,
  system: getSystemInfo,
  modules: getModules,
  zygiskModules: getZygiskModules,
  config: getHookConfig,
  plugins: getPlugins,
};

export interface AppData {
  ksuAvailable: boolean;
  status: Ref<DaemonStatus | null>;
  system: Ref<SystemInfo | null>;
  modules: Ref<ZnnModule[] | null>;
  zygiskModules: Ref<ZygiskModulesReport | null>;
  config: Ref<HookConfig | null>;
  plugins: Ref<HookPlugin[] | null>;
  pluginReleases: Ref<Record<string, PluginRelease>>;
  pluginUpdateErrors: Ref<Record<string, PluginUpdateError>>;
  checkingPluginUpdates: Ref<string[]>;
  retryPluginUpdate: (plugin: HookPlugin) => Promise<void>;
  updatingPlugin: Ref<string | null>;
  updatePlugin: (plugin: HookPlugin) => Promise<void>;
  loading: Ref<boolean>;
  sections: Record<DataSection, SectionState>;
  load: () => Promise<void>;
  retrySection: (section: DataSection) => Promise<void>;
  applyHookConfig: (kind: HookKind, value: string) => Promise<void>;
  setModuleEnabled: (id: string, enabled: boolean) => Promise<void>;
  setDeclarationEnabled: (
    id: string,
    library: string,
    service: string | undefined,
    enabled: boolean,
  ) => Promise<void>;
  reloadDeclaration: (
    id: string,
    library: string,
    service?: string,
  ) => Promise<void>;
}

export function useAppData(): AppData {
  const ksuAvailable = isKsuAvailable();
  const status = ref<DaemonStatus | null>(null);
  const system = ref<SystemInfo | null>(null);
  const modules = ref<ZnnModule[] | null>(null);
  const zygiskModules = ref<ZygiskModulesReport | null>(null);
  const config = ref<HookConfig | null>(null);
  const plugins = ref<HookPlugin[] | null>(null);
  const pluginReleases = ref<Record<string, PluginRelease>>({});
  const pluginUpdateErrors = ref<Record<string, PluginUpdateError>>({});
  const checkingPluginUpdates = ref<string[]>([]);
  const updatingPlugin = ref<string | null>(null);
  const data: { [Section in DataSection]: Ref<SectionData[Section] | null> } = {
    status,
    system,
    modules,
    zygiskModules,
    config,
    plugins,
  };
  const initialState: SectionState = {
    loading: ksuAvailable,
    failed: false,
    lastSuccess: null,
  };
  const sections = reactive({
    status: { ...initialState },
    system: { ...initialState },
    modules: { ...initialState },
    zygiskModules: { ...initialState },
    config: { ...initialState },
    plugins: { ...initialState },
  });
  const loading = ref(ksuAvailable);
  const requests = new Map<DataSection, Promise<void>>();
  let refreshing = false;
  let configWrite = Promise.resolve();

  function refreshPluginUpdateStates(installed: HookPlugin[]): void {
    const releases: Record<string, PluginRelease> = {};
    const errors: Record<string, PluginUpdateError> = {};
    for (const plugin of installed) {
      if (!plugin.updateUrl) continue;
      const release = cachedPluginRelease(plugin.updateUrl);
      const error = cachedPluginUpdateError(plugin.updateUrl);
      if (
        release &&
        release.versionCode > plugin.versionCode &&
        pluginLibraryUrl(plugin, release)
      )
        releases[pluginKey(plugin)] = release;
      if (error) errors[pluginKey(plugin)] = error;
    }
    pluginReleases.value = releases;
    pluginUpdateErrors.value = errors;
  }

  async function checkUpdates(urls: string[], force = false): Promise<void> {
    checkingPluginUpdates.value = [
      ...new Set([...checkingPluginUpdates.value, ...urls]),
    ];
    try {
      await Promise.all(urls.map((url) => checkPluginUpdate(url, force)));
      refreshPluginUpdateStates(plugins.value ?? []);
    } finally {
      checkingPluginUpdates.value = checkingPluginUpdates.value.filter(
        (url) => !urls.includes(url),
      );
    }
  }

  watch(
    [plugins, () => config.value?.pluginUpdates.value],
    ([installed, enabled]) => {
      refreshPluginUpdateStates(installed ?? []);
      if (enabled !== "true") return;
      const urls = [
        ...new Set(
          (installed ?? []).flatMap((plugin) =>
            plugin.updateUrl ? [plugin.updateUrl] : [],
          ),
        ),
      ];
      void checkUpdates(urls);
    },
  );

  async function retryPluginUpdate(plugin: HookPlugin): Promise<void> {
    if (plugin.updateUrl) await checkUpdates([plugin.updateUrl], true);
  }

  async function updatePlugin(plugin: HookPlugin): Promise<void> {
    if (updatingPlugin.value) return;
    const release = pluginReleases.value[pluginKey(plugin)];
    if (!release) throw new Error("no plugin update available");
    updatingPlugin.value = pluginKey(plugin);
    try {
      await installPluginUpdate(plugin, release);
      await Promise.all([retrySection("plugins"), retrySection("config")]);
    } finally {
      updatingPlugin.value = null;
    }
  }

  async function readSection<Section extends DataSection>(
    section: Section,
  ): Promise<void> {
    const state = sections[section];
    for (;;) {
      const write = configWrite;
      if (section === "config") {
        await write;
        if (write !== configWrite) continue;
      }

      try {
        const value = await readers[section]();
        if (section === "config" && write !== configWrite) continue;
        data[section].value = value;
        state.lastSuccess = Date.now();
        state.failed = false;
      } catch (error) {
        if (section === "config" && write !== configWrite) continue;
        console.warn(`[znn] ${section}:`, error);
        state.failed = true;
      }
      return;
    }
  }

  function retrySection(section: DataSection): Promise<void> {
    if (!ksuAvailable) return Promise.resolve();
    const pending = requests.get(section);
    if (pending) return pending;

    const request = Promise.resolve()
      .then(() => readSection(section))
      .finally(() => {
        requests.delete(section);
        sections[section].loading = false;
      });
    requests.set(section, request);
    sections[section].loading = true;
    return request;
  }

  async function load(): Promise<void> {
    if (!ksuAvailable || refreshing) return;
    refreshing = true;
    loading.value = true;
    try {
      await Promise.all(DATA_SECTIONS.map(retrySection));
    } finally {
      loading.value = false;
      refreshing = false;
    }
  }

  async function applyHookConfig(kind: HookKind, value: string): Promise<void> {
    const update = configWrite.then(async () => {
      config.value = await setHookConfig(kind, value);
      sections.config.lastSuccess = Date.now();
      sections.config.failed = false;
    });
    configWrite = update.catch(() => {});
    await update;
    if (kind === "mode" || kind === "builtin-zygisk") {
      const section = kind === "mode" ? "status" : "zygiskModules";
      await requests.get(section);
      await retrySection(section);
    }
  }

  async function setModuleEnabled(id: string, enabled: boolean): Promise<void> {
    await setModuleEnabledApi(id, enabled);
    await retrySection("modules");
  }

  async function setDeclarationEnabled(
    id: string,
    library: string,
    service: string | undefined,
    enabled: boolean,
  ): Promise<void> {
    await setDeclarationEnabledApi(id, library, service, enabled);
    await retrySection("modules");
  }

  async function reloadDeclaration(
    id: string,
    library: string,
    service?: string,
  ): Promise<void> {
    await reloadDeclarationApi(id, library, service);
    await retrySection("modules");
  }

  return {
    ksuAvailable,
    status,
    system,
    modules,
    zygiskModules,
    config,
    plugins,
    pluginReleases,
    pluginUpdateErrors,
    checkingPluginUpdates,
    retryPluginUpdate,
    updatingPlugin,
    updatePlugin,
    loading,
    sections,
    load,
    retrySection,
    applyHookConfig,
    setModuleEnabled,
    setDeclarationEnabled,
    reloadDeclaration,
  };
}
