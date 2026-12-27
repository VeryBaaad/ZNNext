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

import { computed, reactive, ref } from "vue";

import {
  isCurlMissing,
  pluginKey,
  repositoryLink,
  type HookPlugin,
} from "../api/plugin-model";
import { t } from "../i18n";
import { useAppActions } from "./app-actions";

export function usePluginCard() {
  const {
    plugins,
    pluginReleases,
    pluginUpdateErrors,
    checkingPluginUpdates,
    updatingPlugin,
    retryPluginUpdate,
    updatePlugin,
  } = useAppActions();
  const expanded = reactive(new Set<string>());
  const feedback = ref("");
  const failed = ref(false);

  const entries = computed(() =>
    (plugins.value ?? []).map((plugin) => {
      const key = pluginKey(plugin);
      const title = `${plugin.name} (${plugin.id})`;
      const release = pluginReleases.value[key];
      const error = pluginUpdateErrors.value[key];
      return {
        key,
        plugin,
        title,
        summary: `${plugin.kind === "inline" ? "Inline" : "PLT"} · ${plugin.abi}`,
        fields: [
          { label: t("plugins.name"), value: title },
          { label: t("plugins.library"), value: plugin.lib },
          { label: t("info.version"), value: String(plugin.versionCode) },
          { label: t("plugins.license"), value: plugin.license },
          {
            label: t("plugins.repository"),
            value: plugin.repository,
            href: repositoryLink(plugin.repository),
          },
        ],
        updateLabel: release
          ? t("plugins.updateLabel", {
              name: plugin.name,
              version: release.versionCode,
            })
          : "",
        updateText: t(
          updatingPlugin.value === key ? "plugins.updating" : "plugins.update",
        ),
        error: error ? t(`plugins.${error}`) : "",
        checking: checkingPluginUpdates.value.includes(plugin.updateUrl ?? ""),
      };
    }),
  );

  function toggle(key: string): void {
    if (!expanded.delete(key)) expanded.add(key);
  }

  async function install(plugin: HookPlugin): Promise<void> {
    feedback.value = "";
    failed.value = false;
    try {
      await updatePlugin(plugin);
      feedback.value = t("plugins.updated");
    } catch (error) {
      console.warn("[znn] plugin-install:", error);
      failed.value = true;
      feedback.value = t(
        isCurlMissing(error) ? "plugins.curlMissing" : "plugins.updateFailed",
      );
    }
  }

  return {
    entries,
    expanded,
    toggle,
    updatingPlugin,
    retryPluginUpdate,
    install,
    feedback,
    failed,
  };
}
