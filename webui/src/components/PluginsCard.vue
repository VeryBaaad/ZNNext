<script setup lang="ts">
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

import { ref } from "vue";

import {
  isCurlMissing,
  pluginKey,
  repositoryLink,
  type HookPlugin,
} from "../api/plugin-model";
import { useAppActions } from "../composables/app-actions";
import { t } from "../i18n";

const {
  plugins,
  pluginReleases,
  pluginUpdateErrors,
  checkingPluginUpdates,
  retryPluginUpdate,
  updatingPlugin,
  updatePlugin,
} = useAppActions();
const expanded = ref(new Set<string>());
const feedback = ref("");
const failed = ref(false);

function toggle(plugin: HookPlugin): void {
  const key = pluginKey(plugin);
  const next = new Set(expanded.value);
  if (next.has(key)) next.delete(key);
  else next.add(key);
  expanded.value = next;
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
</script>

<template>
  <section class="plugins-card" aria-labelledby="plugins-title">
    <h2 id="plugins-title">{{ t("plugins.title") }}</h2>
    <p v-if="plugins?.length === 0" class="plugins-empty">
      {{ t("plugins.empty") }}
    </p>
    <article
      v-for="plugin in plugins ?? []"
      :key="pluginKey(plugin)"
      class="plugin"
    >
      <div class="plugin-heading">
        <button
          class="plugin-expand"
          type="button"
          :aria-expanded="expanded.has(pluginKey(plugin))"
          @click="toggle(plugin)"
        >
          <span class="plugin-label">
            <span class="plugin-name">{{ plugin.name }} ({{ plugin.id }})</span>
            <span class="plugin-abi"
              >{{ plugin.kind === "inline" ? "Inline" : "PLT" }} ·
              {{ plugin.abi }}</span
            >
          </span>
          <span
            class="plugin-chevron"
            :class="{ expanded: expanded.has(pluginKey(plugin)) }"
            aria-hidden="true"
            >⌄</span
          >
        </button>
        <button
          v-if="pluginReleases[pluginKey(plugin)]"
          class="plugin-update"
          type="button"
          :disabled="updatingPlugin !== null"
          :aria-label="
            t('plugins.updateLabel', {
              name: plugin.name,
              version: pluginReleases[pluginKey(plugin)]!.versionCode,
            })
          "
          @click="install(plugin)"
        >
          {{
            updatingPlugin === pluginKey(plugin)
              ? t("plugins.updating")
              : t("plugins.update")
          }}
        </button>
      </div>
      <div
        v-if="pluginUpdateErrors[pluginKey(plugin)]"
        class="plugin-check-error"
      >
        <span role="status">{{
          t(`plugins.${pluginUpdateErrors[pluginKey(plugin)]}`)
        }}</span>
        <button
          type="button"
          :disabled="checkingPluginUpdates.includes(plugin.updateUrl ?? '')"
          @click="retryPluginUpdate(plugin)"
        >
          {{ t("refresh.retry") }}
        </button>
      </div>
      <dl v-if="expanded.has(pluginKey(plugin))" class="plugin-details">
        <dt>Name:</dt>
        <dd>{{ plugin.name }}</dd>
        <dt>Lib:</dt>
        <dd>{{ plugin.lib }}</dd>
        <dt>Version:</dt>
        <dd>{{ plugin.versionCode }}</dd>
        <dt>License:</dt>
        <dd>{{ plugin.license }}</dd>
        <dt>Repository:</dt>
        <dd>
          <a
            v-if="repositoryLink(plugin.repository)"
            :href="repositoryLink(plugin.repository)!"
            target="_blank"
            rel="noopener noreferrer"
            >{{ plugin.repository }}</a
          >
          <span v-else>{{ plugin.repository }}</span>
        </dd>
      </dl>
    </article>
    <p
      v-if="feedback"
      role="status"
      class="plugin-feedback"
      :class="{ failed }"
    >
      {{ feedback }}
    </p>
  </section>
</template>

<style scoped>
.plugins-card {
  --plugin-surface: var(--md-sys-color-surface-container, #f3f0f4);
  --plugin-text: var(--md-sys-color-on-surface, #242127);
  --plugin-muted: var(--md-sys-color-on-surface-variant, #625d66);
  --plugin-primary: var(--md-sys-color-primary, #6750a4);
  border-radius: 24px;
  background: var(--plugin-surface);
  color: var(--plugin-text);
  overflow: hidden;
}
h2 {
  margin: 0;
  padding: 20px 20px 8px;
  font-size: 1.125rem;
  font-weight: 600;
}
.plugin + .plugin {
  border-block-start: 1px solid
    color-mix(in srgb, var(--plugin-muted) 14%, transparent);
}
.plugin-heading {
  display: flex;
  align-items: center;
  gap: 8px;
  padding-inline-end: 16px;
}
button {
  font: inherit;
  cursor: pointer;
}
.plugin-expand {
  display: flex;
  align-items: center;
  flex: 1;
  min-width: 0;
  gap: 12px;
  padding: 16px 20px;
  border: 0;
  text-align: start;
  color: inherit;
  background: transparent;
}
.plugin-label {
  display: flex;
  flex-direction: column;
  min-width: 0;
  gap: 4px;
}
.plugin-name {
  font-weight: 550;
  overflow-wrap: anywhere;
}
.plugin-abi {
  color: var(--plugin-muted);
  font-size: 0.8125rem;
}
.plugin-chevron {
  margin-inline-start: auto;
  flex: none;
  font-size: 1.5rem;
  line-height: 1;
  transition: transform 150ms;
}
.plugin-chevron.expanded {
  transform: rotate(180deg);
}
.plugin-update {
  min-height: 40px;
  border: 0;
  border-radius: 20px;
  padding: 8px 14px;
  color: var(--plugin-primary);
  background: color-mix(in srgb, var(--plugin-primary) 12%, transparent);
  flex: none;
}
.plugin-update:disabled {
  opacity: 0.55;
  cursor: wait;
}
button:focus-visible,
a:focus-visible {
  outline: 2px solid var(--plugin-primary);
  outline-offset: -2px;
}
.plugin-details {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  gap: 8px 12px;
  margin: 0;
  padding: 0 20px 20px;
  font-size: 0.875rem;
  line-height: 1.5;
}
dt {
  color: var(--plugin-muted);
}
dd {
  margin: 0;
  overflow-wrap: anywhere;
}
a {
  color: var(--plugin-primary);
}
.plugins-empty,
.plugin-feedback {
  margin: 0;
  padding: 12px 20px 20px;
  line-height: 1.5;
  color: var(--plugin-muted);
}
.plugin-check-error {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 0 20px 16px;
  color: var(--md-sys-color-error, #ba1a1a);
  font-size: 0.8125rem;
  line-height: 1.5;
}
.plugin-check-error span {
  flex: 1;
}
.plugin-check-error button {
  border: 0;
  background: transparent;
  color: var(--plugin-primary);
  min-height: 40px;
  padding: 8px;
  flex: none;
}
.plugin-check-error button:disabled {
  opacity: 0.5;
  cursor: wait;
}
.plugin-feedback.failed {
  color: var(--md-sys-color-error, #ba1a1a);
}
:global(.znn-miuix .plugins-card) {
  --plugin-surface: var(--m-color-surface-container);
  --plugin-text: var(--m-color-on-surface-container);
  --plugin-muted: var(--m-color-on-surface-variant-summary);
  --plugin-primary: var(--m-color-primary);
  border-radius: var(--m-radius-md);
}
:global(.znn-zn .plugins-card) {
  --plugin-surface: var(--zn-card);
  --plugin-text: var(--zn-text);
  --plugin-muted: var(--zn-text-muted);
  --plugin-primary: var(--zn-accent);
  border-radius: 16px;
  border: 1px solid var(--zn-hairline);
}
:global(.znn-ios .plugins-card) {
  --plugin-surface: #fff;
  --plugin-text: #111;
  --plugin-muted: #6e6e73;
  --plugin-primary: #007aff;
  margin-left: calc(var(--k-safe-area-left, 0px) + 16px);
  margin-right: calc(var(--k-safe-area-right, 0px) + 16px);
  border-radius: 24px;
}
:global(.znn-ios.dark .plugins-card) {
  --plugin-surface: #1c1c1e;
  --plugin-text: #f5f5f7;
  --plugin-muted: #98989d;
  --plugin-primary: #0a84ff;
}
</style>
