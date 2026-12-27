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

import PluginValue from "../../components/PluginValue.vue";
import { usePluginCard } from "../../composables/use-plugin-card";
import { t } from "../../i18n";

const {
  entries,
  expanded,
  updatingPlugin,
  retryPluginUpdate,
  install,
  feedback,
  failed,
} = usePluginCard();
</script>

<template>
  <m3e-card variant="filled">
    <div slot="content" class="card-body">
      <div v-if="!entries.length" class="modules-empty">
        {{ t("plugins.empty") }}
      </div>
      <m3e-list v-else class="modules-list">
        <template v-for="entry in entries" :key="entry.key">
          <div class="plugin-row">
            <m3e-expandable-list-item
              :open="expanded.has(entry.key)"
              @opened="expanded.add(entry.key)"
              @closed="expanded.delete(entry.key)"
            >
              <span class="module-line"
                ><span class="module-name" :title="entry.title">{{
                  entry.title
                }}</span></span
              >
              <span slot="supporting-text">{{ entry.summary }}</span>
              <div slot="items" class="proc-list">
                <div
                  v-for="field in entry.fields"
                  :key="field.label"
                  class="proc-row"
                >
                  <span>{{ field.label }}</span>
                  <PluginValue :field="field" />
                </div>
              </div>
            </m3e-expandable-list-item>
            <m3e-button
              v-if="entry.updateLabel"
              variant="tonal"
              size="extra-small"
              :aria-label="entry.updateLabel"
              :disabled="updatingPlugin !== null"
              @click="install(entry.plugin)"
            >
              {{ entry.updateText }}
            </m3e-button>
          </div>
          <div v-if="entry.error" class="proc-failed-row">
            <span role="status">{{ entry.error }}</span>
            <m3e-button
              variant="text"
              size="extra-small"
              :disabled="entry.checking"
              @click="retryPluginUpdate(entry.plugin)"
              >{{ t("refresh.retry") }}</m3e-button
            >
          </div>
        </template>
      </m3e-list>
      <div
        v-if="feedback"
        role="status"
        :class="failed ? 'proc-failed-row' : 'proc-row'"
      >
        {{ feedback }}
      </div>
    </div>
  </m3e-card>
</template>

<style scoped>
.plugin-row {
  --m3e-list-item-two-line-height: 68px;
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  grid-template-rows: var(--m3e-list-item-two-line-height) auto;
  align-items: center;
}
.plugin-row m3e-expandable-list-item {
  grid-row: 1 / 3;
  min-width: 0;
}
.plugin-row m3e-button {
  margin-inline-start: var(--md-sys-measurement-space100);
}
.proc-row {
  font-size: var(--md-sys-typescale-body-medium-font-size);
}
.proc-row > :first-child {
  flex: none;
}
.proc-row > :last-child {
  text-align: end;
}
</style>
