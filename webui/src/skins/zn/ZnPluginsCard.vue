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
import ZnAlert from "./ZnAlert.vue";
import ZnCard from "./ZnCard.vue";
import ZnTag from "./ZnTag.vue";

const {
  entries,
  expanded,
  toggle,
  updatingPlugin,
  retryPluginUpdate,
  install,
  feedback,
  failed,
} = usePluginCard();
</script>

<template>
  <ZnCard :title="t('plugins.title')">
    <div v-if="!entries.length" class="zn-empty-line">
      {{ t("plugins.empty") }}
    </div>
    <div v-else class="zn-module-list">
      <div v-for="entry in entries" :key="entry.key" class="zn-module">
        <div class="zn-row">
          <button
            type="button"
            class="zn-module-trigger"
            :aria-expanded="expanded.has(entry.key)"
            @click="toggle(entry.key)"
          >
            <span class="zn-module-name" :title="entry.title">{{
              entry.plugin.name
            }}</span>
            <ZnTag tone="info" small>{{ entry.summary }}</ZnTag>
          </button>
          <button
            v-if="entry.updateLabel"
            class="zn-status-bugreport"
            type="button"
            :aria-label="entry.updateLabel"
            :disabled="updatingPlugin !== null"
            @click="install(entry.plugin)"
          >
            {{ entry.updateText }}
          </button>
        </div>
        <div v-if="entry.error" class="zn-row">
          <ZnAlert>{{ entry.error }}</ZnAlert>
          <button
            class="zn-status-bugreport"
            type="button"
            :disabled="entry.checking"
            @click="retryPluginUpdate(entry.plugin)"
          >
            {{ t("refresh.retry") }}
          </button>
        </div>
        <div v-if="expanded.has(entry.key)" class="zn-module-body">
          <div
            v-for="field in entry.fields"
            :key="field.label"
            class="zn-proc-row"
          >
            <span>{{ field.label }}</span>
            <PluginValue class="zn-field-value" :field="field" />
          </div>
        </div>
      </div>
    </div>
    <ZnAlert v-if="failed">{{ feedback }}</ZnAlert>
    <div v-else-if="feedback" role="status" class="zn-field-value">
      {{ feedback }}
    </div>
  </ZnCard>
</template>

<style scoped>
.zn-module-trigger {
  flex: 1;
  min-width: 0;
  flex-wrap: wrap;
}
.zn-proc-row > :first-child {
  flex: none;
}
.zn-field-value {
  text-align: end;
}
</style>
