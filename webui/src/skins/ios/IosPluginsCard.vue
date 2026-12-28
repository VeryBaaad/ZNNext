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

import { kButton, kList, kListItem } from "konsta/vue";

import PluginValue from "../../components/PluginValue.vue";
import { usePluginCard } from "../../composables/use-plugin-card";
import { t } from "../../i18n";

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
  <section class="ios-section">
    <h2 class="ios-section-title">{{ t("plugins.title") }}</h2>
    <k-list inset strong class="ios-list">
      <k-list-item v-if="!entries.length" :title="t('plugins.empty')" />
      <template v-for="entry in entries" :key="entry.key">
        <k-list-item
          class="ios-module-item plugin-row"
          :class="{ 'ios-expanded': expanded.has(entry.key) }"
          link
          link-component="button"
          :link-props="{
            type: 'button',
            'aria-expanded': expanded.has(entry.key),
          }"
          :title="entry.plugin.name"
          :text="entry.summary"
          :strong-title="false"
          inner-class="text-start min-w-0 wrap-anywhere"
          @click="toggle(entry.key)"
        >
          <k-button
            v-if="entry.updateLabel"
            small
            type="button"
            :aria-label="entry.updateLabel"
            :disabled="updatingPlugin !== null"
            @click.stop="install(entry.plugin)"
            >{{ entry.updateText }}</k-button
          >
        </k-list-item>
        <k-list-item v-if="entry.error" class="ios-child-item">
          <template #title
            ><span role="status" class="text-red-500">{{
              entry.error
            }}</span></template
          >
          <template #after>
            <k-button
              small
              type="button"
              :disabled="entry.checking"
              @click="retryPluginUpdate(entry.plugin)"
              >{{ t("refresh.retry") }}</k-button
            >
          </template>
        </k-list-item>
        <template v-if="expanded.has(entry.key)">
          <k-list-item
            v-for="field in entry.fields"
            :key="field.label"
            class="ios-child-item"
            :title="field.label"
            :strong-title="false"
            title-font-size-ios="text-[15px]"
          >
            <template #after
              ><PluginValue class="plugin-value" :field="field"
            /></template>
          </k-list-item>
        </template>
      </template>
      <k-list-item v-if="feedback"
        ><template #title
          ><span role="status" :class="{ 'text-red-500': failed }">{{
            feedback
          }}</span></template
        ></k-list-item
      >
    </k-list>
  </section>
</template>

<style scoped>
.plugin-value {
  max-width: 54vw;
  text-align: end;
}
.plugin-row {
  display: flex;
  align-items: center;
}
.plugin-row :deep(> button:first-child) {
  min-width: 0;
  flex: 1;
}
.plugin-row > .k-button {
  width: auto;
  margin-inline-end: 1rem;
}
</style>
