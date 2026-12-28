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

import {
  MiuixBasicComponent,
  MiuixBottomSheet,
  MiuixButton,
  MiuixCard,
  MiuixIcon,
} from "miuix-vue";
import { computed, ref, watch } from "vue";

import PluginValue from "../../components/PluginValue.vue";
import { usePluginCard } from "../../composables/use-plugin-card";
import { t } from "../../i18n";
import { ChevronForward } from "./icons";

const {
  entries,
  updatingPlugin,
  retryPluginUpdate,
  install,
  feedback,
  failed,
} = usePluginCard();

const selectedKey = ref("");
const selected = computed(() =>
  entries.value.find((entry) => entry.key === selectedKey.value),
);
const sheetOpen = ref(false);

function open(key: string) {
  selectedKey.value = key;
  sheetOpen.value = true;
}

watch(selected, (entry) => {
  if (!entry) sheetOpen.value = false;
});
</script>

<template>
  <MiuixCard>
    <MiuixBasicComponent
      v-if="!entries.length"
      :title="t('plugins.empty')"
      disabled
    />
    <template v-for="entry in entries" :key="entry.key">
      <MiuixBasicComponent
        class="miuix-module-row"
        clickable
        :title="entry.title"
        :summary="entry.summary"
        @click="open(entry.key)"
      >
        <template #end>
          <MiuixButton
            v-if="entry.updateLabel"
            :aria-label="entry.updateLabel"
            :disabled="updatingPlugin !== null"
            @keydown.enter.stop
            @keydown.space.stop
            @click.stop="install(entry.plugin)"
            >{{ entry.updateText }}</MiuixButton
          >
          <span class="miuix-chevron"
            ><MiuixIcon :icon="ChevronForward" :size="20"
          /></span>
        </template>
      </MiuixBasicComponent>
      <MiuixBasicComponent
        v-if="entry.error"
        :title="entry.error"
        title-color="var(--m-color-error)"
        role="status"
      >
        <template #end>
          <MiuixButton
            :disabled="entry.checking"
            @click="retryPluginUpdate(entry.plugin)"
            >{{ t("refresh.retry") }}</MiuixButton
          >
        </template>
      </MiuixBasicComponent>
    </template>
    <MiuixBasicComponent
      v-if="feedback"
      role="status"
      :title="feedback"
      :title-color="failed ? 'var(--m-color-error)' : undefined"
    />
  </MiuixCard>
  <MiuixBottomSheet v-model="sheetOpen" :title="selected?.title">
    <MiuixBasicComponent
      v-for="field in selected?.fields"
      :key="field.label"
      :title="field.label"
      :summary="field.href ? undefined : field.value"
    >
      <template v-if="field.href" #bottom>
        <PluginValue :field="field" />
      </template>
    </MiuixBasicComponent>
  </MiuixBottomSheet>
</template>
