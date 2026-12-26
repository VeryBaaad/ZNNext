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
  MiuixCard,
  MiuixIcon,
  MiuixButton,
  MiuixSmallTitle,
  MiuixSwitch,
  MiuixSwitchPreference,
  showSnackbar,
} from "miuix-vue";
import { computed, ref, watch } from "vue";

import { moduleStatusKey, type ZnnModule } from "../../api/modules";
import CopyFailure from "../../components/CopyFailure.vue";
import MissingLibraryList from "../../components/MissingLibraryList.vue";
import { useAppActions } from "../../composables/app-actions";
import { t } from "../../i18n";
import { formatFailureMetadata } from "../../util/failure-metadata";
import { ChevronForward } from "./icons";

const props = defineProps<{ modules: ZnnModule[] }>();
const actions = useAppActions();
const toggling = ref(false);

const selectedId = ref<string | null>(null);
const sheetOpen = ref(false);

const selected = computed(() =>
  props.modules.find((module) => module.id === selectedId.value),
);

watch(selected, (module) => {
  if (!module) sheetOpen.value = false;
});

const processes = computed(() => selected.value?.processes ?? []);

const failures = computed(() => selected.value?.failed ?? []);

const sheetTitle = computed(() =>
  selected.value ? `${selected.value.name} (${selected.value.id})` : "",
);

const basename = (value: string): string => {
  const cut = value.lastIndexOf("/");
  return cut >= 0 ? value.slice(cut + 1) : value;
};

function summary(module: ZnnModule): string {
  const parts = [];
  const status = moduleStatusKey(module);
  if (status) parts.push(t(status));
  if (!status || module.processes.length > 0) {
    parts.push(t("modules.processes", { n: module.processes.length }));
  }
  const failed = (module.failed ?? []).length;
  if (failed > 0) parts.push(t("modules.failed", { n: failed }));
  return parts.join(" · ");
}

function open(id: string): void {
  selectedId.value = id;
  sheetOpen.value = true;
}

function canControl(module: ZnnModule): boolean {
  return module.disabled !== true || module.controlDisabled === true;
}

async function toggleSelected(enabled: boolean): Promise<void> {
  const module = selected.value;
  if (!module || !canControl(module) || toggling.value) return;
  toggling.value = true;
  try {
    await actions.setModuleEnabled(module.id, enabled);
  } catch (error) {
    console.warn("[znn] znmod:", error);
    void showSnackbar({
      message: t("modules.controlFailed"),
      duration: "long",
    });
  } finally {
    toggling.value = false;
  }
}

async function toggleDeclaration(
  library: string,
  service: string,
  enabled: boolean,
): Promise<void> {
  const module = selected.value;
  if (!module || !canControl(module)) return;
  try {
    await actions.setDeclarationEnabled(module.id, library, service, enabled);
  } catch (error) {
    console.warn("[znn] znmod declaration:", error);
    void showSnackbar({
      message: t("modules.controlFailed"),
      duration: "long",
    });
  }
}
</script>

<template>
  <MiuixCard class="miuix-modules-card">
    <MiuixBasicComponent
      v-if="props.modules.length === 0"
      :title="t('modules.noModules')"
      disabled
    />
    <MiuixBasicComponent
      v-for="module in props.modules"
      :key="module.id"
      class="miuix-module-row"
      clickable
      :title="`${module.name} (${module.id})`"
      :summary="summary(module)"
      @click="open(module.id)"
    >
      <template #end>
        <span class="miuix-chevron"
          ><MiuixIcon :icon="ChevronForward" :size="20"
        /></span>
      </template>
    </MiuixBasicComponent>
  </MiuixCard>

  <MiuixBottomSheet v-model="sheetOpen" :title="sheetTitle">
    <MiuixSwitchPreference
      v-if="selected"
      :title="t('modules.control')"
      :model-value="selected.disabled !== true"
      :disabled="toggling || !canControl(selected)"
      @update:model-value="toggleSelected"
    />
    <MiuixBasicComponent
      v-for="declaration in selected?.declarations"
      :key="`${selected?.id}:${declaration.library}:${declaration.service}`"
      :title="`${declaration.library} · ${declaration.service}`"
    >
      <template #end>
        <MiuixSwitch
          :model-value="declaration.enabled"
          :disabled="!selected || !canControl(selected)"
          @update:model-value="
            toggleDeclaration(declaration.library, declaration.service, $event)
          "
        />
        <MiuixButton
          @click.stop="
            selected &&
            actions.reloadDeclaration(
              selected.id,
              declaration.library,
              declaration.service,
            )
          "
        >
          {{ t("modules.reload") }}
        </MiuixButton>
      </template>
    </MiuixBasicComponent>
    <MiuixBasicComponent
      v-if="selected?.version"
      :title="t('info.version')"
      :summary="selected.version"
    />
    <MiuixBasicComponent v-if="selected?.missingLibraries?.length">
      <MissingLibraryList :libraries="selected.missingLibraries" />
    </MiuixBasicComponent>
    <MiuixBasicComponent
      v-if="
        selected &&
        !moduleStatusKey(selected) &&
        processes.length === 0 &&
        failures.length === 0
      "
      :title="t('modules.noProcesses')"
      disabled
    />
    <MiuixBasicComponent
      v-for="process in processes"
      :key="process.pid"
      :title="basename(process.name)"
      :summary="`pid=${process.pid}`"
    />
    <template v-if="failures.length > 0">
      <MiuixSmallTitle
        class="miuix-sheet-section"
        :text="t('modules.failedTitle')"
      />
      <MiuixBasicComponent
        v-for="failure in failures"
        :key="`${failure.name}-${failure.reason}`"
        :title="basename(failure.name)"
        :summary="
          [failure.reason, formatFailureMetadata(failure)]
            .filter(Boolean)
            .join(' · ')
        "
        title-color="var(--m-color-error)"
      >
        <template #end>
          <div v-if="selected" @keydown.enter.stop @keydown.space.stop>
            <CopyFailure :module="selected" :failure="failure" />
          </div>
        </template>
      </MiuixBasicComponent>
    </template>
  </MiuixBottomSheet>
</template>
