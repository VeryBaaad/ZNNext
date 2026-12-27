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

import { kButton, kList, kListItem, kToggle } from "konsta/vue";
import { ref } from "vue";

import {
  moduleStatusKey,
  type ModuleEntry,
  type ZnnModule,
} from "../../api/modules";
import CopyFailure from "../../components/CopyFailure.vue";
import MissingLibraryList from "../../components/MissingLibraryList.vue";
import { useAppActions } from "../../composables/app-actions";
import { t } from "../../i18n";
import { formatFailureMetadata } from "../../util/failure-metadata";
import { zygiskAbiLabels, zygiskDetails } from "../../util/zygisk-module";
import IosTag from "./IosTag.vue";

const props = defineProps<{ modules: ModuleEntry[]; title: string }>();
const actions = useAppActions();
const toggling = ref(new Set<string>());
const failure = ref("");

const expanded = ref(new Set<string>());

function toggle(id: string): void {
  const next = new Set(expanded.value);
  if (next.has(id)) next.delete(id);
  else next.add(id);
  expanded.value = next;
}

function failures(module: ZnnModule): number {
  return (module.failed ?? []).length;
}

function tagsSlot(module: ModuleEntry): "after" | "subtitle" {
  return moduleStatusKey(module) ? "subtitle" : "after";
}

function basename(value: string): string {
  const cut = value.lastIndexOf("/");
  return cut >= 0 ? value.slice(cut + 1) : value;
}

function canControl(module: ZnnModule): boolean {
  return module.disabled !== true || module.controlDisabled === true;
}

async function toggleModule(module: ZnnModule, event: Event): Promise<void> {
  if (!canControl(module) || toggling.value.has(module.id)) return;
  const target = event.target as HTMLInputElement | null;
  const enabled = target?.checked === true;
  failure.value = "";
  toggling.value = new Set(toggling.value).add(module.id);
  try {
    await actions.setModuleEnabled(module.id, enabled);
  } catch (error) {
    console.warn("[znn] znmod:", error);
    failure.value = t("modules.controlFailed");
  } finally {
    const next = new Set(toggling.value);
    next.delete(module.id);
    toggling.value = next;
  }
}

async function toggleDeclaration(
  module: ZnnModule,
  library: string,
  service: string,
  event: Event,
): Promise<void> {
  const target = event.target as HTMLInputElement | null;
  try {
    await actions.setDeclarationEnabled(
      module.id,
      library,
      service,
      target?.checked === true,
    );
  } catch (error) {
    console.warn("[znn] znmod declaration:", error);
    failure.value = t("modules.controlFailed");
  }
}

async function reloadDeclaration(
  module: ZnnModule,
  library: string,
  service: string,
): Promise<void> {
  try {
    await actions.reloadDeclaration(module.id, library, service);
  } catch (error) {
    console.warn("[znn] znmod reload:", error);
    failure.value = t("modules.reloadFailed");
  }
}
</script>

<template>
  <section class="ios-section">
    <h2 class="ios-section-title">{{ props.title }}</h2>

    <k-list inset strong class="ios-list">
      <template v-for="module in props.modules" :key="module.id">
        <k-list-item
          class="ios-module-item"
          :class="{ 'ios-expanded': expanded.has(module.id) }"
          link
          link-component="button"
          :link-props="{
            type: 'button',
            'aria-expanded': expanded.has(module.id),
          }"
          @click="toggle(module.id)"
        >
          <template #title>
            <span class="ios-module-name">{{ module.name }}</span>
          </template>
          <template #[tagsSlot(module)]>
            <div v-if="'abis' in module" class="ios-zygisk-abis">
              <IosTag
                v-for="label in zygiskAbiLabels(module)"
                :key="label"
                :aria-label="t('zygisk.abi', { n: label })"
                tone="info"
                >{{ label }}</IosTag
              >
            </div>
            <div
              v-else
              class="ios-module-tags"
              :class="{ 'has-module-status': moduleStatusKey(module) }"
            >
              <IosTag
                v-if="moduleStatusKey(module)"
                class="ios-module-status"
                tone="muted"
              >
                {{ t(moduleStatusKey(module)!) }}
              </IosTag>
              <IosTag v-if="failures(module) > 0" tone="warn">
                {{ t("modules.failed", { n: failures(module) }) }}
              </IosTag>
              <IosTag
                v-if="!moduleStatusKey(module) || module.processes.length > 0"
                tone="info"
              >
                {{ t("modules.processes", { n: module.processes.length }) }}
              </IosTag>
            </div>
          </template>
        </k-list-item>

        <template v-if="expanded.has(module.id)">
          <template v-if="'abis' in module">
            <k-list-item
              v-for="field in zygiskDetails(module)"
              :key="field.label"
              class="ios-child-item"
              title-font-size-ios="text-[15px]"
              :title="field.label"
            >
              <template #after
                ><span class="ios-value" :title="field.value">{{
                  field.value
                }}</span></template
              >
            </k-list-item>
          </template>
          <template v-else>
            <k-list-item class="ios-child-item" :title="t('modules.control')">
              <template #after>
                <k-toggle
                  :checked="module.disabled !== true"
                  :disabled="toggling.has(module.id) || !canControl(module)"
                  @change="toggleModule(module, $event)"
                >
                  <span class="sr-only">{{ t("modules.control") }}</span>
                </k-toggle>
              </template>
            </k-list-item>
            <k-list-item
              v-for="declaration in module.declarations"
              :key="`${module.id}:${declaration.library}:${declaration.service}`"
              class="ios-child-item"
              :title="`${declaration.library} · ${declaration.service}`"
            >
              <template #after>
                <k-toggle
                  :checked="declaration.enabled"
                  :disabled="!canControl(module)"
                  @change="
                    toggleDeclaration(
                      module,
                      declaration.library,
                      declaration.service,
                      $event,
                    )
                  "
                />
              </template>
            </k-list-item>
            <k-list-item
              v-for="declaration in module.declarations"
              :key="`reload-${module.id}:${declaration.library}:${declaration.service}`"
              class="ios-child-item"
              :title="t('modules.reload')"
              :subtitle="`${declaration.library} · ${declaration.service}`"
            >
              <template #after>
                <k-button
                  small
                  @click="
                    reloadDeclaration(
                      module,
                      declaration.library,
                      declaration.service,
                    )
                  "
                >
                  {{ t("modules.reload") }}
                </k-button>
              </template>
            </k-list-item>
            <k-list-item
              v-if="failure"
              class="ios-child-item"
              :title="failure"
            />
            <k-list-item
              v-if="module.version"
              class="ios-child-item"
              title-font-size-ios="text-[15px]"
              :title="t('info.version')"
            >
              <template #after>
                <span class="ios-value" :title="module.version">{{
                  module.version
                }}</span>
              </template>
            </k-list-item>
            <k-list-item
              v-if="module.missingLibraries?.length"
              class="ios-child-item"
            >
              <template #inner>
                <MissingLibraryList :libraries="module.missingLibraries" />
              </template>
            </k-list-item>
            <k-list-item
              v-for="process in module.processes"
              :key="`proc-${module.id}-${process.pid}`"
              class="ios-child-item"
              title-font-size-ios="text-[15px]"
              :title="basename(process.name)"
              :after="`pid=${process.pid}`"
            />
            <k-list-item
              v-if="
                !moduleStatusKey(module) &&
                module.processes.length === 0 &&
                failures(module) === 0
              "
              class="ios-child-item"
              title-font-size-ios="text-[15px]"
              :title="t('modules.noProcesses')"
            />
            <k-list-item
              v-for="failure in module.failed ?? []"
              :key="`fail-${module.id}-${failure.name}-${failure.reason}`"
              class="ios-child-item"
              title-font-size-ios="text-[15px]"
              :title="basename(failure.name)"
              :subtitle="formatFailureMetadata(failure)"
            >
              <template #after>
                <span class="ios-failure" :title="failure.reason">
                  {{ failure.reason }}
                </span>
              </template>
              <template #inner>
                <CopyFailure :module="module" :failure="failure" />
              </template>
            </k-list-item>
          </template>
        </template>
      </template>
    </k-list>
  </section>
</template>

<style scoped>
.ios-module-tags {
  display: contents;
}

.ios-module-tags.has-module-status {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  margin-block-start: 2px;
}

.ios-module-status {
  max-width: 100%;
  min-height: 26px;
  height: auto;
  padding-block: 3px;
  line-height: 1.25;
  overflow-wrap: anywhere;
  white-space: normal;
}
</style>
