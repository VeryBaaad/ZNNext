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

import { M3eSnackbar } from "@m3e/web/snackbar";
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

const props = defineProps<{ modules: ModuleEntry[] }>();
const actions = useAppActions();
const toggling = ref(new Set<string>());
const declarationKey = (library: string, service: string): string =>
  `${library} ${service}`;

async function toggleDeclaration(
  module: ZnnModule,
  library: string,
  service: string,
  event: Event,
): Promise<void> {
  const target = event.target as HTMLElement & { checked?: boolean };
  const enabled = target.checked === true;
  const key = `${module.id}:${declarationKey(library, service)}`;
  if (toggling.value.has(key)) return;
  toggling.value = new Set(toggling.value).add(key);
  try {
    await actions.setDeclarationEnabled(module.id, library, service, enabled);
  } catch (error) {
    console.warn("[znn] znmod declaration:", error);
    M3eSnackbar.open(t("modules.controlFailed"));
  } finally {
    const next = new Set(toggling.value);
    next.delete(key);
    toggling.value = next;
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
    M3eSnackbar.open(t("modules.reloadFailed"));
  }
}

function canControl(module: ZnnModule): boolean {
  return module.disabled !== true || module.controlDisabled === true;
}

async function toggleModule(module: ZnnModule, event: Event): Promise<void> {
  if (!canControl(module)) return;
  const target = event.target as HTMLElement & { checked?: boolean };
  const enabled = target.checked === true;
  if (toggling.value.has(module.id)) return;
  toggling.value = new Set(toggling.value).add(module.id);
  try {
    await actions.setModuleEnabled(module.id, enabled);
  } catch (error) {
    console.warn("[znn] znmod:", error);
    M3eSnackbar.open(t("modules.controlFailed"));
  } finally {
    const next = new Set(toggling.value);
    next.delete(module.id);
    toggling.value = next;
  }
}

/** Expanded rows survive re-renders; the element owns the open state itself. */
const expanded = new Set<string>();

const basename = (value: string): string => {
  const cut = value.lastIndexOf("/");
  return cut >= 0 ? value.slice(cut + 1) : value;
};
</script>

<template>
  <m3e-card class="modules-card" variant="filled">
    <div slot="content" class="card-body">
      <m3e-list class="modules-list">
        <m3e-expandable-list-item
          v-for="module in props.modules"
          :key="module.id"
          :open="expanded.has(module.id)"
          @opened="expanded.add(module.id)"
          @closed="expanded.delete(module.id)"
        >
          <span
            class="module-line"
            :class="{ 'has-module-status': moduleStatusKey(module) }"
          >
            <span class="module-name" :title="`${module.name} (${module.id})`">
              {{ module.name }} ({{ module.id }})
            </span>
            <span v-if="'abis' in module" class="module-count module-abis">
              <span
                v-for="label in zygiskAbiLabels(module)"
                :key="label"
                :aria-label="t('zygisk.abi', { n: label })"
                class="abi-badge"
                >{{ label }}</span
              >
            </span>
            <span
              v-else
              class="module-count"
              :class="{ 'has-failed': (module.failed ?? []).length > 0 }"
            >
              <template v-if="moduleStatusKey(module)">
                {{ t(moduleStatusKey(module)!) }}
              </template>
              <template
                v-if="!moduleStatusKey(module) || module.processes.length > 0"
              >
                <template v-if="moduleStatusKey(module)"> · </template>
                {{ t("modules.processes", { n: module.processes.length }) }}
              </template>
              <template v-if="(module.failed ?? []).length > 0">
                · {{ t("modules.failed", { n: (module.failed ?? []).length }) }}
              </template>
            </span>
          </span>
          <div slot="items" class="proc-list">
            <template v-if="'abis' in module">
              <div
                v-for="field in zygiskDetails(module)"
                :key="field.label"
                class="proc-row"
              >
                <span class="proc-name">{{ field.label }}</span>
                <span class="proc-name" :title="field.value">{{
                  field.value
                }}</span>
              </div>
            </template>
            <template v-else>
              <div class="module-control-row">
                <span>{{ t("modules.control") }}</span>
                <m3e-switch
                  :checked="module.disabled !== true"
                  :disabled="toggling.has(module.id) || !canControl(module)"
                  :aria-label="
                    t(module.disabled ? 'modules.enable' : 'modules.disable')
                  "
                  @change.stop="toggleModule(module, $event)"
                />
              </div>
              <div
                v-for="declaration in module.declarations"
                :key="`${module.id}:${declarationKey(declaration.library, declaration.service)}`"
                class="module-control-row module-declaration-row"
              >
                <span class="module-declaration-label">
                  {{ declaration.library }} · {{ declaration.service }}
                </span>
                <m3e-switch
                  :checked="declaration.enabled"
                  :disabled="
                    toggling.has(
                      `${module.id}:${declarationKey(declaration.library, declaration.service)}`,
                    )
                  "
                  @change.stop="
                    toggleDeclaration(
                      module,
                      declaration.library,
                      declaration.service,
                      $event,
                    )
                  "
                />
                <m3e-button
                  variant="text"
                  @click.stop="
                    reloadDeclaration(
                      module,
                      declaration.library,
                      declaration.service,
                    )
                  "
                >
                  {{ t("modules.reload") }}
                </m3e-button>
              </div>
              <div v-if="module.version" class="proc-row">
                <span class="proc-name">{{ t("info.version") }}</span>
                <span class="proc-name" :title="module.version">{{
                  module.version
                }}</span>
              </div>
              <div v-if="module.missingLibraries?.length" class="proc-row">
                <MissingLibraryList :libraries="module.missingLibraries" />
              </div>
              <div
                v-if="!moduleStatusKey(module) && module.processes.length === 0"
                class="proc-empty"
              >
                —
              </div>
              <div
                v-for="process in module.processes"
                :key="process.pid"
                class="proc-row"
              >
                <span class="proc-name" :title="basename(process.name)">
                  {{ basename(process.name) }}
                </span>
                <span class="proc-pid">pid={{ process.pid }}</span>
              </div>
              <template v-if="(module.failed ?? []).length > 0">
                <div class="proc-failed-title">
                  {{ t("modules.failedTitle") }}
                </div>
                <div
                  v-for="failure in module.failed ?? []"
                  :key="`${failure.name}-${failure.reason}`"
                  class="proc-failed-row"
                >
                  <span class="proc-name" :title="basename(failure.name)">
                    {{ basename(failure.name) }}
                  </span>
                  <div class="proc-failed-reason">
                    <div :title="failure.reason">{{ failure.reason }}</div>
                    <small
                      v-if="
                        failure.pid !== undefined ||
                        failure.lastSeenMs !== undefined
                      "
                    >
                      {{ formatFailureMetadata(failure) }}
                    </small>
                    <div>
                      <CopyFailure :module="module" :failure="failure" />
                    </div>
                  </div>
                </div>
              </template>
            </template>
          </div>
        </m3e-expandable-list-item>
      </m3e-list>
    </div>
  </m3e-card>
</template>

<style scoped>
.module-line.has-module-status {
  flex-wrap: wrap;
  row-gap: 2px;
}

.module-line.has-module-status .module-name,
.module-line.has-module-status .module-count {
  flex: none;
  max-width: 100%;
}

.module-line.has-module-status .module-count {
  overflow-wrap: anywhere;
  white-space: normal;
}

.module-control-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  min-height: 48px;
}
</style>
