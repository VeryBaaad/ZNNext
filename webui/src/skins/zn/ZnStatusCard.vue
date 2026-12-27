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

import { computed } from "vue";

import type { DaemonStatus } from "../../api/daemon";
import type { ZnnModule, ZygiskModule } from "../../api/modules";
import { cleanVersion, type RootImplementation } from "../../api/system";
import RefreshSection from "../../components/RefreshSection.vue";
import StatusUpdated from "../../components/StatusUpdated.vue";
import { useAppActions } from "../../composables/app-actions";
import { useDiagnostics } from "../../composables/use-diagnostics";
import { t } from "../../i18n";
import ZnCard from "./ZnCard.vue";
import ZnCollapse from "./ZnCollapse.vue";
import ZnIcon from "./ZnIcon.vue";
import ZnModuleList from "./ZnModuleList.vue";
import ZnTag from "./ZnTag.vue";

const props = defineProps<{
  status: DaemonStatus | null;
  root: RootImplementation | null;
  modules: ZnnModule[] | null;
  zygiskModules: ZygiskModule[] | null;
  refreshing: boolean;
}>();

const actions = useAppActions();
const diagnostics = useDiagnostics();

const rootLabel = computed(() => {
  const impl = props.root;
  if (!impl) return t("info.rootImpl.none");
  const entries = [
    { name: "KernelSU", version: cleanVersion(impl.kernelSU) },
    { name: "Magisk", version: cleanVersion(impl.magisk) },
    { name: "APatch", version: cleanVersion(impl.apatch) },
  ].filter((entry) => entry.version !== null);
  if (entries.length === 0) return t("info.rootImpl.none");
  return entries.map((entry) => `${entry.name} (${entry.version})`).join(", ");
});

const daemonLabel = computed(() => {
  if (!props.status?.running) return t("zn.stopped");
  return props.status.pid
    ? `${t("zn.running")} (${props.status.pid})`
    : t("zn.running");
});
</script>

<template>
  <ZnCard :title="t('card.status')">
    <template #extra>
      <button
        class="zn-icon-button"
        type="button"
        :class="{ 'is-busy': props.refreshing }"
        :aria-label="t('actions.refresh')"
        :disabled="props.refreshing"
        @click="actions.refresh()"
      >
        <ZnIcon name="refresh" :size="20" />
      </button>
      <button
        v-if="diagnostics.available"
        class="zn-status-bugreport"
        type="button"
        :disabled="diagnostics.bugreporting"
        @click="diagnostics.exportBugreport"
      >
        {{
          t(
            diagnostics.bugreporting
              ? "diagnostics.bugreporting"
              : "diagnostics.bugreport",
          )
        }}
      </button>
    </template>

    <RefreshSection section="status">
      <div v-if="props.status" class="zn-rows">
        <div v-if="props.root" class="zn-row">
          <span class="zn-field-label">{{ t("info.rootImpl") }}</span>
          <ZnTag tone="ok">{{ rootLabel }}</ZnTag>
        </div>

        <div class="zn-row">
          <span class="zn-field-label">{{ t("zn.daemon") }}</span>
          <ZnTag :tone="props.status.running ? 'ok' : 'warn'">{{
            daemonLabel
          }}</ZnTag>
        </div>
        <StatusUpdated />
      </div>
    </RefreshSection>

    <RefreshSection section="modules">
      <ZnCollapse
        v-if="props.modules?.length"
        :title="t('zn.modules.title', { n: props.modules.length })"
      >
        <ZnModuleList :modules="props.modules" />
      </ZnCollapse>
    </RefreshSection>
    <RefreshSection section="zygiskModules">
      <ZnCollapse
        v-if="props.zygiskModules?.length"
        :title="t('zygisk.modules.title', { n: props.zygiskModules.length })"
      >
        <ZnModuleList :modules="props.zygiskModules" />
      </ZnCollapse>
    </RefreshSection>
  </ZnCard>
</template>
