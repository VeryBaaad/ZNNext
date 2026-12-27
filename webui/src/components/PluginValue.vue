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

defineProps<{ field: { value: string; href?: string | null } }>();
</script>

<template>
  <a
    v-if="field.href"
    :href="field.href"
    target="_blank"
    rel="noopener noreferrer"
    >{{ field.value }}</a
  >
  <span v-else>{{ field.value }}</span>
</template>

<style scoped>
a,
span {
  overflow-wrap: anywhere;
  white-space: normal;
}
a {
  color: inherit;
  text-decoration: underline;
}
</style>
