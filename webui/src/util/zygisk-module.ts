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

import type { ZygiskModule } from "../api/modules";
import { t } from "../i18n";

const ABI_32 = new Set(["armeabi", "armeabi-v7a", "x86", "mips"]);
const ABI_64 = new Set(["arm64-v8a", "x86_64", "riscv64", "mips64"]);

export function zygiskAbiLabels(module: ZygiskModule): ("32" | "64")[] {
  const labels: ("32" | "64")[] = [];
  if (module.abis.some((abi) => ABI_32.has(abi))) labels.push("32");
  if (module.abis.some((abi) => ABI_64.has(abi))) labels.push("64");
  return labels;
}

export function zygiskDetails(module: ZygiskModule) {
  return [
    { label: "ID", value: module.id },
    { label: t("info.version"), value: module.version },
    { label: "ABI", value: module.abis.join(" · ") },
  ].filter((field) => field.value);
}
