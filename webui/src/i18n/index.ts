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
 * Copyright (C) 2026 Rouyashiki Developers
 */

import { computed, ref, type ComputedRef } from "vue";

import { en, type Dictionary } from "./en";
import { zhCN } from "./zh-CN";
import { lzh } from "./lzh";
import { ru } from "./ru";

export type Locale = "lzh" | "zh-CN" | "en" | "ru";

export const LOCALE_STORAGE_KEY = "znn_locale";

export const LOCALES: Locale[] = ["lzh", "zh-CN", "en", "ru"];

const dictionaries: Record<Locale, Dictionary> = {
  lzh: lzh,
  "zh-CN": zhCN,
  en,
  ru,
};

export const LOCALE_LABELS: Record<Locale, string> = {
  lzh: "文言（華夏）",
  "zh-CN": "中文（简体）",
  en: "English",
  ru: "Русский",
};

const currentRef = ref<Locale>(detectLocale());

export const locale: ComputedRef<Locale> = computed(() => currentRef.value);

const dateLocale = computed(() =>
  locale.value === "lzh" ? "zh-Hant" : locale.value,
);

export function formatTime(timestamp: number): string {
  return new Date(timestamp).toLocaleTimeString(dateLocale.value, {
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

export function formatDateTime(timestamp: number): string {
  return new Date(timestamp).toLocaleString(dateLocale.value);
}

function detectLocale(): Locale {
  try {
    const saved = localStorage.getItem(LOCALE_STORAGE_KEY);
    if (
      saved === "lzh" ||
      saved === "zh-CN" ||
      saved === "en" ||
      saved === "ru"
    )
      return saved;
  } catch {}
  const lang = (navigator.language || "en").toLowerCase();
  if (lang.startsWith("ru")) return "ru";
  return lang.startsWith("zh") ? "zh-CN" : "en";
}

export function setLocale(next: Locale): void {
  if (next === currentRef.value) return;
  currentRef.value = next;
  try {
    localStorage.setItem(LOCALE_STORAGE_KEY, next);
  } catch {}
  applyLocale();
}

export function t(
  key: string,
  params?: Record<string, string | number>,
): string {
  const strings = dictionaries[currentRef.value] as Record<string, string>;
  let text: string = strings[key] ?? (en as Record<string, string>)[key] ?? key;
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      text = text.split(`{${k}}`).join(String(v));
    }
  }
  return text;
}

export function applyLocale(): void {
  document.documentElement.lang = currentRef.value;
}
