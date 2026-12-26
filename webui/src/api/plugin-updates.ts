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

import { execText, isKsuAvailable, shellQuote } from "./ksu";

import {
  CURL_MISSING_MARKER,
  isCurlMissing,
  httpsUrl,
  parsePluginRelease,
  type PluginRelease,
} from "./plugin-model";

const CACHE_KEY = "znn_plugin_updates_v2";
const SUCCESS_TTL = 6 * 60 * 60 * 1000;
const FAILURE_TTL = 15 * 60 * 1000;
const REQUEST_TIMEOUT = 15_000;

export type PluginUpdateError = "checkFailed" | "curlMissing";

interface CachedUpdate {
  checkedAt: number;
  release: PluginRelease | null;
  error?: PluginUpdateError;
}

type UpdateCache = Record<string, CachedUpdate>;
const pending = new Map<string, Promise<PluginRelease | null>>();
let cache: UpdateCache | undefined;

function readCache(): UpdateCache {
  if (cache) return cache;
  cache = Object.create(null) as UpdateCache;
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(CACHE_KEY) ?? "{}");
    if (typeof parsed !== "object" || parsed === null) return cache;
    for (const [url, value] of Object.entries(parsed)) {
      if (!httpsUrl(url) || !value || typeof value !== "object") continue;
      const entry = value as CachedUpdate;
      if (
        !Number.isSafeInteger(entry.checkedAt) ||
        entry.checkedAt < 0 ||
        entry.checkedAt > Date.now()
      )
        continue;
      cache[url] = {
        checkedAt: entry.checkedAt,
        release:
          entry.release === null ? null : parsePluginRelease(entry.release),
        error:
          entry.error === "curlMissing"
            ? "curlMissing"
            : entry.release === null
              ? "checkFailed"
              : undefined,
      };
    }
  } catch {}
  return cache;
}

function saveCache(): void {
  try {
    const entries = Object.entries(readCache())
      .sort((a, b) => b[1].checkedAt - a[1].checkedAt)
      .slice(0, 128);
    localStorage.setItem(
      CACHE_KEY,
      JSON.stringify(Object.fromEntries(entries)),
    );
  } catch {}
}

export function cachedPluginRelease(updateUrl: string): PluginRelease | null {
  const url = httpsUrl(updateUrl);
  return url ? (readCache()[url]?.release ?? null) : null;
}

export function cachedPluginUpdateError(
  updateUrl: string,
): PluginUpdateError | null {
  const url = httpsUrl(updateUrl);
  return url ? (readCache()[url]?.error ?? null) : null;
}

export function checkPluginUpdate(
  updateUrl: string,
  force = false,
): Promise<PluginRelease | null> {
  const url = httpsUrl(updateUrl);
  if (!url) return Promise.resolve(null);
  const running = pending.get(url);
  if (running) return running;
  const existing = readCache()[url];
  if (
    !force &&
    existing &&
    Date.now() - existing.checkedAt <
      (existing.release ? SUCCESS_TTL : FAILURE_TTL)
  ) {
    return Promise.resolve(existing.release);
  }
  const request = requestRelease(url).finally(() => pending.delete(url));
  pending.set(url, request);
  return request;
}

async function fetchBody(url: string): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT);
  try {
    const response = await fetch(url, {
      signal: controller.signal,
      credentials: "omit",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    return response.ok && httpsUrl(response.url)
      ? await response.text()
      : Promise.reject(new Error(`update request failed: ${response.status}`));
  } catch (error) {
    if (!isKsuAvailable()) throw error;
    return await execText(
      [
        `command -v curl >/dev/null 2>&1 || { echo ${CURL_MISSING_MARKER} >&2; exit 127; }`,
        `curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 5 --max-time 15 --max-filesize 65536 ${shellQuote(url)}`,
      ].join("\n"),
      20_000,
    );
  } finally {
    clearTimeout(timer);
  }
}

async function requestRelease(url: string): Promise<PluginRelease | null> {
  let release: PluginRelease | null = null;
  let errorCode: PluginUpdateError | undefined;
  try {
    const body = await fetchBody(url);
    if (body.length > 64 * 1024) throw new Error("update JSON is too large");
    release = parsePluginRelease(JSON.parse(body));
  } catch (error) {
    console.warn("[znn] plugin update:", error);
    errorCode = isCurlMissing(error) ? "curlMissing" : "checkFailed";
  }
  readCache()[url] = { checkedAt: Date.now(), release, error: errorCode };
  saveCache();
  return release;
}
