import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { stripTypeScriptTypes } from 'node:module';
import test from 'node:test';

const modelUrl = new URL('../src/api/plugin-model.ts', import.meta.url).href;
const { isCurlMissing, parsePlugins, parsePluginRelease, pluginLibraryUrl, pluginOptionLabel } = await import(modelUrl);
const dobby = { id: 'dobby', kind: 'inline', abi: 'arm64-v8a', lib: 'libinline_dobby.so', name: 'Dobby', license: 'Apache License 2.0', versionCode: 24, repository: 'https://example.org/plugin_dobby.git', updateUrl: 'https://example.org/dobby.json' };
const release = { version: '25', versionCode: 25, libUrl: {
  'arm64-v8a': { inline: 'https://example.org/libinline_dobby-arm64-v8a.so' },
  'armeabi-v7a': { inline: 'https://example.org/libinline_dobby-armeabi-v7a.so' },
} };

async function updateClient() {
  const path = new URL('../src/api/plugin-updates.ts', import.meta.url);
  const bridgeSource = `export const isKsuAvailable = () => !!globalThis.__pluginUpdateBridge;
    export const execText = (...args) => globalThis.__pluginUpdateBridge.execText(...args);
    export const shellQuote = value => JSON.stringify(value);`;
  const bridgeUrl = `data:text/javascript;base64,${Buffer.from(bridgeSource).toString('base64')}`;
  const source = (await readFile(path, 'utf8'))
    .replace('"./plugin-model"', JSON.stringify(modelUrl))
    .replace('"./ksu"', JSON.stringify(bridgeUrl));
  const javascript = stripTypeScriptTypes(source, { mode: 'strip' });
  return import(`data:text/javascript;base64,${Buffer.from(javascript + `\n// ${Math.random()}`).toString('base64')}`);
}

async function installerClient() {
  const path = new URL('../src/api/plugins.ts', import.meta.url);
  const bridgeSource = `export const apiBinary = () => "'znnd'";
    export const execJson = () => { throw new Error('unexpected plugin listing'); };
    export const execText = (...args) => globalThis.__pluginInstallBridge(...args);
    export const shellQuote = ${function(value) { return "'" + value.split("'").join("'\\''") + "'"; }.toString()};`;
  const bridgeUrl = `data:text/javascript;base64,${Buffer.from(bridgeSource).toString('base64')}`;
  const source = (await readFile(path, 'utf8'))
    .replace('"./plugin-model"', JSON.stringify(modelUrl))
    .replace('"./ksu"', JSON.stringify(bridgeUrl));
  const javascript = stripTypeScriptTypes(source, { mode: 'strip' });
  return import(`data:text/javascript;base64,${Buffer.from(javascript).toString('base64')}`);
}

test('plugin failures only report missing curl when the bridge prints the marker', () => {
  const command = 'command -v curl || { echo ZNN_CURL_MISSING >&2; exit 127; }';
  assert.equal(isCurlMissing(new Error(`command timed out: ${command}`)), false);
  assert.equal(isCurlMissing(new Error(`command failed: ${command}\ninstallation failed`)), false);
  assert.equal(isCurlMissing(new Error(`command failed: ${command}\nZNN_CURL_MISSING\n`)), true);
});

test('plugin metadata validates filenames and update URLs; labels use the target ABI', () => {
  const otherAbi = { ...dobby, abi: 'armeabi-v7a', name: 'Dobby 32' };
  assert.equal(pluginOptionLabel('inline', 'dobby', [otherAbi, dobby], 'arm64-v8a', 'arm64-v8a,armeabi-v7a'), 'Dobby (dobby)');
  assert.equal(pluginOptionLabel('inline32', 'dobby', [dobby, otherAbi], 'arm64-v8a', 'arm64-v8a,armeabi-v7a'), 'Dobby 32 (dobby)');
  assert.throws(() => parsePlugins([{ ...dobby, lib: '../libinline_dobby.so' }]));
  assert.throws(() => parsePlugins([{ ...dobby, id: 'Dobby' }]));
  assert.throws(() => parsePlugins([{ ...dobby, updateUrl: 'http://example.org/update.json' }]));
  assert.throws(() => parsePlugins([dobby, dobby]));
  assert.equal(parsePlugins([{ ...dobby, license: 'GPLv3' }])[0].license, 'GPLv3');
  assert.equal(parsePlugins([{ ...dobby, license: 'Custom license; see COPYING' }])[0].license, 'Custom license; see COPYING');
  assert.throws(() => parsePlugins([{ ...dobby, license: undefined }]));
  assert.throws(() => parsePlugins([{ ...dobby, license: '  ' }]));
  assert.throws(() => parsePlugins([{ ...dobby, license: 'x'.repeat(513) }]));
  assert.throws(() => parsePlugins([{ ...dobby, license: 'GPLv3\nMIT' }]));
  assert.throws(() => parsePlugins([{ ...dobby, license: 'MIT\u0085' }]));
  assert.throws(() => parsePlugins([{ ...dobby, versionCode: 0 }]));
  assert.throws(() => parsePlugins([{ ...dobby, id: 'a'.repeat(49), lib: 'libinline_' + 'a'.repeat(49) + '.so' }]));
  assert.throws(() => parsePlugins([{ ...dobby, name: 'a'.repeat(129) }]));
  assert.throws(() => parsePluginRelease({ ...release, versionCode: '25' }));
});

test('library releases select the installed ABI and hook kind and reject malformed maps', () => {
  const dual = parsePluginRelease({ ...release, libUrl: {
    ...release.libUrl,
    'arm64-v8a': { ...release.libUrl['arm64-v8a'], plt: 'https://example.org/libplt_dobby-arm64-v8a.so' },
  } });
  assert.equal(pluginLibraryUrl(dobby, dual), release.libUrl['arm64-v8a'].inline);
  assert.equal(pluginLibraryUrl({ ...dobby, abi: 'armeabi-v7a' }, dual), release.libUrl['armeabi-v7a'].inline);
  assert.equal(pluginLibraryUrl({ ...dobby, kind: 'plt' }, dual), dual.libUrl['arm64-v8a'].plt);
  assert.equal(pluginLibraryUrl({ ...dobby, abi: 'x86_64' }, dual), null);
  assert.equal(pluginLibraryUrl({ ...dobby, abi: 'armeabi-v7a', kind: 'plt' }, dual), null);
  assert.equal(pluginLibraryUrl({ ...dobby, abi: 'aarch64' }, dual), null);
  for (const libUrl of [
    undefined, null, [], {}, 'https://example.org/a.so',
    { aarch64: { inline: 'https://example.org/a.so' } },
    { 'arm64-v8a': {} }, { 'arm64-v8a': null }, { 'arm64-v8a': [] },
    { 'arm64-v8a': 'https://example.org/a.so' },
    { 'arm64-v8a': { generic: 'https://example.org/a.so' } },
    { 'arm64-v8a': { inline: 'file:///data/adb/config' } },
    { 'arm64-v8a': { inline: 'http://example.org/a.so' } },
    { 'arm64-v8a': { inline: 'https://user:secret@example.org/a.so' } },
    { 'arm64-v8a': { inline: 'https://example.org/' + 'a'.repeat(4096) } },
    { 'arm64-v8a': { inline: 'https://example.org/a.so', plt: null } },
  ]) assert.throws(() => parsePluginRelease({ ...release, libUrl }));
  assert.throws(() => parsePluginRelease({ version: '25', versionCode: 25, zipUrl: 'https://example.org/obsolete.zip' }));
});

test('installation downloads one matching SO and passes its exact ABI, library and version to the daemon', async () => {
  const previousBridge = globalThis.__pluginInstallBridge;
  const commands = [];
  globalThis.__pluginInstallBridge = async (...args) => { commands.push(args); return ''; };
  try {
    const client = await installerClient();
    await client.installPluginUpdate({ ...dobby, abi: 'armeabi-v7a' }, release);
    assert.equal(commands.length, 1);
    const [command, timeout] = commands[0];
    assert.match(command, /plugin_lib=\$\(mktemp /);
    assert.match(command, /trap 'rm -f "\$plugin_lib"'/);
    assert.match(command, /curl .*--proto '=https' --proto-redir '=https'/);
    assert.match(command, /--max-filesize 134217728 --output "\$plugin_lib"/);
    assert.ok(command.includes("'https://example.org/libinline_dobby-armeabi-v7a.so'"));
    assert.ok(!command.includes(release.libUrl['arm64-v8a'].inline));
    assert.ok(command.endsWith(`'znnd' --ctl plugin-install "$plugin_lib" '${dobby.repository}' 'armeabi-v7a' 'libinline_dobby.so' 25`));
    assert.equal(timeout, 210_000);
    for (const [plugin, next] of [
      [{ ...dobby, abi: 'x86_64' }, release],
      [{ ...dobby, kind: 'plt', lib: 'libplt_dobby.so' }, release],
      [dobby, { ...release, versionCode: 24 }],
      [dobby, { ...release, versionCode: '25' }],
      [{ ...dobby, lib: '../libinline_dobby.so' }, release],
    ]) await assert.rejects(client.installPluginUpdate(plugin, next));
    assert.equal(commands.length, 1, 'invalid or unmatched releases must not run curl');
  } finally {
    globalThis.__pluginInstallBridge = previousBridge;
  }
});

test('updates deduplicate requests, persist a six-hour cache, and retry failures after fifteen minutes', async () => {
  const originalFetch = globalThis.fetch;
  const originalWarn = console.warn;
  const originalStorage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  const originalNow = Date.now;
  const values = new Map();
  let now = 1_000_000;
  let requests = 0;
  let fail = false;
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: { getItem: key => values.get(key) ?? null, setItem: (key, value) => values.set(key, value) } });
  console.warn = () => {};
  Date.now = () => now;
  globalThis.fetch = async url => {
    requests += 1;
    if (fail) throw new Error('offline');
    return { ok: true, status: 200, url, text: async () => JSON.stringify(release) };
  };
  try {
    const client = await updateClient();
    const results = await Promise.all([client.checkPluginUpdate(dobby.updateUrl), client.checkPluginUpdate(dobby.updateUrl)]);
    assert.equal(requests, 1);
    assert.equal(results[0].versionCode, 25);
    assert.ok(values.has('znn_plugin_updates_v2'));
    assert.ok(!values.has('znn_plugin_updates_v1'));
    await client.checkPluginUpdate(dobby.updateUrl);
    assert.equal(requests, 1);
    const reopened = await updateClient();
    await reopened.checkPluginUpdate(dobby.updateUrl);
    assert.equal(requests, 1, 'reopening the WebUI must read the persistent cache');
    now += 6 * 60 * 60 * 1000;
    await reopened.checkPluginUpdate(dobby.updateUrl);
    assert.equal(requests, 2);
    fail = true;
    const failedUrl = 'https://example.org/offline.json';
    assert.equal(await reopened.checkPluginUpdate(failedUrl), null);
    await reopened.checkPluginUpdate(failedUrl);
    assert.equal(requests, 3);
    now += 15 * 60 * 1000;
    await reopened.checkPluginUpdate(failedUrl);
    assert.equal(requests, 4);
  } finally {
    globalThis.fetch = originalFetch;
    console.warn = originalWarn;
    if (originalStorage) Object.defineProperty(globalThis, "localStorage", originalStorage);
    else delete globalThis.localStorage;
    Date.now = originalNow;
  }
});


test('CORS errors use the shell bridge; malformed JSON schemas do not retry over curl', async () => {
  const previousFetch = globalThis.fetch;
  const previousBridge = globalThis.__pluginUpdateBridge;
  const previousWarn = console.warn;
  const storage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  let requests = 0;
  let shellRequests = 0;
  globalThis.fetch = async () => { requests++; throw new TypeError('Failed to fetch (CORS)'); };
  globalThis.__pluginUpdateBridge = { execText: async command => {
    shellRequests++;
    assert.match(command, /--proto '=https'/);
    assert.match(command, /--max-filesize 65536/);
    return JSON.stringify(release);
  } };
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: () => null, setItem() {} } });
  console.warn = () => {};
  try {
    const client = await updateClient();
    const result = await client.checkPluginUpdate('https://example.org/cors.json');
    assert.equal(result.versionCode, 25);
    assert.equal(requests, 1);
    assert.equal(shellRequests, 1);
    assert.equal(client.cachedPluginUpdateError('https://example.org/cors.json'), null);
    globalThis.fetch = async url => ({ ok: true, status: 200, url, text: async () => JSON.stringify({ ...release, versionCode: '25' }) });
    assert.equal(await client.checkPluginUpdate('https://example.org/invalid.json'), null);
    assert.equal(shellRequests, 1, 'valid transport with invalid schema must not download again');
    assert.equal(client.cachedPluginUpdateError('https://example.org/invalid.json'), 'checkFailed');
    globalThis.fetch = async url => ({ ok: false, status: 404, url });
    assert.equal(await client.checkPluginUpdate('https://example.org/not-found.json'), null);
    assert.equal(shellRequests, 1, 'HTTP error responses should not be retried as CORS errors');
  } finally {
    globalThis.fetch = previousFetch;
    globalThis.__pluginUpdateBridge = previousBridge;
    console.warn = previousWarn;
    if (storage) Object.defineProperty(globalThis, 'localStorage', storage);
    else delete globalThis.localStorage;
  }
});

test('missing curl errors persist across reopening, avoid automatic retries, and permit an explicit retry', async () => {
  const previousFetch = globalThis.fetch;
  const previousBridge = globalThis.__pluginUpdateBridge;
  const previousWarn = console.warn;
  const storage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  const values = new Map();
  let requests = 0;
  let shellRequests = 0;
  globalThis.fetch = async () => { requests++; throw new TypeError('CORS'); };
  globalThis.__pluginUpdateBridge = { execText: async () => { shellRequests++; throw new Error('ZNN_CURL_MISSING'); } };
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: key => values.get(key) ?? null, setItem: (key, value) => values.set(key, value) } });
  console.warn = () => {};
  const url = 'https://example.org/no-curl.json';
  try {
    const client = await updateClient();
    assert.equal(await client.checkPluginUpdate(url), null);
    assert.equal(client.cachedPluginUpdateError(url), 'curlMissing');
    const reopened = await updateClient();
    assert.equal(reopened.cachedPluginUpdateError(url), 'curlMissing');
    await reopened.checkPluginUpdate(url);
    assert.equal(requests, 1);
    assert.equal(shellRequests, 1);
    await reopened.checkPluginUpdate(url, true);
    assert.equal(requests, 2);
    assert.equal(shellRequests, 2);
  } finally {
    globalThis.fetch = previousFetch;
    globalThis.__pluginUpdateBridge = previousBridge;
    console.warn = previousWarn;
    if (storage) Object.defineProperty(globalThis, 'localStorage', storage);
    else delete globalThis.localStorage;
  }
});
