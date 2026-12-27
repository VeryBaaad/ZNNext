import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { runInNewContext } from 'node:vm';
import test from 'node:test';

const source = await readFile(new URL('../dev/ksu-mock.js', import.meta.url), 'utf8');

function mock(search = '') {
  const window = {
    fetch: () => { throw new Error('unexpected external request'); },
    setTimeout: callback => callback(),
  };
  runInNewContext(source, {
    window, location: { search }, URLSearchParams,
    localStorage: { setItem() {} }, console: { info() {} },
  });
  return { window, ctl: (command) => new Promise((resolve, reject) => {
    window.callback = (code, stdout, stderr) => code ? reject(new Error(stderr)) : resolve(JSON.parse(stdout));
    window.ksu.exec(command, {}, 'callback');
  }) };
}

test('preview selects and updates only the requested repository, ABI and library', async () => {
  const { window, ctl } = mock('?plugin-updates=true');
  const plugins = await ctl('znnd --ctl plugins');
  assert.equal(plugins.length, 5);
  assert.equal(plugins[3].license, "GPLv3");
  assert.equal((await ctl('znnd --ctl config')).pluginUpdates.value, 'true');
  assert.equal((await ctl('znnd --ctl config')).chainInlineHook.value, 'false');
  assert.equal((await ctl('znnd --ctl config')).isolateZygoteNext.value, 'false');
  assert.equal((await ctl('znnd --ctl config')).anonymousMemory.value, 'false');
  assert.equal((await ctl('znnd --ctl config')).injectZygote.value, 'true');
  assert.equal((await ctl('znnd --ctl config')).injectZygoteSecondary.value, 'true');
  assert.equal((await ctl('znnd --ctl config')).denylistPolicy.value, 'disabled');
  assert.equal((await ctl("znnd --ctl config-set anonymous-memory 'true'")).anonymousMemory.value, 'true');
  assert.equal((await ctl("znnd --ctl config-set inject-zygote 'false'")).injectZygote.value, 'false');
  assert.equal((await ctl("znnd --ctl config-set inject-zygote-secondary 'false'")).injectZygoteSecondary.value, 'false');
  assert.equal((await ctl("znnd --ctl config-set denylist-policy 'enforced'")).denylistPolicy.value, 'enforced');
  assert.equal((await ctl("znnd --ctl config-set chain-inline-hook 'true'")).chainInlineHook.value, 'true');
  assert.equal((await ctl("znnd --ctl config-set plugin-updates 'false'")).pluginUpdates.value, 'false');
  assert.equal(
    (await ctl("znnd --ctl config-set isolate-zygote-next 'true'"))
      .isolateZygoteNext.value,
    'true',
  );
  const update = JSON.parse(await (await window.fetch(plugins[0].updateUrl)).text());
  assert.equal(update.versionCode, 25);
  assert.equal(update.libUrl['arm64-v8a'].inline, 'https://plugin-preview.invalid/libinline_dobby-arm64-v8a.so');
  assert.equal(update.libUrl['armeabi-v7a'].inline, 'https://plugin-preview.invalid/libinline_dobby-armeabi-v7a.so');
  const script = `set -eu\numask 077\nplugin_lib=mock\n'znnd' --ctl plugin-install "$plugin_lib" '${plugins[0].repository}' 'arm64-v8a' 'libinline_dobby.so' 25`;
  await ctl(script);
  const installed = await ctl('znnd --ctl plugins');
  assert.equal(installed[0].versionCode, 25);
  assert.equal(installed[1].versionCode, 24);
  assert.equal(installed[3].versionCode, 18);
  await ctl(`znnd --ctl plugin-install '/tmp/update.so' '${plugins[0].repository}' 'armeabi-v7a' 'libinline_dobby.so' 25`);
  assert.equal((await ctl('znnd --ctl plugins'))[1].versionCode, 25);
  await assert.rejects(ctl(script), /does not match/);
  for (const operands of [
    `'/tmp/update.so' '${plugins[0].repository}'`,
    `'/tmp/update.so' 'https://example.com/foreign' 'arm64-v8a' 'libinline_dobby.so' 26`,
    `'/tmp/update.so' '${plugins[0].repository}' 'x86_64' 'libinline_dobby.so' 25`,
    `'/tmp/update.so' '${plugins[0].repository}' 'arm64-v8a' 'libplt_dobby.so' 25`,
    `'/tmp/update.so' '${plugins[0].repository}' 'arm64-v8a' 'libinline_dobby.so' 26`,
    `'/tmp/update.so' '${plugins[0].repository}' 'arm64-v8a' 'libinline_dobby.so' 2.5e1`,
  ]) await assert.rejects(ctl(`znnd --ctl plugin-install ${operands}`));
});

test('preview no-plugin devices offer only disable; failure override rejects installation', async () => {
  const empty = mock('?plugins=none');
  assert.equal((await empty.ctl('znnd --ctl plugins')).length, 0);
  const config = await empty.ctl('znnd --ctl config');
  assert.deepEqual(Array.from(config.inlineHook.options), ['disable']);
  assert.equal(config.inlineHook.value, 'disable');
  const failure = mock('?fail=plugin-install');
  await assert.rejects(failure.ctl("znnd --ctl plugin-install '/tmp/update.so' 'https://example.com/plugin_dobby.git' 'arm64-v8a' 'libinline_dobby.so' 25"), /forced failure/);
});

test('preview reports Zygisk modules only while the built-in Zygisk host is enabled', async () => {
  const disabled = mock();
  assert.deepEqual(await disabled.ctl('znnd --ctl zygisk-modules'), {
    enabled: false,
    modules: [],
  });
  await disabled.ctl("znnd --ctl config-set builtin-zygisk 'true'");
  const enabledAfterToggle = await disabled.ctl('znnd --ctl zygisk-modules');
  assert.equal(enabledAfterToggle.enabled, true);
  assert.deepEqual(enabledAfterToggle.modules.map(module => module.name), ['ZNNext', 'LSPosed']);

  const enabled = mock('?zygisk=on');
  const report = await enabled.ctl('znnd --ctl zygisk-modules');
  assert.equal(report.enabled, true);
  assert.deepEqual(report, enabledAfterToggle);
  assert.deepEqual(Array.from(report.modules[0].abis), ['arm64-v8a', 'armeabi-v7a']);
  assert.deepEqual(await mock('?zygisk=on&zygisk-modules=none').ctl('znnd --ctl zygisk-modules'), {
    enabled: true,
    modules: [],
  });
  const mixed = await mock('?zygisk=on&zygisk-modules=mixed').ctl('znnd --ctl zygisk-modules');
  assert.deepEqual(mixed.modules.slice(2).map(module => module.abis), [['armeabi-v7a'], ['arm64-v8a']]);
  await enabled.ctl("znnd --ctl config-set builtin-zygisk 'false'");
  assert.deepEqual(await enabled.ctl('znnd --ctl zygisk-modules'), {
    enabled: false,
    modules: [],
  });
});

test('preview can simulate CORS fallback and missing curl without contacting a remote host', async () => {
  const preview = mock('?plugin-fetch=cors');
  await assert.rejects(preview.window.fetch('https://plugin-preview.invalid/dobby.json'), /update request failed/);
  const checked = await preview.ctl(`command -v curl >/dev/null 2>&1\ncurl 'https://plugin-preview.invalid/dobby.json'`);
  assert.equal(checked.versionCode, 25);
  assert.equal(checked.libUrl['armeabi-v7a'].inline, 'https://plugin-preview.invalid/libinline_dobby-armeabi-v7a.so');
  const missing = mock('?curl=missing');
  await assert.rejects(missing.ctl(`command -v curl >/dev/null 2>&1\ncurl 'https://plugin-preview.invalid/dobby.json'`), /ZNN_CURL_MISSING/);
});
