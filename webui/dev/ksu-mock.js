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

(function () {
  if (window.ksu) return;

  var params = new URLSearchParams(location.search);

  var theme = params.get('theme');
  if (theme === 'light' || theme === 'dark' || theme === 'auto') {
    try {
      localStorage.setItem('znn_theme', theme);
    } catch (error) {}
  }

  var locale = params.get('locale');
  if (locale === 'en' || locale === 'zh-CN' || locale === 'lzh' || locale === 'ru') {
    try {
      localStorage.setItem('znn_locale', locale);
    } catch (error) {}
  }

  var ui = params.get('ui');
  if (ui === 'material' || ui === 'miuix' || ui === 'zn' || ui === 'ios') {
    try {
      localStorage.setItem('znn_ui', ui);
    } catch (error) {}
  }

  var seed = params.get('seed');
  if (seed) {
    var seedMatch = /^#?([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(seed);
    if (seedMatch) {
      var digits = seedMatch[1].toLowerCase();
      if (digits.length === 3) {
        digits =
          digits[0] + digits[0] +
          digits[1] + digits[1] +
          digits[2] + digits[2];
      }
      try {
        localStorage.setItem('znn_material_seed', '#' + digits);
      } catch (error) {}
    }
  }

  var spec = (params.get('spec') || '').toUpperCase().replace('-', '_');
  if (spec === '2021') spec = 'SPEC_2021';
  if (spec === '2025') spec = 'SPEC_2025';
  if (spec === 'SPEC_2021' || spec === 'SPEC_2025') {
    try {
      localStorage.setItem('znn_material_spec', spec);
    } catch (error) {}
  }

  if (params.get('ksu') === '0') return;

  var latency = Number(params.get('slow') || 120);
  var failures = (params.get('fail') || '').split(',').filter(Boolean);
  var readCounts = { status: 0, system: 0, modules: 0, 'zygisk-modules': 0, config: 0, plugins: 0, logs: 0, history: 0, backends: 0, bugreport: 0 };
  var moduleDir = '/data/adb/modules/zygisknextsu';
  var logcatCommand = "set -o pipefail; /system/bin/logcat -b main -d -v brief znndaemon:I '*:S' | /system/bin/tail -n 100";
  var historyCommand = "set -o pipefail; /system/bin/logcat -b main -d -v time ZNNextLoad:I '*:S' | /system/bin/tail -n 50";
  var sampleLibrary = params.get('history') === 'long'
    ? 'libexample_with_a_long_filename_for_narrow_diagnostic_history_rows_and_widescreen_layouts.so'
    : 'libsample.so';
  var loadHistory = [
    '11-28 13:55:12.781 I/ZNNextLoad( 3921): loaded 824 ' + sampleLibrary,
    '11-28 14:03:08.104 I/ZNNextLoad( 4002): failed 120 libother.so',
  ].join('\n');
  var daemonLogs = [
    '--------- beginning of main',
    'E/znndaemon( 4242): module verification failed: signature mismatch at /data/adb/modules/example/mazoku',
    'E/znndaemon( 4242): cannot serve daemon state: permission denied in /data/adb/zygisknextsu',
    'I/znndaemon( 4242): preview-only unknown entry from /data/user/0/com.example.private/files/session.txt',
  ].join('\n');
  var pid = function () {
    return 300 + Math.floor(Math.random() * 9000);
  };

  var CONFIG_KEYS = {
    inline: 'inlineHook',
    inline32: 'inlineHook32',
    plt: 'pltHook',
    plt32: 'pltHook32',
    mode: 'mode',
    linker: 'linker',
    debugdata: 'debugdata',
    'disable-zn': 'disableZn',
    'hot-update': 'hotUpdate',
    'plugin-updates': 'pluginUpdates',
    'chain-inline-hook': 'chainInlineHook',
    'builtin-zygisk': 'builtinZygisk',
    'isolate-zygote-next': 'isolateZygoteNext',
    'anonymous-memory': 'anonymousMemory',
    'inject-zygote': 'injectZygote',
    'inject-zygote-secondary': 'injectZygoteSecondary',
    'denylist-policy': 'denylistPolicy',
  };
  var configuredKeys = new Set();
  var previousConfig = null;
  var statusOverride = params.get('status');

  var config = {
    inlineHook: { value: 'dobby', options: ['dobby', 'shadowhook', 'disable'] },
    inlineHook32: { value: 'dobby', options: ['dobby', 'disable'] },
    pltHook: { value: 'lsplt', options: ['lsplt', 'disable'] },
    pltHook32: { value: 'lsplt', options: ['lsplt', 'disable'] },
    mode: { value: statusOverride === 'fallback' ? 'kernel' : 'proc', options: ['auto', 'kernel', 'ptrace', 'proc', 'late'] },
    linker: { value: params.get('linker') || 'dynamic', options: ['dynamic', 'csoloader', 'yukilinker'] },
    debugdata: { value: 'lzma', options: ['lzma', 'xz', 'libarchive'] },
    disableZn: { value: 'true', options: ['true', 'false'] },
    hotUpdate: { value: 'false', options: ['true', 'false'] },
    pluginUpdates: { value: params.get('plugin-updates') === 'false' ? 'false' : 'true', options: ['true', 'false'] },
    chainInlineHook: { value: params.get('chain-inline-hook') === 'true' ? 'true' : 'false', options: ['true', 'false'] },
    builtinZygisk: { value: params.get('zygisk') === 'on' ? 'true' : 'false', options: ['true', 'false'] },
    isolateZygoteNext: { value: params.get('isolate-zygote-next') === 'true' ? 'true' : 'false', options: ['true', 'false'] },
    anonymousMemory: { value: params.get('anonymous-memory') === 'true' ? 'true' : 'false', options: ['true', 'false'] },
    injectZygote: { value: params.get('inject-zygote') === 'false' ? 'false' : 'true', options: ['true', 'false'] },
    injectZygoteSecondary: { value: params.get('inject-zygote-secondary') === 'false' ? 'false' : 'true', options: ['true', 'false'] },
    denylistPolicy: { value: params.get('denylist-policy') || 'disabled', options: ['disabled', 'enforced', 'umount_only'] },
  };

  var plugins = params.get('plugins') === 'none' ? [] : [
    { id: 'dobby', kind: 'inline', abi: 'arm64-v8a', lib: 'libinline_dobby.so', name: 'Dobby', license: 'Apache License 2.0', versionCode: 24, repository: 'https://example.com/plugin_dobby.git', updateUrl: 'https://plugin-preview.invalid/dobby.json' },
    { id: 'dobby', kind: 'inline', abi: 'armeabi-v7a', lib: 'libinline_dobby.so', name: 'Dobby', license: 'Apache License 2.0', versionCode: 24, repository: 'https://example.com/plugin_dobby.git', updateUrl: 'https://plugin-preview.invalid/dobby.json' },
    { id: 'shadowhook', kind: 'inline', abi: 'arm64-v8a', lib: 'libinline_shadowhook.so', name: 'ShadowHook', license: 'MIT', versionCode: 13, repository: 'https://example.com/plugin_shadowhook' },
    { id: 'lsplt', kind: 'plt', abi: 'arm64-v8a', lib: 'libplt_lsplt.so', name: 'LSPlt', license: 'GPLv3', versionCode: 18, repository: 'https://example.com/plugin_lsplt.git', updateUrl: 'https://plugin-preview.invalid/lsplt.json' },
    { id: 'lsplt', kind: 'plt', abi: 'armeabi-v7a', lib: 'libplt_lsplt.so', name: 'LSPlt', license: 'GPLv3', versionCode: 18, repository: 'https://example.com/plugin_lsplt.git', updateUrl: 'https://plugin-preview.invalid/lsplt.json' },
  ];
  if (plugins.length === 0) {
    ['inlineHook', 'inlineHook32', 'pltHook', 'pltHook32'].forEach(function (key) {
      config[key] = { value: 'disable', options: ['disable'] };
    });
  }
  function pluginRelease(id) {
    var kind = id === 'dobby' ? 'inline' : 'plt';
    var versionCode = id === 'dobby' ? 25 : 18;
    var libUrl = {};
    ['arm64-v8a', 'armeabi-v7a'].forEach(function (abi) {
      libUrl[abi] = {};
      libUrl[abi][kind] = 'https://plugin-preview.invalid/lib' + kind + '_' + id + '-' + abi + '.so';
    });
    return { version: String(versionCode), versionCode: versionCode, libUrl: libUrl, changelog: 'https://plugin-preview.invalid/changelog.md' };
  }
  var originalFetch = window.fetch.bind(window);
  window.fetch = function (input, options) {
    var url = String(input);
    if (!url.startsWith('https://plugin-preview.invalid/')) return originalFetch(input, options);
    if (params.get('plugin-fetch') === 'cors' || failures.indexOf('plugin-update') >= 0) return Promise.reject(new Error('stub: update request failed'));
    return Promise.resolve({
      ok: true, status: 200, url: url,
      text: function () { return Promise.resolve(JSON.stringify(pluginRelease(url.includes('dobby') ? 'dobby' : 'lsplt'))); },
    });
  };

  var modules = [
    {
      id: 'zygisknextsu',
      name: 'ZNNext',
      version: 'v2.22.0.1',
      processes: [
        { pid: pid(), name: 'adbd' },
        { pid: pid(), name: 'netd' },
        { pid: pid(), name: 'artd' },
      ],
      failed: [],
    },
    {
      id: 'zygisk_lsposed',
      name: 'LSPosed',
      version: 'v1.9.2',
      processes: [
        { pid: pid(), name: 'artd' },
        { pid: pid(), name: 'hyos_spawner' },
      ],
      failed: [
        {
          name: '/apex/com.android.art/bin/artd',
          reason: 'memfd_create failed while preparing a module library',
          pid: pid(),
          lastSeenMs: Date.now(),
        },
        { name: 'hyos_spawner', reason: 'no injection window' },
      ],
    },
  ];

  var modulesOverride = params.get('modules');
  var zygiskModules = params.get('zygisk-modules') !== 'none' ? [
    { id: 'zygisknextsu', name: 'ZNNext', version: '3.2.0', abis: ['arm64-v8a', 'armeabi-v7a'] },
    { id: 'zygisk_lsposed', name: 'LSPosed', version: '1.9.2', abis: ['arm64-v8a', 'armeabi-v7a'] },
  ] : [];
  if (params.get('zygisk-modules') === 'mixed') {
    zygiskModules.push(
      { id: 'zygisk32_only', name: '32-bit Example', version: '1.0', abis: ['armeabi-v7a'] },
      { id: 'zygisk64_only', name: '64-bit Example', version: '1.0', abis: ['arm64-v8a'] },
    );
  }
  var disabledModule = {
    id: 'disabled_example',
    name: 'Disabled Example',
    version: 'v1.4.0',
    disabled: true,
    processes: [],
    failed: [],
  };
  var undeclaredModule = {
    id: 'undeclared_example',
    name: 'Undeclared Example',
    version: 'v1.6.0',
    disabled: false,
    declarationIssue: 'noDeclarations',
    processes: [],
    failed: [],
  };
  var missingLibrariesModule = {
    id: 'missing_libraries_example',
    name: 'Missing Libraries Example',
    version: 'v1.7.0',
    disabled: false,
    declarationIssue: 'missingLibraries',
    missingLibraries: [
      'lib/arm64-v8a/libexample.so',
      'lib/arm64-v8a/plugins/feature-set/release/libexample_module_with_optional_native_support_and_diagnostics.so',
    ],
    processes: [],
    failed: [],
  };
  var waitingModule = {
    id: 'waiting_example',
    name: 'Waiting Example',
    version: 'v1.0.0',
    waitingForTarget: true,
    processes: [],
    failed: [],
  };
  if (modulesOverride === 'none') {
    modules = [];
  } else if (modulesOverride === 'no-version') {
    delete modules[0].version;
  } else if (modulesOverride === 'disabled') {
    modules = [disabledModule];
  } else if (modulesOverride === 'no-declarations') {
    modules = [undeclaredModule];
  } else if (modulesOverride === 'missing-libraries') {
    modules = [missingLibrariesModule];
  } else if (modulesOverride === 'waiting') {
    modules = [waitingModule];
  } else if (modulesOverride === 'mixed') {
    modules = [
      disabledModule,
      undeclaredModule,
      {
        ...missingLibrariesModule,
        processes: [{ pid: 2215, name: 'native_service' }],
      },
      waitingModule,
      {
        id: 'idle_example',
        name: 'Idle Example',
        version: 'v3.0.0',
        disabled: false,
        processes: [],
        failed: [],
      },
      { ...modules[1], disabled: true },
      modules[0],
    ];
  }

  var state = {
    running: statusOverride !== 'inactive',
    mode: 'proc',
    config: config,
    modules: modules,
  };
  var recoveryActive = params.get('safe-boot') === 'active';
  var recoveryArmed = false;
  var recoveryEnabled = new Set();
  var recoveryModules = modules
    .filter(module => !module.disabled && module.declarationIssue !== 'noDeclarations')
    .map(module => module.id)
    .sort();

  function safeBoot(operands) {
    var action = operands[0];
    if (action === 'enable' && operands.length === 2) {
      if (!recoveryActive) throw new Error('safe boot is not active');
      if (!recoveryModules.includes(operands[1])) throw new Error('ineligible module: ' + operands[1]);
      recoveryEnabled.add(operands[1]);
    } else if (operands.length === 1 && (action === 'arm' || action === 'cancel')) {
      recoveryArmed = action === 'arm';
    } else if (action !== 'status' || operands.length !== 1) {
      throw new Error('usage: znnd --ctl safe-boot <status|arm|cancel|enable ID>');
    }
    return {
      active: recoveryActive,
      armed: recoveryArmed,
      enabled: Array.from(recoveryEnabled).sort(),
      paused: recoveryActive ? recoveryModules.filter(id => !recoveryEnabled.has(id)) : [],
    };
  }

  function moduleReport() {
    if (!state.running) return [];
    if (!recoveryActive) return state.modules;
    return state.modules.flatMap(module => {
      if (recoveryEnabled.has(module.id)) return [module];
      if (module.disabled || module.declarationIssue) return [{ ...module, processes: [], failed: [] }];
      return [];
    });
  }

  function isOptionalConfigKey(kind) {
    return kind === 'inline32' || kind === 'plt32';
  }

  function setConfigValue(kind, value) {
    if (value === null) {
      configuredKeys.delete(kind);
    } else {
      state.config[CONFIG_KEYS[kind]].value = value;
      configuredKeys.add(kind);
    }
    var primary = isOptionalConfigKey(kind) ? kind.slice(0, -2) : kind;
    var secondary = primary + '32';
    if (isOptionalConfigKey(secondary) && !configuredKeys.has(secondary)) {
      var engine = state.config[CONFIG_KEYS[primary]].value;
      var entry32 = state.config[CONFIG_KEYS[secondary]];
      entry32.value = entry32.options.indexOf(engine) >= 0 ? engine : entry32.options[0];
    }
    if (kind !== 'mode' || !state.running) return;
    switch (value) {
      case 'proc':
      case 'late':
        state.mode = value;
        break;
      case 'auto':
      case 'kernel':
        state.mode = statusOverride === 'fallback' ? 'proc' : 'kernel';
        break;
      case 'ptrace':
        if (state.mode === 'kernel') state.mode = 'proc';
        break;
    }
  }

  function exportConfig() {
    var exported = {};
    Object.keys(CONFIG_KEYS).forEach(function (kind) {
      if (isOptionalConfigKey(kind) && !configuredKeys.has(kind)) return;
      exported[kind] = state.config[CONFIG_KEYS[kind]].value;
    });
    return exported;
  }

  function diffConfig(cmd, operands) {
    if (operands.length !== 1) throw new Error('usage: znnd --ctl ' + cmd + ' <json>');
    var requested = JSON.parse(operands[0]);
    if (typeof requested !== 'object' || requested === null || Array.isArray(requested)) {
      throw new Error(cmd + ' requires a JSON object');
    }
    var requestedKeys = Object.keys(requested);
    requestedKeys.forEach(function (kind) {
      if (!Object.prototype.hasOwnProperty.call(CONFIG_KEYS, kind)) {
        throw new Error('unknown configuration key: ' + kind);
      }
    });
    var diff = compareConfig(requested);
    var keyCount = 0;
    for (var token of operands[0].matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)) {
      if (token[1]) keyCount += 1;
    }
    if (keyCount !== requestedKeys.length) {
      throw new Error('duplicate configuration key');
    }
    return diff;
  }

  function compareConfig(requested) {
    var current = exportConfig();
    var changes = {};
    Object.keys(CONFIG_KEYS).forEach(function (kind) {
      var target = requested[kind];
      if (isOptionalConfigKey(kind) && target == null) {
        target = null;
      } else if (target === undefined) {
        throw new Error('missing configuration key: ' + kind);
      } else if (typeof target !== 'string' || state.config[CONFIG_KEYS[kind]].options.indexOf(target) < 0) {
        throw new Error('invalid ' + kind + ' value for this device');
      }
      var previous = current[kind] ?? null;
      if (previous !== target) changes[kind] = { from: previous, to: target };
    });
    return { changes: changes };
  }

  function applyConfigChanges(diff, remember) {
    var changedKeys = Object.keys(diff.changes);
    if (remember && changedKeys.length) previousConfig = exportConfig();
    changedKeys.forEach(function (kind) {
      setConfigValue(kind, diff.changes[kind].to);
    });
    return diff;
  }

  function snapshot(cmd, operands) {
    switch (cmd) {
      case 'logs':
        return params.get('logs') === 'empty' ? '' : daemonLogs + '\n';
      case 'history':
        return params.get('history') === 'empty' ? '' : loadHistory + '\n';
      case 'backends':
        if (operands.length !== 0) throw new Error('usage: znnd --ctl backends');
        if (params.get('backends') === 'empty') return {};
        return {
          'arm64-v8a': { inline: 'dobby', plt: 'lsplt' },
          'armeabi-v7a': { plt: 'xhook' },
        };
      case 'bugreport':
        if (!operands[0] || operands.length > 2) throw new Error('invalid bug report arguments');
        return 'mock://Download/ZNNext-bugreport-' + Date.now() + '-' + readCounts.bugreport + '.tar.gz\n';
      case 'status': {
        var status = {
          running: state.running,
          pid: state.running ? 4242 : 0,
          mode: state.running ? state.mode : 'unknown',
        };
        if (state.running && statusOverride !== 'legacy') {
          status.version = 'v2.22.0.1-128-a1b2c3d-release';
          status.requestedMode = state.config.mode.value;
          if (statusOverride === 'fallback' && ['auto', 'kernel', 'late'].includes(status.requestedMode)) {
            status.modeReason = 'kernelUnavailable';
          }
        }
        return status;
      }
      case 'system':
        if (!state.running) {
          return {
            kernel: '',
            sdk: 0,
            abi: '',
            abilist: '',
            root: { magisk: '', kernelSU: '', apatch: '' },
          };
        }
        return {
          kernel: '5.15.148-android13-8-g2b4c1f0a1b2c-ab1234567',
          sdk: 34,
          pageSize: statusOverride === 'legacy' ? undefined : Number(params.get('pagesize') ?? 4096),
          abi: 'arm64-v8a',
          abilist: 'arm64-v8a,armeabi-v7a,armeabi',
          root: { magisk: null, kernelSU: 'ksud v3.0.0', apatch: null },
        };
      case 'modules':
        return moduleReport();
      case 'zygisk-modules': {
        var enabled = state.config.builtinZygisk.value === 'true';
        return { enabled: enabled, modules: enabled ? zygiskModules : [] };
      }
      case 'safe-boot':
        return safeBoot(operands);
      case 'update-check': {
        if (operands.length !== 0) throw new Error('usage: znnd --ctl update-check');
        var update = {
          status: 'notStaged',
          hotUpdateEnabled: state.config.hotUpdate.value === 'true',
          installedVersion: 'v2.22.0.1',
        };
        var stage = params.get('update');
        var details = {
          incomplete: 'lib64/libzn_loader.so is missing',
          notExecutable: 'bin/znnd is not executable',
          verificationFailed: 'signature verification failed',
          unreadable: 'permission denied reading the staging directory',
        };
        if (stage === 'ready' || stage === 'notExecutable') update.stagedVersion = 'v2.22.0.2';
        if (Object.prototype.hasOwnProperty.call(details, stage)) {
          update.status = stage;
          update.detail = details[stage];
        } else if (stage === 'ready' || stage === 'disabled' || stage === 'removed') {
          update.status = stage;
        }
        return update;
      }
      case 'plugin-update': {
        return pluginRelease(operands[0]);
      }
      case 'plugins':
        return plugins;
      case 'plugin-install': {
        if (operands.length !== 5) throw new Error('usage: znnd --ctl plugin-install <FILE> <REPOSITORY> <ABI> <LIB> <VERSION_CODE>');
        var repository = operands[1];
        var installed = plugins.find(function (plugin) {
          return plugin.repository === repository && plugin.abi === operands[2] && plugin.lib === operands[3];
        });
        var versionCode = Number(operands[4]);
        if (!installed || !/^[0-9]+$/.test(operands[4]) || !Number.isSafeInteger(versionCode) || versionCode <= installed.versionCode || versionCode !== pluginRelease(installed.id).versionCode) {
          throw new Error('plugin library does not match the requested update');
        }
        installed.versionCode = versionCode;
        return { installed: true };
      }
      case 'config':
        return state.config;
      case 'config-export':
        if (operands.length !== 0) {
          throw new Error('usage: znnd --ctl config-export');
        }
        return exportConfig();
      case 'config-diff':
        return diffConfig(cmd, operands);
      case 'config-import':
        return applyConfigChanges(diffConfig(cmd, operands), true);
      case 'config-reset':
        if (operands.length !== 0) throw new Error('usage: znnd --ctl config-reset');
        return applyConfigChanges(compareConfig({
          inline: state.config.inlineHook.options[0],
          plt: state.config.pltHook.options[0],
          mode: 'auto',
          linker: 'dynamic',
          debugdata: state.config.debugdata.options[0],
          'disable-zn': 'true',
          'hot-update': 'false',
          'plugin-updates': 'false',
          'chain-inline-hook': 'false',
        }), true);
      case 'config-undo': {
        if (operands.length !== 0) throw new Error('usage: znnd --ctl config-undo');
        if (previousConfig === null) throw new Error('no configuration change to undo');
        var undone = applyConfigChanges(compareConfig(previousConfig), false);
        previousConfig = null;
        return undone;
      }
      case 'config-set': {
        var kind = operands[0];
        var value = operands[1];
        var key = CONFIG_KEYS[kind];
        var entry = key ? state.config[key] : null;
        if (!entry) {
          throw new Error(
            'usage: znnd --ctl config-set <inline|inline32|plt|plt32|mode|linker|debugdata|disable-zn|hot-update|plugin-updates|chain-inline-hook> <value>',
          );
        }
        if (entry.options.indexOf(value) < 0) {
          throw new Error('invalid ' + kind + ' value "' + value + '" for this device');
        }
        var before = exportConfig();
        if (before[kind] !== value) previousConfig = before;
        setConfigValue(kind, value);
        return state.config;
      }
      default:
        throw new Error('unknown command: ' + cmd);
    }
  }

  function splitCommand(command) {
    var tokens = [];
    var current = '';
    var quoted = false;
    var started = false;
    for (var i = 0; i < command.length; i++) {
      var ch = command.charAt(i);
      if (ch === '\\' && !quoted && i + 1 < command.length) {
        current += command.charAt(++i);
        started = true;
      } else if (ch === "'") {
        quoted = !quoted;
        started = true;
      } else if (!quoted && /\s/.test(ch)) {
        if (started) {
          tokens.push(current);
          current = '';
          started = false;
        }
      } else {
        current += ch;
        started = true;
      }
    }
    if (started) tokens.push(current);
    return tokens;
  }

  window.ksu = {
    exec: function (command, options, callbackName) {
      window.setTimeout(function () {
        var argc = splitCommand(command);
        if (command.startsWith('set -eu\numask 077\n')) {
          argc = splitCommand(command.split('\n').slice(-1)[0]);
        }
        var ctl = argc.indexOf('--ctl');
        var cmd = ctl >= 0 ? argc[ctl + 1] : '';
        var operands = ctl >= 0 ? argc.slice(ctl + 2) : [];
        if (command.includes('command -v curl ') && params.get('curl') === 'missing') {
          window[callbackName](127, '', 'ZNN_CURL_MISSING');
          return;
        }
        if (command.startsWith('command -v curl ')) {
          cmd = 'plugin-update';
          operands = [command.includes('dobby.json') ? 'dobby' : 'lsplt'];
        }
        if (command === logcatCommand) {
          cmd = 'logs';
        } else if (command === historyCommand) {
          cmd = 'history';
        } else if (argc[0] === '/system/bin/sh' && argc[1] === moduleDir + '/bugreport.sh') {
          cmd = 'bugreport';
          operands = argc.slice(2);
        }
        var scheduledFailure = false;
        if (Object.prototype.hasOwnProperty.call(readCounts, cmd)) {
          readCounts[cmd] += 1;
          scheduledFailure = failures.indexOf(cmd + '@' + readCounts[cmd]) >= 0;
        }
        if (failures.indexOf(cmd) >= 0 || scheduledFailure) {
          window[callbackName](1, '', 'stub: forced failure for "' + cmd + '"');
          return;
        }
        try {
          var output = snapshot(cmd, operands);
          window[callbackName](0, typeof output === 'string' ? output : JSON.stringify(output), '');
        } catch (error) {
          window[callbackName](1, '', String(error && error.message ? error.message : error));
        }
      }, latency);
    },
    moduleInfo: function () {
      return JSON.stringify({ moduleDir: moduleDir });
    },
    toast: function (message) {
      console.info('[znn preview] toast:', message);
    },
    fullScreen: function () {},
    enableEdgeToEdge: function () {},
    listPackages: function () {
      return '[]';
    },
  };

  console.info(
    '[znn preview] KernelSU bridge stubbed. Overrides: ?ksu=0 ?status=inactive|legacy|fallback ?safe-boot=active ?pagesize=16384 ?modules=none|no-version|disabled|no-declarations|missing-libraries|waiting|mixed ?logs=empty ?history=empty|long ?backends=empty ' +
      '?update=notStaged|ready|disabled|removed|incomplete|notExecutable|verificationFailed|unreadable ' +
      '?plugins=none ?zygisk=on|off&zygisk-modules=none|mixed ?plugin-updates=true|false ?plugin-fetch=cors ?curl=missing ?fail=plugin-update,plugin-install ?ui=material|miuix|zn|ios ?theme=light|dark|auto ?locale=zh-CN|lzh|en|ru ?slow=MS ?fail=logs@1,history@1,backends@1,bugreport@1',
  );
})();
