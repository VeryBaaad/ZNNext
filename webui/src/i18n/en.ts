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

export const en: Record<string, string> = {
  "plugins.curlMissing":
    "This device has no curl. You can install the plugin package manually.",

  "plugins.checkFailed": "Couldn’t check for plugin updates.",

  "plugins.title": "Plugins",
  "plugins.name": "Name",
  "plugins.library": "Library",
  "plugins.license": "License",
  "plugins.repository": "Repository",
  "plugins.empty": "No hook plugins installed.",
  "plugins.update": "Update",
  "plugins.updating": "Updating…",
  "plugins.updateLabel": "Update {name} to {version}",
  "plugins.updated":
    "Plugin updated. New processes will use the installed version.",
  "plugins.updateFailed":
    "Couldn’t update the plugin. Check the connection and plugin package, then try again.",
  "config.pluginUpdates": "Check plugin updates",
  "config.pluginUpdates.true": "Enabled",
  "config.pluginUpdates.false": "Disabled",
  "config.chainInlineHook": "Chained Inline Hook (Experimental)",
  "config.chainInlineHook.true": "Enabled",
  "config.chainInlineHook.false": "Disabled",
  "config.builtinZygisk": "Enable built-in Zygisk (Experimental)",
  "config.builtinZygisk.true": "Enabled",
  "config.builtinZygisk.false": "Disabled",
  "config.isolateZygoteNext": "Isolate Zygote Next mounts",
  "config.isolateZygoteNext.true": "Enabled",
  "config.isolateZygoteNext.false": "Disabled",
  "config.anonymousMemory": "Anonymous memory (Experimental)",
  "config.anonymousMemory.true": "Enabled",
  "config.anonymousMemory.false": "Disabled",
  "config.denylistPolicy": "Denylist Policy",
  "config.denylistPolicy.disabled": "Disabled",
  "config.denylistPolicy.enforced": "Enforced",
  "config.denylistPolicy.umount_only": "Umount Only",
  "config.injectZygote": "Inject into primary zygote",
  "config.injectZygote.true": "Enabled",
  "config.injectZygote.false": "Disabled",
  "config.injectZygoteSecondary": "Inject into secondary zygote",
  "config.injectZygoteSecondary.true": "Enabled",
  "config.injectZygoteSecondary.false": "Disabled",
  "refresh.section.plugins": "the plugin list",

  "topbar.themeLabel": "Theme",
  "topbar.langLabel": "Language",

  "theme.auto": "Follow system",
  "theme.light": "Light",
  "theme.dark": "Dark",

  "actions.copy": "Copy",
  "actions.copied": "Copied",
  "actions.copyFailed": "Copy failed",
  "actions.refresh": "Refresh",

  "refresh.unavailable": "Couldn’t load {section}.",
  "refresh.stale": "Couldn’t refresh {section}. Showing data from {time}.",
  "refresh.retry": "Retry",
  "refresh.retrySection": "Retry loading {section}",
  "refresh.section.status": "status",
  "refresh.section.system": "device information",
  "refresh.section.modules": "the module list",
  "refresh.section.zygiskModules": "the Zygisk module list",
  "refresh.section.config": "settings",

  "status.active": "Active",
  "status.inactive": "Inactive",

  "card.basic": "Basic Information",
  "card.status": "Status",
  "card.settings": "Settings",

  "zn.running": "Running",
  "zn.stopped": "Not running",
  "zn.daemon": "Daemon",
  "zn.modules.title": "ZN Modules ({n})",
  "zygisk.modules.title": "Zygisk Modules ({n})",
  "zygisk.abi": "{n}-bit ABI",
  "zn.credit": "Designed by Mufanc, 5ec1cff & VeryBaaad",

  "info.version": "Version",
  "info.rootImpl": "Root Implementation",
  "info.rootImpl.none": "None detected",
  "info.mode": "Current Mode",
  "info.modeReason.kernelUnavailable": "Kernel events are unavailable.",
  "info.modeReason.ptraceUnavailable": "ptrace is unavailable.",
  "info.modeReason.otherLoaderActive": "Another loader is active.",
  "info.modeReason.switchDeferred": "The mode change is deferred.",
  "info.modeReason.restartRequired": "The mode change requires a znnd restart.",
  "info.pageSize": "Memory page size",
  "info.unknown": "Unknown",

  "modules.disabled": "Disabled",
  "modules.noDeclarations": "No recognized declarations",
  "modules.missingLibraries": "Missing library files",
  "modules.waitingForTarget": "Waiting for target process",
  "modules.processes": "{n} processes",
  "modules.failed": "Failure records ({n})",
  "modules.copyFailure": "Copy failure details",
  "modules.failedTitle": "Load failure records",
  "modules.failedBanner":
    "Review load failure records ({n}) in the module list.",
  "modules.noProcesses": "No processes",
  "modules.control": "Load module",
  "modules.enable": "Enable module loading",
  "modules.disable": "Disable module loading",
  "modules.controlFailed": "Couldn’t change module loading state.",
  "modules.reload": "Reload",
  "modules.reloadFailed": "Couldn’t reload the module.",

  "config.inlineHook": "Inline Hook",
  "config.inlineHook32": "Inline Hook (32-bit)",
  "config.pltHook": "PLT Hook",
  "config.pltHook32": "PLT Hook (32-bit)",
  "config.mode": "Tracking Mode",
  "config.linker": "Use custom linker",
  "config.linker.dynamic": "Dynamic Linker",
  "config.linker.csoloader": "CSOLoader",
  "config.linker.yukilinker": "YukiLinker",
  "config.mode.auto": "Auto",
  "config.mode.kernel": "kernel events",
  "config.mode.ptrace": "ptrace mode",
  "config.mode.proc": "proc mode",
  "config.mode.late": "late mode",
  "config.modeSavedCurrent": "Saved. znnd currently reports {mode}.",
  "config.modeSavedStopped":
    "Saved. znnd will read this setting the next time it starts.",
  "config.modeSavedUnconfirmed":
    "Saved. The current tracking mode could not be confirmed.",
  "config.disableZn": "Take over ZygiskNext",
  "config.disableZn.true": "On",
  "config.disableZn.false": "Off",
  "config.hotUpdate": "Hot Update",
  "config.hotUpdate.true": "On",
  "config.hotUpdate.false": "Off",
  "config.debugdata": "gnu_debugdata decompressor",
  "config.debugdata.lzma": "LZMA SDK",
  "config.debugdata.xz": "XZ Embedded",
  "config.debugdata.libarchive": "libarchive",
  "config.uiStyle": "UI style",
  "config.saved": "Saved",
  "config.saveFailed": "Failed to save configuration",
  "config.disable": "Disable",

  "color.title": "Monet color tool",
  "color.seed": "Seed color",
  "color.spec": "Color spec",
  "color.hue": "Hue",
  "color.tone": "Saturation and brightness",
  "color.reset": "Reset",
  "color.done": "Done",
  "color.close": "Close",

  "miuix.monetEnable": "Enable Monet colors",

  "ui.material": "Material",
  "ui.miuix": "Miuix",
  "ui.zn": "ZN-like",
  "ui.ios": "iOS Design",

  "empty.title": "No cards to display",

  "error.title": "Failed to load data",

  "diagnostics.title": "Diagnostic summary",
  "diagnostics.copy": "Copy diagnostic summary",
  "diagnostics.loadLogs": "Load recent logs",
  "diagnostics.refreshLogs": "Refresh logs",
  "diagnostics.loadingLogs": "Loading logs…",
  "diagnostics.retryLogs": "Retry loading logs",
  "diagnostics.logsFailed": "Couldn’t load recent logs.",
  "diagnostics.backendsTitle": "Last selected hook backends by ABI",
  "diagnostics.backendsEmpty": "No backend selections recorded.",
  "diagnostics.backendsUnavailable": "Couldn’t read backend selections.",
  "diagnostics.export": "Export report",
  "diagnostics.exporting": "Exporting…",
  "diagnostics.exportFailed": "Couldn’t export the report. Try again.",
  "diagnostics.bugreport": "Export Bugreport",
  "diagnostics.bugreporting": "Exporting Bugreport…",
  "diagnostics.saved": "Report saved to {path}",
  "diagnostics.historyTitle": "Recent library loads",
  "diagnostics.historyLoading": "Loading history…",
  "diagnostics.historyFailed": "Couldn’t read library load history.",
  "diagnostics.historyEmpty": "No recent library loads.",
  "diagnostics.historyLoaded": "Loaded",
  "diagnostics.historyLoadFailed": "Load failed",
  "zygisk.companionFdLeak":
    "A Zygisk module left a companion file descriptor open. It was closed automatically.",

  "footer.github": "Github",
};

export type Dictionary = Record<string, string>;
