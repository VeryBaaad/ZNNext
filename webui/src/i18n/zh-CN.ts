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

import type { Dictionary } from "./en";

export const zhCN: Dictionary = {
  "plugins.curlMissing": "设备缺少 curl，可手动安装插件包。",

  "plugins.checkFailed": "插件更新检查失败。",

  "plugins.title": "插件",
  "plugins.name": "名称",
  "plugins.library": "库文件",
  "plugins.license": "许可证",
  "plugins.repository": "仓库",
  "plugins.empty": "尚未安装 Hook 引擎插件。",
  "plugins.update": "更新",
  "plugins.updating": "更新中…",
  "plugins.updateLabel": "将 {name} 更新到 {version}",
  "plugins.updated": "插件已更新，新进程将使用安装后的版本。",
  "plugins.updateFailed": "插件更新失败，请检查网络连接和插件包后重试。",
  "config.pluginUpdates": "检查插件更新",
  "config.pluginUpdates.true": "开启",
  "config.pluginUpdates.false": "关闭",
  "config.chainInlineHook": "链式 Inline Hook (实验性)",
  "config.chainInlineHook.true": "开启",
  "config.chainInlineHook.false": "关闭",
  "config.builtinZygisk": "启用内置 Zygisk（实验性）",
  "config.builtinZygisk.true": "开启",
  "config.builtinZygisk.false": "关闭",
  "config.isolateZygoteNext": "隔离 Zygote Next 挂载点",
  "config.isolateZygoteNext.true": "开启",
  "config.isolateZygoteNext.false": "关闭",
  "config.anonymousMemory": "匿名内存（实验性）",
  "config.anonymousMemory.true": "开启",
  "config.anonymousMemory.false": "关闭",
  "config.denylistPolicy": "Denylist 策略",
  "config.denylistPolicy.disabled": "禁用",
  "config.denylistPolicy.enforced": "强制",
  "config.denylistPolicy.umount_only": "仅卸载",
  "config.injectZygote": "注入主 Zygote",
  "config.injectZygote.true": "开启",
  "config.injectZygote.false": "关闭",
  "config.injectZygoteSecondary": "注入次级 Zygote",
  "config.injectZygoteSecondary.true": "开启",
  "config.injectZygoteSecondary.false": "关闭",
  "refresh.section.plugins": "插件列表",

  "topbar.themeLabel": "主题",
  "topbar.langLabel": "语言",

  "theme.auto": "跟随系统",
  "theme.light": "浅色",
  "theme.dark": "深色",

  "actions.copy": "复制",
  "actions.copied": "已复制",
  "actions.copyFailed": "复制失败",
  "actions.refresh": "刷新",

  "refresh.unavailable": "无法加载{section}。",
  "refresh.stale": "无法刷新{section}，当前显示 {time} 的数据。",
  "refresh.retry": "重试",
  "refresh.retrySection": "重新加载{section}",
  "refresh.section.status": "状态",
  "refresh.section.system": "设备信息",
  "refresh.section.modules": "模块列表",
  "refresh.section.zygiskModules": "Zygisk 模块列表",
  "refresh.section.config": "设置",

  "status.active": "已激活",
  "status.inactive": "未激活",

  "card.basic": "基本信息",
  "card.status": "状态",
  "card.settings": "设置",

  "zn.running": "运行中",
  "zn.stopped": "未运行",
  "zn.daemon": "守护进程",
  "zn.modules.title": "ZN 模块 ({n})",
  "zygisk.modules.title": "Zygisk 模块 ({n})",
  "zygisk.abi": "{n} 位 ABI",
  "zn.credit": "Designed by Mufanc, 5ec1cff & VeryBaaad",

  "info.version": "版本",
  "info.rootImpl": "Root 实现",
  "info.rootImpl.none": "未检测到",
  "info.mode": "当前模式",
  "info.modeReason.kernelUnavailable": "内核事件不可用。",
  "info.modeReason.ptraceUnavailable": "ptrace 不可用。",
  "info.modeReason.otherLoaderActive": "另一个加载器正在运行。",
  "info.modeReason.switchDeferred": "模式切换已推迟。",
  "info.modeReason.restartRequired": "切换模式需要重启 znnd。",
  "info.pageSize": "内存页大小",
  "info.unknown": "未知",

  "modules.disabled": "已停用",
  "modules.noDeclarations": "无可识别的声明",
  "modules.missingLibraries": "缺少库文件",
  "modules.waitingForTarget": "等待目标进程",
  "modules.processes": "{n} 个进程",
  "modules.failed": "{n} 条失败记录",
  "modules.copyFailure": "复制失败记录详情",
  "modules.failedTitle": "加载失败记录",
  "modules.failedBanner": "有 {n} 条加载失败记录，请查看模块列表。",
  "modules.noProcesses": "无进程",
  "modules.control": "模块加载",
  "modules.enable": "启用模块加载",
  "modules.disable": "停用模块加载",
  "modules.controlFailed": "无法修改模块加载状态。",
  "modules.reload": "重新加载",
  "modules.reloadFailed": "无法重新加载模块。",

  "config.inlineHook": "Inline Hook",
  "config.inlineHook32": "Inline Hook（32 位）",
  "config.pltHook": "PLT Hook",
  "config.pltHook32": "PLT Hook（32 位）",
  "config.mode": "跟踪模式",
  "config.linker": "使用自定义链接器",
  "config.linker.dynamic": "Dynamic Linker",
  "config.linker.csoloader": "CSOLoader",
  "config.linker.yukilinker": "YukiLinker",
  "config.mode.auto": "自动",
  "config.mode.kernel": "kernel events",
  "config.mode.ptrace": "ptrace mode",
  "config.mode.proc": "proc mode",
  "config.mode.late": "late mode",
  "config.modeSavedCurrent": "已保存。znnd 当前上报的跟踪模式为 {mode}。",
  "config.modeSavedStopped": "已保存。znnd 将在下次启动时读取此设置。",
  "config.modeSavedUnconfirmed": "已保存。无法确认当前跟踪模式。",
  "config.disableZn": "接管 ZygiskNext",
  "config.disableZn.true": "开启",
  "config.disableZn.false": "关闭",
  "config.hotUpdate": "热更新",
  "config.hotUpdate.true": "开启",
  "config.hotUpdate.false": "关闭",
  "config.debugdata": "gnu_debugdata 解压后端",
  "config.debugdata.lzma": "LZMA SDK",
  "config.debugdata.xz": "XZ Embedded",
  "config.debugdata.libarchive": "libarchive",
  "config.uiStyle": "界面样式",
  "config.saved": "已保存",
  "config.saveFailed": "保存失败",
  "config.disable": "禁用",

  "color.title": "Monet 取色工具",
  "color.seed": "种子色",
  "color.spec": "取色标准",
  "color.hue": "色相",
  "color.tone": "饱和度与明度",
  "color.reset": "恢复默认",
  "color.done": "完成",
  "color.close": "关闭",

  "miuix.monetEnable": "启用 Monet 颜色",

  "ui.material": "Material",
  "ui.miuix": "Miuix",
  "ui.zn": "类ZN风格",
  "ui.ios": "iOS 风格",

  "empty.title": "无卡片可绘制",

  "error.title": "无法读取数据",

  "diagnostics.title": "诊断摘要",
  "diagnostics.copy": "复制诊断摘要",
  "diagnostics.loadLogs": "载入近期日志",
  "diagnostics.refreshLogs": "刷新日志",
  "diagnostics.loadingLogs": "正在载入日志…",
  "diagnostics.retryLogs": "重试载入日志",
  "diagnostics.logsFailed": "无法载入近期日志。",
  "diagnostics.backendsTitle": "各 ABI 最近选定的 Hook 后端",
  "diagnostics.backendsEmpty": "暂无后端选择记录。",
  "diagnostics.backendsUnavailable": "无法读取后端选择记录。",
  "diagnostics.export": "导出报告",
  "diagnostics.exporting": "正在导出…",
  "diagnostics.exportFailed": "无法导出报告，请重试。",
  "diagnostics.bugreport": "导出 Bugreport",
  "diagnostics.bugreporting": "正在导出 Bugreport…",
  "diagnostics.saved": "报告已保存到 {path}",
  "diagnostics.historyTitle": "近期库加载记录",
  "diagnostics.historyLoading": "正在读取加载记录…",
  "diagnostics.historyFailed": "无法读取库加载记录。",
  "diagnostics.historyEmpty": "暂无近期库加载记录。",
  "diagnostics.historyLoaded": "加载成功",
  "diagnostics.historyLoadFailed": "加载失败",
  "zygisk.companionFdLeak":
    "Zygisk 模块遗留了未关闭的 companion 文件描述符，已自动关闭。",

  "footer.github": "Github",
};
