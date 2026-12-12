<div align="center">

# ZNNext

**A from-scratch, standalone implementation of the Zygisk Next API.**

[![Build][build-badge]][build-url]
[![Version][version-badge]][version-url]
[![GitHub Downloads][download-badge]][download-url]
[![License][license-badge]][license-url]
[![License-DCLPL][license-dclpl-badge]][license-dclpl-url]

[build-badge]: https://img.shields.io/github/actions/workflow/status/VeryBaaad/ZNNext/ci.yml?branch=master&event=push
[build-url]: https://github.com/VeryBaaad/ZNNext/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush
[version-badge]: https://img.shields.io/github/v/release/VeryBaaad/ZNNext
[version-url]: https://github.com/VeryBaaad/ZNNext/releases/latest
[download-badge]: https://img.shields.io/github/downloads/VeryBaaad/ZNNext/total
[download-url]: https://github.com/VeryBaaad/ZNNext/releases/
[license-badge]: https://img.shields.io/github/license/VeryBaaad/ZNNext
[license-url]: LICENSE
[license-dclpl-badge]: https://img.shields.io/badge/license-DCLPL--2.0-orange
[license-dclpl-url]: LICENSE-DCLPL

[English](README.md) [文言（華夏）](README_lzh.md) [Русский](README_ru.md)

</div>

> [!IMPORTANT]
> ZNNext is not a **Zygisk** implementation
> 
> ZNNext 不是一个 **Zygisk** 实现

---

### 介绍

ZNNext 是一个开源的 Magisk 模块用于实现 Zygisk Next API，旨在提供好用，超越原作的实现。

该模块可以向由 `init` fork 出的进程注入代码。

> [!NOTE]
> Zygisk Next API在 Zygisk Next 闭源后的 v1.2.0-preview1 版本被内置，在那时，没有任何一个开源的项目来加载这些 “ZN 模块”。
> 
> 因此，我创建了这个为开源而生的项目。

---

### 兼容性

ZNNext 支持 Android 5 及以上

支持的处理器架构：arm64-v8a，armeabi-v7a，armeabi，x86_64，x86，riscv64，mips64，mips

> [!TIP]
> 一些功能在某些不支持的 Linux 内核上不可用，但不影响日常使用。

---

### 编译

`armeabi`、`x86`、`riscv64`、`mips64` 和 `mips` 需自行编译。用 `--abis` 指定目标架构。

```sh
python3 build.py zipRelease --abis riscv64
```

调试版使用 `zipDebug`。产物位于 `module/build/outputs/release/`，加上 `--split-debug-symbols` 可同时生成 `.symbols.zip`。

---

### 独立 Hook 插件

官方插件仓库：[ZNNPlugins](https://github.com/ZNNPlugins)。

主模块 ZIP 的 `lib/` 和 `lib64/` 只包含 `libzn_loader.so`；Hook 引擎独立构建，不随主模块打包。插件按 ABI 放在 `/data/adb/zygisknextsu/plugins/<ABI>/`，文件名为 `libinline_<id>.so` 或 `libplt_<id>.so`。没有插件时对应 Hook 功能关闭，ZN 模块的加载机制仍由主模块提供。

当 `/data/adb/zygisknextsu/plugins/` 中没有任何 `.so` 插件时，安装脚本会从各插件仓库的 GitHub Latest Release（`releases/latest/download/`）下载 Dobby 和 YukiPLT；riscv64 使用 rv64hook 替代 Dobby。脚本按已安装的 loader ABI 安装，已有任何插件时不补装或更新。ABI 不受支持、缺少 `curl`、下载或校验失败时会提示原因，主模块仍可继续安装，也可随后手动安装插件。

每个引擎的独立仓库位于 `plugins/plugin_<id>/`，包含自身上游 Git submodule 和 CMake 构建入口；该目录用于分别推送新仓库，主模块构建不访问它们。仓库地址和可选 `UpdateUrl` 在各插件配置中填写，版本号取该插件仓库的 Git commit count。

WebUI 的“插件”卡片展示 ELF 内的名称、文件名、版本、仓库链接和 License 原文（支持 SPDX 或 `GPLv3` 等自由文本）。插件还导出 `znn_plugin_query` 用于运行时查询，同一份 CMake 配置同时生成两种元信息。“检查插件更新”默认关闭；启用后读取更新 JSON（`version`、`versionCode`、`libUrl[ABI][kind]` 和可选的 `changelog`，其中 `kind` 为 `inline` 或 `plt`），成功结果缓存 6 小时、失败缓存 15 分钟。更新只比较 `versionCode`，与托管平台和 release 名称无关，并仅提供与已安装插件的 ABI 和 Hook 类型匹配的库。

插件 Releases 提供独立的 `libinline_<id>-<ABI>.so` 或 `libplt_<id>-<ABI>.so`。如需手动安装，下载所需 Android ABI 的库，去掉文件名中的 `-<ABI>` 后缀，再以 root 权限复制到 `/data/adb/zygisknextsu/plugins/<ABI>/`，目录不存在时先创建。例如，将 `libinline_dobby-arm64-v8a.so` 放为 `/data/adb/zygisknextsu/plugins/arm64-v8a/libinline_dobby.so`。若同时需要 `arm64-v8a` 和 `armeabi-v7a`，须分别放入各自的 ABI 目录。目录权限设为 `0755`，库文件权限设为 `0644`。

也可在已安装的模块目录中使用 `bin/znnd --ctl plugin-install <库文件.so> <仓库URL> <ABI> <库文件名> <versionCode>`。安装器核验 ELF 内的 ABI、库名、仓库和精确版本号后原子写入，不会运行安装脚本。更新从新注入的进程生效；已经加载的引擎不会在运行中被替换。

---

### 安装

1. 安装 Magisk 26402+ 或者 KernelSU 11425+ 或者 APatch 10700+
2. [下载](#下载) ZNNext 模块 ZIP，并在你的 root 管理器中安装
3. 重启
4. 打开模块的WebUI，开启你的配置之旅 :)

---

### 下载

| Channel | Source |
| --- | --- |
| Stable | [GitHub Releases](https://github.com/VeryBaaad/ZNNext/releases) |
| CI | [GitHub Actions](https://github.com/VeryBaaad/ZNNext/actions/workflows/ci.yml?query=branch%3Amaster) |

NOTE: 调试版本仅在 GitHub Actions 中提供。

---

### 帮助或贡献

** 我们只接受 **最新的调试版本构建****

** 在贡献之前，请先确认你为贡献语言的 **母语者****

- GitHub issues: [Issues](https://github.com/VeryBaaad/ZNNext/issues/)
- Pull Requests: [Pull Requests](https://github.com/VeryBaaad/ZNNext/pulls/)
- GitHub discussions: [Discussions](https://github.com/VeryBaaad/ZNNext/discussions)

---

### 版本命名

v[Major].[Minor].[Patch][.Revision]

- Major / Minor / Patch: 和语义化版本保持一致。
- Revision: 进行了影响内部行为，而不影响外部行为的向下兼容变更（非必需）

---

### 开发资源

- [ZygiskNextModuleSample](https://github.com/5ec1cff/ZygiskNextModuleSample): 模块示例
- [hyos_runtime.md](https://github.com/Dr-TSNG/ZygiskNext/blob/main/docs/hyos_runtime.md): HyperOS Runtime示例

---

### 鸣谢

项目的制成离不开这些开源项目的付出：

- [Magisk](https://github.com/topjohnwu/Magisk/): 使一切成为可能
- [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext): 原始 API 参考
- [libcxx](https://github.com/LSPosed/prefab-libcxx): libc++ 静态链接器
- [LZMA SDK](https://www.7-zip.org/sdk.html): 7-Zip
- [xz-embedded](https://github.com/tukaani-project/xz-embedded): XZ Embedded
- [libarchive](https://github.com/libarchive/libarchive): Multi-format archive and compression library

---

### 许可证

ZNNext 采用了以下许可证：

- [**GNU General Public License v3 (GPL-3)**](LICENSE).
- [**Developers And Contributors Are Lesbians Public License v2.0 (DCLPLv2)**](LICENSE-DCLPL).

第三方协议已在模块压缩包中的 `licenses/` 被存放。
