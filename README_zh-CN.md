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

ZNNext 要求 Android 5.0 及以上，且 Linux 内核版本为 3.4 及以上。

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

安装新的 Hook 引擎有以下两种方式：

#### 1. 手动安装

将插件 ELF 文件放入 `/data/adb/zygisknextsu/plugins/<ABI>/`，目录权限设置为 `0755`，库文件权限设置为 `0644`。

#### 2. 使用命令安装

运行：

```sh
/data/adb/modules/zygisknextsu/bin/znnd --ctl plugin-install <库文件.so>
```

---

### znmod 命令

与 Zygisk Next 提供的 znmod 命令一致，唯一的不同点是 ZNNext 会永久储存模块状态。

```sh
znnctl znmod <enable|disable|reload> <mod[:lib]> [svc]
```

* `mod`: 操作的模块 ID
* `:lib`: 相对路径或文件名
* `svc`: 目标路径或目标进程名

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
