<div align="center">

# ZNNext

**自草創而獨立，別為一體之 Zygisk Next API 實現也。**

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

[English](README.md) [中文（简体）](README_zh-CN.md) [Русский](README_ru.md)

</div>

> [!IMPORTANT]
> ZNNext is not a **Zygisk** implementation
> 
> ZNNext 不是一个 **Zygisk** 实现

---

### 緣起

ZNNext 者，開源之 Magisk 模塊也，所以行 Zygisk Next API，既期躬行，亦欲軼乎原作。

此模塊能將代碼注入凡由 `init` 分衍之進程。

> [!NOTE]
> Zygisk Next API 始見於閉源之 v1.2.0-preview1 版；當是時，開源項目未有能載此「ZN 模塊」者。
> 
> 故余創此項目，專為開源而設。

---

### 容

ZNNext 需 Android 5.0 以上，且 Linux 內核版本爲 3.4 以上。

所容之架：arm64-v8a、armeabi-v7a、armeabi、x86_64、x86、riscv64、mips64、mips

> [!TIP]
> 數端或不行於若干之核，然無礙日用。

---

### 編譯

`armeabi`、`x86`、`riscv64`、`mips64`、`mips` 須自行編譯。以 `--abis` 擇其架構。

```sh
python3 build.py zipRelease --abis riscv64
```

欲得調試版，用 `zipDebug`。所成之包在 `module/build/outputs/release/`，加 `--split-debug-symbols` 可兼得 `.symbols.zip`。

---

### 獨立 Hook 插件

官方插件倉庫：[ZNNPlugins](https://github.com/ZNNPlugins)。

安置 Hook 引擎有二法：

#### 1. 手動安置

將插件 ELF 文件置於 `/data/adb/zygisknextsu/plugins/<ABI>/`，目錄權限設 `0755`，庫文件權限設 `0644`。

#### 2. 以命令安置

行：

```sh
/data/adb/modules/zygisknextsu/bin/znnd --ctl plugin-install <庫文件.so>
```

---

### znmod 命令

與 Zygisk Next 所供之 znmod 命令同，唯 ZNNext 永存模塊狀態。

```sh
znnctl znmod <enable|disable|reload> <mod[:lib]> [svc]
```

* `mod`：所操作之模塊 ID
* `:lib`：相對徑或文件名
* `svc`：目標徑或目標進程名

---

### 安置

1. 安置 Magisk 26402+，或 KernelSU 11425+，或 APatch 10700+
2. [下](#下) ZNNext 模塊 ZIP 包，於所根管理器（判官）中安置之
3. 復啟
4. 啟模之網界，始爾自定規制之遊 :)

---

### 下

| 徑 | 源 |
| --- | --- |
| Stable | [GitHub Releases](https://github.com/VeryBaaad/ZNNext/releases) |
| CI | [GitHub Actions](https://github.com/VeryBaaad/ZNNext/actions/workflows/ci.yml?query=branch%3Amaster) |

註：調版唯見於 GitHub Actions。

---

### 求助與共襄

**所納錯之報，唯出於最新調建者。**

**助譯者，須為所譯語之母語者。**

- GitHub issues: [Issues](https://github.com/VeryBaaad/ZNNext/issues/)
- Pull Requests: [Pull Requests](https://github.com/VeryBaaad/ZNNext/pulls/)
- GitHub discussions: [Discussions](https://github.com/VeryBaaad/ZNNext/discussions)

---

### 紀版之法

v[Major].[Minor].[Patch][.Revision]

- Major / Minor / Patch：與語義化版本同。
- Revision：蓋循舊制而修內裡，其外象無易也。（非必）

---

### 營造典籍

- [ZygiskNextModuleSample](https://github.com/5ec1cff/ZygiskNextModuleSample)：模示
- [hyos_runtime.md](https://github.com/Dr-TSNG/ZygiskNext/blob/main/docs/hyos_runtime.md)：HyperOS Runtime 之用

---

### 鳴謝

此項目之成，實賴諸開源項目之力：

- [Magisk](https://github.com/topjohnwu/Magisk/)：使諸事皆成
- [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext)：原樞機之所參
- [libcxx](https://github.com/LSPosed/prefab-libcxx)：libc++ 鏈靜之接
- [LZMA SDK](https://www.7-zip.org/sdk.html): 7-Zip
- [xz-embedded](https://github.com/tukaani-project/xz-embedded): XZ Embedded
- [libarchive](https://github.com/libarchive/libarchive): Multi-format archive and compression library

---

### 許

ZNNext 所採之許可如左：

- [**GNU 眾所通用之許第三版（GPL-3）**](LICENSE).
- [**創制者與襄贊皆為女同者公共許第二版（DCLPLv2）**](LICENSE-DCLPL).

第三方許可之文，已原附於模包之 `licenses/` 下。
