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

ZNNext 施於 Android 5 以上。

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

主模 ZIP 之 `lib/`、`lib64/` 唯含 `libzn_loader.so`；Hook 引擎各自編成，不附於主模之包。插件依 Android ABI 分置於 `/data/adb/zygisknextsu/plugins/<ABI>/`，名為 `libinline_<id>.so` 或 `libplt_<id>.so`。無相應插件，則其 Hook 功能不啟；ZN 模塊仍由主模載入。

若 `/data/adb/zygisknextsu/plugins/` 中全無 `.so` 插件，安裝腳本自各倉庫 GitHub Latest Release（`releases/latest/download/`）取 Dobby 與 YukiPLT；riscv64 則以 rv64hook 代 Dobby。依已置 loader 之 ABI 各安其庫；已有任一插件，則不補置、不更新。ABI 未受支持、缺 `curl`，或下載、校驗有失，皆告其故而續安主模，亦可後手置插件。

各 `plugins/plugin_<id>/` 皆獨立倉庫，自具上游 Git submodule 及 CMake 編譯入口，主模不編之。諸倉庫須各自克隆；克隆本倉庫不兼取之。倉庫地址與可選之 `UpdateUrl` 設於各插件配置；`versionCode` 取該倉庫之 Git 提交數。

WebUI「插件」卡片讀 ELF 所藏之名、檔名、版本、倉庫與 License 原文，License 可用 SPDX，亦可用 `GPLv3` 等文字。插件兼導出 `znn_plugin_query` 以供運行時查詢；此二者之元信息皆由同一 CMake 配置生成。「檢查插件更新」初不啟；啟之，則讀更新 JSON（`version`、`versionCode`、`libUrl[ABI][kind]` 及可選之 `changelog`）。查成則緩存六小時，失敗則十五分。更新唯較 `versionCode`，不拘託管之所與發布之名，且唯取已裝插件之 ABI 與 inline／PLT 類別相合者。

發布之庫名含 ABI，如 `libinline_<id>-<ABI>.so`、`libplt_<id>-<ABI>.so`。按需亦可手置之：下載所需架構之庫，去其名中 `-<ABI>`，以 root 權限置入前述目錄；目錄未具則先建之。`<ABI>` 用 `arm64-v8a`、`armeabi-v7a` 等 Android ABI 名；若兼需兩者，則各置其庫於各自目錄。目錄權限設 `0755`，庫文件設 `0644`。

亦可於模塊目錄行 `bin/znnd --ctl plugin-install <庫文件> <倉庫URL> <ABI> <庫名> <versionCode>`。此令核驗 ELF 元信息與所指定之倉庫、ABI、庫名、版本後安置，不行安裝腳本。更新之引擎用於新注入之進程，已載入者不於運行中替換。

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
