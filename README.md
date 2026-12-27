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

[中文（简体）](README_zh-CN.md) [文言（華夏）](README_lzh.md) [Русский](README_ru.md)

</div>

> [!IMPORTANT]
> ZNNext primarily provides the Zygisk Next API, not the optional Zygisk API.

---

### Introduction

ZNNext is an open-source Magisk module designed to provide the Zygisk Next API, striving to both implement and surpass the original Zygisk Next.

This module enables code injection into any process forked from `init`.

> [!NOTE]
> The Zygisk Next API was introduced in the closed-source v1.2.0-preview1 release of Zygisk Next; at that time, no existing open-source project was capable of loading these "ZN modules".
> 
> Thus, I created this project—built specifically for the open-source community.

---

### Compatibility

ZNNext requires Android 5.0 or later with a Linux kernel 3.4 or later.

Supported ABIs: arm64-v8a, armeabi-v7a, armeabi, x86_64, x86, riscv64, mips64, mips

> [!TIP]
> Some features may not function on certain Linux kernels, this does not affect daily use.

---

### Build

Build `armeabi`, `x86`, `riscv64`, `mips64`, and `mips` from source. Select the target with `--abis`.

```sh
python3 build.py zipRelease --abis riscv64
```

Use `zipDebug` for a debug build. Outputs go to `module/build/outputs/release/`. Add `--split-debug-symbols` to generate a matching `.symbols.zip`.

---

### Independent hook plugins

Official plugin repositories: [ZNNPlugins](https://github.com/ZNNPlugins).

Install a hook engine in either of these ways:

#### 1. Manual installation

Place the plugin ELF in `/data/adb/zygisknextsu/plugins/<ABI>/`. Set directory permissions to `0755` and library permissions to `0644`.

#### 2. Command line installation

Run:

```sh
/data/adb/modules/zygisknextsu/bin/znnd --ctl plugin-install <plugin.so>
```

---

### znmod command

The command matches the one provided by Zygisk Next. The only difference is that ZNNext stores module states persistently.

```sh
znnctl znmod <enable|disable|reload> <mod[:lib]> [svc]
```

* `mod`: module ID
* `:lib`: relative path or filename
* `svc`: target path or process name

---

### Install

1. Install Magisk 26402+ or KernelSU 11425+ or APatch 10700+
2. [Download](#download) the ZNNext module ZIP and install it in your root solution manager
3. Reboot
4. Open the module's WebUI, begin your journey of custom configuration :)

---

### Download

| Channel | Source |
| --- | --- |
| Stable | [GitHub Releases](https://github.com/VeryBaaad/ZNNext/releases) |
| CI | [GitHub Actions](https://github.com/VeryBaaad/ZNNext/actions/workflows/ci.yml?query=branch%3Amaster) |

NOTE: The debug version is provided only in GitHub Actions.

---

### Get Help and Contributing

**Only bug reports from **THE LATEST DEBUG BUILD** will be accepted.**

**Please ensure that you are a **NATIVE SPEAKER** of the language in question for translation.**

- GitHub issues: [Issues](https://github.com/VeryBaaad/ZNNext/issues/)
- Pull Requests: [Pull Requests](https://github.com/VeryBaaad/ZNNext/pulls/)
- GitHub discussions: [Discussions](https://github.com/VeryBaaad/ZNNext/discussions)

---

### Version Naming

v[Major].[Minor].[Patch][.Revision]

- Major / Minor / Patch: same as semver.
- Revision: when making a backward compatible-change that affects only internal behavior, without altering external behavior. (not MUST)

---

### Developer Resources

- [ZygiskNextModuleSample](https://github.com/5ec1cff/ZygiskNextModuleSample): module sample
- [hyos_runtime.md](https://github.com/Dr-TSNG/ZygiskNext/blob/main/docs/hyos_runtime.md): for HyperOS Runtime

---

### Credits

This project is made possible by the following open-source contributions:

- [Magisk](https://github.com/topjohnwu/Magisk/): makes all these possible
- [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext): original API reference
- [libcxx](https://github.com/LSPosed/prefab-libcxx): libc++ statically linker
- [LZMA SDK](https://www.7-zip.org/sdk.html): 7-Zip
- [xz-embedded](https://github.com/tukaani-project/xz-embedded): XZ Embedded
- [libarchive](https://github.com/libarchive/libarchive): Multi-format archive and compression library

---

### License

ZNNext is licensed under the:

- [**GNU General Public License v3 (GPL-3)**](LICENSE).
- [**Developers And Contributors Are Lesbians Public License v2.0 (DCLPLv2)**](LICENSE-DCLPL).

Third-party license texts are bundled verbatim under `licenses/` in the module zip.
