<div align="center">

## !!! Этот документ был переведен с использованием ИИ и может содержать ошибки !!!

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

[English](README.md) [中文（简体）](README_zh-CN.md) [文言（華夏）](README_lzh.md)

</div>

> [!IMPORTANT]
> ZNNext is not a **Zygisk** implementation
> 
> ZNNext 不是一个 **Zygisk** 实现

---

### Введение

ZNNext — это модуль Magisk с открытым исходным кодом, предоставляющий API Zygisk Next. Его цель — не только реализовать функционал оригинального Zygisk Next, но и превзойти его.

Данный модуль позволяет внедрять код в любой процесс, порожденный (созданный через `fork`) процессом `init`.

> [!NOTE]
> API Zygisk Next был представлен в версии v1.2.0-preview1 — выпуске Zygisk Next с закрытым исходным кодом. На тот момент ни один из существующих проектов с открытым исходным кодом не поддерживал загрузку подобных «ZN-модулей».
> 
> Именно поэтому я создал данный проект — специально для сообщества разработчиков открытого программного обеспечения.

---

### Совместимость

ZNNext поддерживает Android 5 и выше.

Поддерживаемые ABI: arm64-v8a, armeabi-v7a, armeabi, x86_64, x86, riscv64, mips64, mips

> [!TIP]
> Некоторые функции могут не работать на определенных ядрах Linux; это не влияет на повседневное использование.

---

### Сборка

Для `armeabi`, `x86`, `riscv64`, `mips64` и `mips` требуется самостоятельная сборка. Выберите целевой ABI с помощью `--abis`.

```sh
python3 build.py zipRelease --abis riscv64
```

Для отладочной сборки используйте `zipDebug`. Параметр `--split-debug-symbols` создаёт отдельный архив `.symbols.zip`. Результаты сборки сохраняются в `module/build/outputs/release/`.

---

### Независимые плагины перехвата

Официальные репозитории плагинов: [ZNNPlugins](https://github.com/ZNNPlugins).

ZIP основного модуля содержит в `lib/` и `lib64/` только `libzn_loader.so`; движки перехвата собираются отдельно и в архив не включаются. Плагины должны находиться в `/data/adb/zygisknextsu/plugins/<ABI>/` под именами `libinline_<id>.so` или `libplt_<id>.so`. Без соответствующих плагинов функции перехвата отключены; загрузку ZN-модулей по-прежнему обеспечивает основной модуль.

Если в `/data/adb/zygisknextsu/plugins/` нет ни одного плагина `.so`, сценарий установки скачивает Dobby и YukiPLT из GitHub Latest Release соответствующих репозиториев (`releases/latest/download/`); на riscv64 вместо Dobby используется rv64hook. Библиотеки устанавливаются для ABI установленного загрузчика; при наличии любого плагина автоматическое добавление и обновление пропускаются. Неподдерживаемый ABI, отсутствие `curl`, ошибка загрузки или проверки сопровождаются сообщением и не останавливают установку основного модуля; плагины можно установить вручную позже.

Каждый каталог `plugins/plugin_<id>/` — независимый репозиторий с собственными закреплёнными upstream-подмодулями Git и сборкой CMake. Основной модуль не собирает эти репозитории. URL репозитория и необязательный `UpdateUrl` задаются в конфигурации каждого плагина; его `versionCode` равен числу коммитов в его репозитории.

Карточка «Плагины» в WebUI читает встроенные метаданные ELF: название, имя файла, версию, ссылку на репозиторий и поле License, допускающее произвольный текст, например SPDX-идентификатор или `GPLv3`. Плагины также экспортируют `znn_plugin_query` для запроса метаданных во время выполнения; обе формы генерируются из одной конфигурации CMake. Проверка обновлений по умолчанию отключена. Обновления описываются JSON с полями `version`, `versionCode`, `libUrl[ABI][kind]` и необязательным `changelog`; `kind` принимает значения `inline` или `plt`. Успешные результаты проверки кешируются на шесть часов, ошибки — на пятнадцать минут. Версии сравниваются по `versionCode`, независимо от хостинга и названия выпуска; WebUI предлагает только библиотеки нужного ABI и вида перехвата.

В выпусках публикуются отдельные библиотеки `libinline_<id>-<ABI>.so` и/или `libplt_<id>-<ABI>.so`. При необходимости плагины можно установить вручную: скачайте нужные файлы, удалите суффикс `-<ABI>` из их имён и с root-правами скопируйте их в `/data/adb/zygisknextsu/plugins/<ABI>/`, создав каталог при необходимости. Используйте названия Android ABI, например `arm64-v8a` и `armeabi-v7a`; если нужны оба ABI, установите библиотеки для каждого отдельно. Например, `libinline_dobby-arm64-v8a.so` должен оказаться по пути `/data/adb/zygisknextsu/plugins/arm64-v8a/libinline_dobby.so`. Установите права `0755` для каталогов и `0644` для библиотек.

Для установки с проверкой также доступна команда `bin/znnd --ctl plugin-install <файл.so> <URL_репозитория> <ABI> <имя_библиотеки> <versionCode>`, запускаемая из каталога установленного модуля. Установщик проверяет ABI, имя библиотеки, репозиторий и точный `versionCode` по встроенным метаданным, затем атомарно устанавливает файл. Сценарии установки не выполняются. Обновлённые движки применяются к процессам, в которые загрузчик внедряется после обновления; уже загруженные движки не заменяются во время работы.

---

### Установка

1. Установите Magisk 26402+, KernelSU 11425+ либо APatch 10700+.
2. [Скачайте](#скачать) ZIP-архив модуля ZNNext и установите его через используемый вами менеджер root-прав.
3. Перезагрузите устройство.
4. Откройте WebUI модуля и приступайте к настройке под свои предпочтения :)

---

### Скачать

| Канал | Источник |
| --- | --- |
| Stable | [GitHub Releases](https://github.com/VeryBaaad/ZNNext/releases) |
| CI | [GitHub Actions](https://github.com/VeryBaaad/ZNNext/actions/workflows/ci.yml?query=branch%3Amaster) |

ПРИМЕЧАНИЕ: Отладочная версия доступна только в GitHub Actions.

---

### Получение помощи и участие в разработке

**Принимаются только сообщения об ошибках, обнаруженных в **ПОСЛЕДНЕЙ ОТЛАДОЧНОЙ СБОРКЕ (DEBUG BUILD)**.**

**Если вы хотите помочь с переводом, убедитесь, что язык, на который вы переводите, является для вас **РОДНЫМ**.**

- GitHub issues: [Issues](https://github.com/VeryBaaad/ZNNext/issues/)
- Pull Requests: [Pull Requests](https://github.com/VeryBaaad/ZNNext/pulls/)
- GitHub discussions: [Discussions](https://github.com/VeryBaaad/ZNNext/discussions)

---

### Именование версий

v[Major].[Minor].[Patch][.Revision]

- Major / Minor / Patch: так же, как в semver.
- Revision: при внесении обратно совместимого изменения, которое затрагивает только внутреннее поведение, не меняя при этом внешнее поведение. (не является обязательным требованием)

---

### Ресурсы для разработчиков

- [ZygiskNextModuleSample](https://github.com/5ec1cff/ZygiskNextModuleSample): пример модуля
- [hyos_runtime.md](https://github.com/Dr-TSNG/ZygiskNext/blob/main/docs/hyos_runtime.md): для HyperOS Runtime

---

### Благодарности

Этот проект стал возможен благодаря следующему вкладу в виде открытого исходного кода:

- [Magisk](https://github.com/topjohnwu/Magisk/): makes all these possible
- [ZygiskNext](https://github.com/Dr-TSNG/ZygiskNext): original API reference
- [libcxx](https://github.com/LSPosed/prefab-libcxx): libc++ statically linker
- [LZMA SDK](https://www.7-zip.org/sdk.html): 7-Zip
- [xz-embedded](https://github.com/tukaani-project/xz-embedded): XZ Embedded
- [libarchive](https://github.com/libarchive/libarchive): Multi-format archive and compression library

---

### Лицензия

Программное обеспечение ZNNext распространяется на условиях следующих лицензий:

- [**GNU General Public License v3 (GPL-3)**](LICENSE).
- [**Developers And Contributors Are Lesbians Public License v2.0 (DCLPLv2)**](LICENSE-DCLPL).

Тексты сторонних лицензий включены в состав ZIP-архива модуля (в папку `licenses/`) в неизменном виде.
