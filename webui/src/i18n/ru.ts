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
 * Copyright (C) 2026 Rouyashiki Developers
 */

import type { Dictionary } from "./en";

export const ru: Dictionary = {
  "plugins.curlMissing":
    "На устройстве нет curl. Можно установить пакет плагина вручную.",

  "plugins.checkFailed": "Не удалось проверить обновления плагина.",

  "plugins.title": "Плагины",
  "plugins.name": "Название",
  "plugins.library": "Библиотека",
  "plugins.license": "Лицензия",
  "plugins.repository": "Репозиторий",
  "plugins.empty": "Плагины перехвата не установлены.",
  "plugins.update": "Обновить",
  "plugins.updating": "Обновление…",
  "plugins.updateLabel": "Обновить {name} до {version}",
  "plugins.updated":
    "Плагин обновлён. Новые процессы будут использовать установленную версию.",
  "plugins.updateFailed":
    "Не удалось обновить плагин. Проверьте соединение и пакет плагина, затем повторите попытку.",
  "config.pluginUpdates": "Проверять обновления плагинов",
  "config.pluginUpdates.true": "Включено",
  "config.pluginUpdates.false": "Выключено",
  "config.chainInlineHook": "Цепочка Inline Hook (экспериментально)",
  "config.chainInlineHook.true": "Включено",
  "config.chainInlineHook.false": "Выключено",
  "config.builtinZygisk": "Встроенный Zygisk (экспериментально)",
  "config.builtinZygisk.true": "Включено",
  "config.builtinZygisk.false": "Выключено",
  "config.isolateZygoteNext": "Изолировать точки монтирования Zygote Next",
  "config.isolateZygoteNext.true": "Включено",
  "config.isolateZygoteNext.false": "Выключено",
  "config.anonymousMemory": "Анонимная память (экспериментально)",
  "config.anonymousMemory.true": "Включено",
  "config.anonymousMemory.false": "Выключено",
  "config.denylistPolicy": "Политика Denylist",
  "config.denylistPolicy.disabled": "Отключено",
  "config.denylistPolicy.enforced": "Принудительно",
  "config.denylistPolicy.umount_only": "Только размонтирование",
  "config.injectZygote": "Внедрение в основной zygote",
  "config.injectZygote.true": "Включено",
  "config.injectZygote.false": "Выключено",
  "config.injectZygoteSecondary": "Внедрение во вторичный zygote",
  "config.injectZygoteSecondary.true": "Включено",
  "config.injectZygoteSecondary.false": "Выключено",
  "refresh.section.plugins": "список плагинов",

  "topbar.themeLabel": "Тема оформления",
  "topbar.langLabel": "Язык",

  "theme.auto": "По системе",
  "theme.light": "Светлая",
  "theme.dark": "Тёмная",

  "actions.copy": "Копировать",
  "actions.copied": "Скопировано",
  "actions.copyFailed": "Сбой копирования",
  "actions.refresh": "Обновить",

  "refresh.unavailable": "Не удалось загрузить {section}.",
  "refresh.stale": "Не удалось обновить {section}. Показаны данные на {time}.",
  "refresh.retry": "Повторить",
  "refresh.retrySection": "Повторно загрузить {section}",
  "refresh.section.status": "статус",
  "refresh.section.system": "сведения о системе",
  "refresh.section.modules": "список модулей",
  "refresh.section.zygiskModules": "список модулей Zygisk",
  "refresh.section.config": "настройки",

  "status.active": "Активно",
  "status.inactive": "Не активно",

  "card.basic": "Основная информация",
  "card.status": "Статус",
  "card.settings": "Настройки",

  "zn.running": "Работает",
  "zn.stopped": "Не работает",
  "zn.daemon": "Демон",
  "zn.modules.title": "Модули ZN ({n})",
  "zygisk.modules.title": "Модули Zygisk ({n})",
  "zygisk.abi": "ABI {n} бит",
  "zn.credit": "Designed by Mufanc, 5ec1cff & VeryBaaad",

  "info.version": "Версия",
  "info.rootImpl": "Реализация root",
  "info.rootImpl.none": "Не обнаружено",
  "info.mode": "Текущий режим",
  "info.modeReason.kernelUnavailable": "События ядра недоступны.",
  "info.modeReason.ptraceUnavailable": "ptrace недоступен.",
  "info.modeReason.otherLoaderActive": "Работает другой загрузчик.",
  "info.modeReason.switchDeferred": "Смена режима отложена.",
  "info.modeReason.restartRequired":
    "Для смены режима нужно перезапустить znnd.",
  "info.pageSize": "Размер страницы памяти",
  "info.unknown": "Неизвестно",

  "modules.disabled": "Отключён",
  "modules.noDeclarations": "Нет распознанных объявлений",
  "modules.missingLibraries": "Файлы библиотек отсутствуют",
  "modules.waitingForTarget": "Ожидание целевого процесса",
  "modules.processes": "{n} процесс(ов)",
  "modules.failed": "Записи о сбоях ({n})",
  "modules.copyFailure": "Скопировать сведения об ошибке",
  "modules.failedTitle": "Записи о сбоях загрузки",
  "modules.failedBanner":
    "В списке модулей есть записи о сбоях загрузки ({n}).",
  "modules.noProcesses": "Нет процессов",
  "modules.control": "Загрузка модуля",
  "modules.enable": "Включить загрузку модуля",
  "modules.disable": "Отключить загрузку модуля",
  "modules.controlFailed": "Не удалось изменить состояние загрузки модуля.",
  "modules.reload": "Перезагрузить",
  "modules.reloadFailed": "Не удалось перезагрузить модуль.",

  "config.inlineHook": "Inline Hook",
  "config.inlineHook32": "Inline Hook (32-бит)",
  "config.pltHook": "PLT Hook",
  "config.pltHook32": "PLT Hook (32-бит)",
  "config.mode": "Режим отслеживания",
  "config.linker": "Использовать пользовательский линкер",
  "config.linker.dynamic": "Dynamic Linker",
  "config.linker.csoloader": "CSOLoader",
  "config.linker.yukilinker": "YukiLinker",
  "config.mode.auto": "Авто",
  "config.mode.kernel": "kernel events",
  "config.mode.ptrace": "ptrace mode",
  "config.mode.proc": "proc mode",
  "config.mode.late": "late mode",
  "config.modeSavedCurrent":
    "Сохранено. Текущий режим по данным znnd — {mode}.",
  "config.modeSavedStopped":
    "Сохранено. znnd прочитает эту настройку при следующем запуске.",
  "config.modeSavedUnconfirmed":
    "Сохранено. Не удалось подтвердить текущий режим отслеживания.",
  "config.disableZn": "Перехватить ZygiskNext",
  "config.disableZn.true": "Вкл",
  "config.disableZn.false": "Выкл",
  "config.hotUpdate": "Горячее обновление",
  "config.hotUpdate.true": "Вкл",
  "config.hotUpdate.false": "Выкл",
  "config.debugdata": "Распаковщик gnu_debugdata",
  "config.debugdata.lzma": "LZMA SDK",
  "config.debugdata.xz": "XZ Embedded",
  "config.debugdata.libarchive": "libarchive",
  "config.uiStyle": "Стиль интерфейса",
  "config.saved": "Сохранено",
  "config.saveFailed": "Не удалось сохранить конфигурацию",
  "config.disable": "Отключить",

  "color.title": "Инструмент Monet",
  "color.seed": "Базовый цвет",
  "color.spec": "Цветовая схема",
  "color.hue": "Оттенок",
  "color.tone": "Насыщенность и яркость",
  "color.reset": "Сброс",
  "color.done": "Готово",
  "color.close": "Закрыть",

  "miuix.monetEnable": "Включить цвета Monet",

  "ui.material": "Material",
  "ui.miuix": "Miuix",
  "ui.zn": "ZN-like",
  "ui.ios": "iOS Design",

  "empty.title": "Нет карточек для отображения",

  "error.title": "Не удалось загрузить данные",

  "diagnostics.title": "Сводка диагностики",
  "diagnostics.copy": "Скопировать сводку диагностики",
  "diagnostics.loadLogs": "Загрузить недавние логи",
  "diagnostics.refreshLogs": "Обновить логи",
  "diagnostics.loadingLogs": "Загрузка логов…",
  "diagnostics.retryLogs": "Повторить загрузку",
  "diagnostics.logsFailed": "Не удалось загрузить недавние логи.",
  "diagnostics.backendsTitle": "Последние выбранные движки хуков по ABI",
  "diagnostics.backendsEmpty": "Записей о выборе движков нет.",
  "diagnostics.backendsUnavailable":
    "Не удалось прочитать записи о выборе движков.",
  "diagnostics.export": "Экспортировать отчёт",
  "diagnostics.exporting": "Экспорт…",
  "diagnostics.exportFailed":
    "Не удалось экспортировать отчёт. Попробуйте ещё раз.",
  "diagnostics.bugreport": "Экспортировать Bugreport",
  "diagnostics.bugreporting": "Экспорт Bugreport…",
  "diagnostics.saved": "Отчёт сохранён в {path}",
  "diagnostics.historyTitle": "Недавние загрузки библиотек",
  "diagnostics.historyLoading": "Чтение истории…",
  "diagnostics.historyFailed":
    "Не удалось прочитать историю загрузок библиотек.",
  "diagnostics.historyEmpty": "Недавних загрузок библиотек нет.",
  "diagnostics.historyLoaded": "Загружена",
  "diagnostics.historyLoadFailed": "Ошибка загрузки",
  "zygisk.companionFdLeak":
    "Модуль Zygisk оставил открытым дескриптор companion-процесса. Он закрыт автоматически.",

  "footer.github": "Github",
};
