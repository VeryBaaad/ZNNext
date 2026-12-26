# SPDX-License-Identifier: GPL-3.0-or-later AND LicenseRef-DCLPL-2.0
#
# This file is part of ZNNext.
#
# ZNNext is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# ZNNext is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with ZNNext. If not, see <https://www.gnu.org/licenses/>.
#
# Copyright (C) 2026 VeryBaaad <verybaaad@outlook.com>

download_default_plugin_asset() {
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time "$4" --max-filesize "$3" --output "$2" "$1"
}

install_default_plugin() (
  plugin_id=$1
  plugin_kind=$2
  plugin_repository="https://github.com/ZNNPlugins/plugin_$plugin_id"
  plugin_release="$plugin_repository/releases/latest/download"
  plugin_update="$plugin_stage/$plugin_id.json"
  ui_print "- Downloading latest $plugin_id plugin"
  if ! download_default_plugin_asset "$plugin_release/update.json" "$plugin_update" 65536 30; then
    ui_print "! Unable to download latest $plugin_id release metadata"
    return 1
  fi
  plugin_version=$(sed -n 's/^[[:space:]]*"versionCode"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\)[[:space:]]*,\{0,1\}[[:space:]]*$/\1/p' "$plugin_update")
  case "$plugin_version" in
    '' | 0 | *[!0-9]*)
      ui_print "! Invalid versionCode in latest $plugin_id release"
      return 1
      ;;
  esac

  plugin_lib="lib${plugin_kind}_${plugin_id}.so"
  plugin_failed=false
  for plugin_abi in $plugin_abis; do
    plugin_asset="lib${plugin_kind}_${plugin_id}-${plugin_abi}.so"
    plugin_file="$plugin_stage/$plugin_asset"
    if ! download_default_plugin_asset "$plugin_release/$plugin_asset" "$plugin_file" 134217728 180; then
      ui_print "! Unable to download $plugin_id for $plugin_abi"
      plugin_failed=true
      continue
    fi
    if "$MODPATH/bin/znnd" --ctl plugin-install "$plugin_file" "$plugin_repository" \
      "$plugin_abi" "$plugin_lib" "$plugin_version" >"$plugin_stage/install.log" 2>&1; then
      ui_print "- Installed $plugin_id for $plugin_abi"
    else
      cat "$plugin_stage/install.log" >&2
      ui_print "! Unable to validate or install $plugin_id for $plugin_abi"
      plugin_failed=true
    fi
  done
  [ "$plugin_failed" = false ]
)

install_default_plugins() (
  plugin_root=${1:-/data/adb/zygisknextsu/plugins}
  for existing_plugin in "$plugin_root"/*/*.so; do
    if [ -e "$existing_plugin" ] || [ -L "$existing_plugin" ]; then
      ui_print "- Existing plugins found; skipping default plugin installation"
      return 0
    fi
  done

  plugin_inline=dobby
  case "$ARCH" in
    arm | arm64)
      if [ "$IS64BIT" = true ]; then
        plugin_abis=arm64-v8a
        [ ! -f "$MODPATH/lib/libzn_loader.so" ] || plugin_abis="$plugin_abis armeabi-v7a"
      else
        plugin_abis=$ARM32_ABI
      fi
      ;;
    x86 | x64)
      if [ "$IS64BIT" = true ]; then
        plugin_abis=x86_64
        [ ! -f "$MODPATH/lib/libzn_loader.so" ] || plugin_abis="$plugin_abis x86"
      else
        plugin_abis=x86
      fi
      ;;
    riscv64)
      plugin_abis=riscv64
      plugin_inline=rv64hook
      ;;
    *) plugin_abis=$ARCH ;;
  esac
  case "$plugin_abis" in
    armeabi | mips | mips64)
      ui_print "! Default plugins are not available for $plugin_abis; install compatible plugins manually"
      return 0
      ;;
  esac
  if ! command -v curl >/dev/null 2>&1; then
    ui_print "! curl is unavailable; install default plugins manually"
    return 0
  fi

  umask 022
  plugin_stage=$(mktemp -d "$TMPDIR/znn-plugins.XXXXXX") || {
    ui_print "! Unable to create plugin download directory; install default plugins manually"
    return 0
  }
  trap 'rm -rf "$plugin_stage"' 0
  trap 'exit 1' HUP INT TERM
  ui_print "- No plugins found; installing defaults from GitHub latest releases"
  default_plugins_failed=false
  install_default_plugin "$plugin_inline" inline || default_plugins_failed=true
  install_default_plugin yukiplt plt || default_plugins_failed=true
  if [ "$default_plugins_failed" = true ]; then
    ui_print "! Some default plugins could not be installed; install missing plugins manually"
  fi
  return 0
)
