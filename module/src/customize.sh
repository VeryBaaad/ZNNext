# shellcheck disable=SC2034
SKIPUNZIP=1

DEBUG=@DEBUG@
MIN_SDK=@MIN_SDK@
MIN_KSU_VERSION=@MIN_KSU_VERSION@
MIN_KSUD_VERSION=@MIN_KSUD_VERSION@
MIN_MAGISK_VERSION=@MIN_MAGISK_VERSION@
MIN_APATCH_VERSION=@MIN_APATCH_VERSION@
KPM_ID=@KPM_ID@

if [ "$BOOTMODE" ] && [ "$KSU" ]; then
  ui_print "- Installing from KernelSU app"
  ui_print "- KernelSU version: $KSU_KERNEL_VER_CODE (kernel) + $KSU_VER_CODE (ksud)"
  if ! [ "$KSU_KERNEL_VER_CODE" ] || [ "$KSU_KERNEL_VER_CODE" -lt "$MIN_KSU_VERSION" ]; then
    ui_print "*********************************************************"
    ui_print "! KernelSU version is too old!"
    ui_print "! Please update KernelSU to latest version"
    abort "*********************************************************"
  fi
  if ! [ "$KSU_VER_CODE" ] || [ "$KSU_VER_CODE" -lt "$MIN_KSUD_VERSION" ]; then
    ui_print "*********************************************************"
    ui_print "! ksud version is too old!"
    ui_print "! Please update KernelSU Manager to latest version"
    abort "*********************************************************"
  fi
  if [ "$(which magisk)" ]; then
    ui_print "*********************************************************"
    ui_print "! Multiple root implementation is NOT supported!"
    ui_print "! Please uninstall Magisk before installing ZNNext"
    abort "*********************************************************"
  fi
elif [ "$BOOTMODE" ] && [ "$APATCH" ]; then
  ui_print "- Installing from APatch app"
  if ! [ "$APATCH_VER_CODE" ] || [ "$APATCH_VER_CODE" -lt "$MIN_APATCH_VERSION" ]; then
    ui_print "*********************************************************"
    ui_print "! Apatch version is too old!"
    ui_print "! Please update Apatch to latest version"
    abort "*********************************************************"
  fi
elif [ "$BOOTMODE" ] && [ "$MAGISK_VER_CODE" ]; then
  ui_print "- Installing from Magisk app"
  if [ "$MAGISK_VER_CODE" -lt "$MIN_MAGISK_VERSION" ]; then
    ui_print "*********************************************************"
    ui_print "! Magisk version is too old!"
    ui_print "! Please update Magisk to latest version"
    abort "*********************************************************"
  fi
else
  ui_print "*********************************************************"
  ui_print "! Install from recovery is not supported"
  ui_print "! Please install from KernelSU or Magisk app"
  abort "*********************************************************"
fi

VERSION=$(grep_prop version "${TMPDIR}/module.prop")
ui_print "- Installing ZNNext $VERSION"

# check android
if [ "$API" -lt $MIN_SDK ]; then
  ui_print "! Unsupported sdk: $API"
  abort "! Minimal supported sdk is $MIN_SDK"
else
  ui_print "- Device sdk: $API"
fi

# check architecture
if [ "$ARCH" != "arm" ] && [ "$ARCH" != "arm64" ] && [ "$ARCH" != "x86" ] && [ "$ARCH" != "x64" ] && [ "$ARCH" != "riscv64" ] && [ "$ARCH" != "mips" ] && [ "$ARCH" != "mips64" ]; then
  abort "! Unsupported platform: $ARCH"
else
  ui_print "- Device platform: $ARCH"
fi

ABI_LIST=$(getprop ro.product.cpu.abilist 2>/dev/null)
[ -n "$ABI_LIST" ] || ABI_LIST=$(getprop ro.product.cpu.abi 2>/dev/null)
ARM32_ABI=armeabi
case ",$ABI_LIST," in
  *,armeabi-v7a,*) ARM32_ABI=armeabi-v7a ;;
esac
MIPS32_ABI=mips
case "$ARCH" in
  arm)
    if [ "$ARM32_ABI" = "armeabi-v7a" ]; then MACHIKADO=machikado.arm; else MACHIKADO=machikado.armeabi; fi
    ;;
  mips) MACHIKADO=machikado.mips ;;
  mips64) MACHIKADO=machikado.mips64 ;;
  *) MACHIKADO=machikado.$ARCH ;;
esac

ui_print "- Extracting verify.sh"
rm -f "$TMPDIR/verify.sh"
if ! unzip -o "$ZIPFILE" 'verify.sh' -d "$TMPDIR" >&2 || [ -L "$TMPDIR/verify.sh" ] || [ ! -f "$TMPDIR/verify.sh" ]; then
  ui_print "*********************************************************"
  ui_print "! Unable to extract verify.sh!"
  ui_print "! This zip may be corrupted, please try downloading again"
  abort "*********************************************************"
fi
. "$TMPDIR/verify.sh"

zip_has_file() {
  target_entry=$1
  escaped_entry=$(printf '%s' "$target_entry" | sed 's/[.[\*^$()+?{|]/\\&/g')
  unzip -l "$ZIPFILE" "$target_entry" >/dev/null 2>&1 &&
    unzip -l "$ZIPFILE" "$target_entry" 2>/dev/null | grep -Eq "(^|[[:space:]])${escaped_entry}$"
}

extract_znnd32() {
  znnd32_entry=$1
  znnd32_stage="$TMPDIR/.bin32"
  rm -rf "$znnd32_stage"
  mkdir -p "$znnd32_stage" || abort_verify "Unable to create 32-bit daemon staging directory"
  extract "$ZIPFILE" "$znnd32_entry" "$znnd32_stage" true
  mv -f "$znnd32_stage/znnd" "$MODPATH/bin/znnd32" || abort_verify "Failed to install bin/znnd32"
  rm -rf "$znnd32_stage"
}

extract_plugins() {
  plugin_abi=$1
  plugin_dest=$2
  rm -rf "$plugin_dest"
  mkdir -p "$plugin_dest" || abort_verify "Unable to create $plugin_dest"
  case "$plugin_abi" in
    mips | mips64) return 0 ;;
  esac
  plugin_stage="$TMPDIR/.plugins/$plugin_abi"
  rm -rf "$plugin_stage"
  mkdir -p "$plugin_stage" || abort_verify "Unable to create $plugin_stage"
  unzip -o "$ZIPFILE" "lib/$plugin_abi/plugins/*" -d "$plugin_stage" >&2 ||
    abort_verify "Unable to extract plugins for $plugin_abi"
  reject_stage_symlinks "$plugin_stage" "lib/$plugin_abi/plugins"
  plugin_src="$plugin_stage/lib/$plugin_abi/plugins"
  [ -L "$plugin_stage/lib" ] && abort_verify "Symlink not allowed in lib/$plugin_abi/plugins"
  [ -L "$plugin_stage/lib/$plugin_abi" ] && abort_verify "Symlink not allowed in lib/$plugin_abi/plugins"
  [ -L "$plugin_src" ] && abort_verify "Symlink not allowed in lib/$plugin_abi/plugins"
  [ -d "$plugin_src" ] || abort_verify "No hook plugins directory found for $plugin_abi"
  for entry in "$plugin_src"/* "$plugin_src"/.*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    entry_name=$(basename "$entry")
    [ "$entry_name" = "." ] || [ "$entry_name" = ".." ] && continue
    [ -L "$entry" ] && abort_verify "Symlink not allowed in lib/$plugin_abi/plugins: $entry_name"
    [ -f "$entry" ] || abort_verify "Unexpected entry in lib/$plugin_abi/plugins: $entry_name"
    case "$entry_name" in
      *.so | *.so.sha256) ;;
      *) abort_verify "Unexpected file in lib/$plugin_abi/plugins: $entry_name" ;;
    esac
  done
  found_plugin=false
  for so_file in "$plugin_src"/*.so; do
    [ -L "$so_file" ] && abort_verify "Symlink not allowed in lib/$plugin_abi/plugins: $(basename "$so_file")"
    [ -f "$so_file" ] || continue
    found_plugin=true
    so_name=$(basename "$so_file")
    hash_file="$so_file.sha256"
    [ -L "$hash_file" ] && abort_verify "Symlink not allowed in lib/$plugin_abi/plugins: $so_name.sha256"
    verify_sha256 "$so_file" "$hash_file" "lib/$plugin_abi/plugins/$so_name"
    mv -f "$so_file" "$plugin_dest/$so_name" ||
      abort_verify "Failed to install lib/$plugin_abi/plugins/$so_name"
    ui_print "- Verified lib/$plugin_abi/plugins/$so_name" >&1
  done
  [ "$found_plugin" = true ] || abort_verify "No hook plugins found for $plugin_abi"
  rm -rf "$plugin_stage"
}

extract "$ZIPFILE" 'customize.sh' "$TMPDIR/.vunzip"
extract "$ZIPFILE" 'verify.sh' "$TMPDIR/.vunzip"
extract "$ZIPFILE" 'sepolicy.rule' "$TMPDIR"

if [ "$KSU" ]; then
  ui_print "- Checking SELinux patches"
  if ! check_sepolicy "$TMPDIR/sepolicy.rule"; then
    ui_print "*********************************************************"
    ui_print "! Unable to apply SELinux patches!"
    abort "*********************************************************"
  fi
fi

ui_print "- Extracting module files"
extract "$ZIPFILE" 'module.prop' "$MODPATH"
cp "$MODPATH/module.prop" "$MODPATH/module.prop.orig" || abort_verify "Failed to copy module.prop"
extract "$ZIPFILE" 'post-fs-data.sh' "$MODPATH"
extract "$ZIPFILE" 'late-load.sh' "$MODPATH"
mv "$TMPDIR/sepolicy.rule" "$MODPATH" || abort_verify "Failed to install sepolicy.rule"
extract "$ZIPFILE" 'emulated-soft-reboot.sh' "$MODPATH"
extract "$ZIPFILE" 'bugreport.sh' "$MODPATH"
extract "$ZIPFILE" 'uninstall.sh' "$MODPATH"
zip_has_file "$MACHIKADO" || abort_verify "Package does not support platform $ARCH ($MACHIKADO missing)"
extract "$ZIPFILE" "$MACHIKADO" "$MODPATH"
mv "$MODPATH/$MACHIKADO" "$MODPATH/machikado" || abort_verify "Failed to install machikado"
extract "$ZIPFILE" 'mazoku' "$MODPATH"
: > "$MODPATH/skip_mount" || abort_verify "Failed to create skip_mount"

mkdir -p "$MODPATH/bin" || abort_verify "Failed to create bin directory"
mkdir -p "$MODPATH/lib" || abort_verify "Failed to create lib directory"
mkdir -p "$MODPATH/lib64" || abort_verify "Failed to create lib64 directory"

if [ "$ARCH" = "x86" ] || [ "$ARCH" = "x64" ]; then
  if [ "$IS64BIT" = "true" ]; then
    ui_print "- Extracting x64 libraries"
    extract "$ZIPFILE" 'lib/x86_64/libzn_loader.so' "$MODPATH/lib64" true
    extract_plugins 'x86_64' "$MODPATH/lib64/plugins"
    extract "$ZIPFILE" 'bin/x86_64/znnd' "$MODPATH/bin" true
    if zip_has_file 'lib/x86/libzn_loader.so'; then
      ui_print "- Extracting x86 libraries"
      extract "$ZIPFILE" 'lib/x86/libzn_loader.so' "$MODPATH/lib" true
      extract_plugins 'x86' "$MODPATH/lib/plugins"
    fi
    if zip_has_file 'bin/x86/znnd'; then
      extract_znnd32 'bin/x86/znnd'
    fi
  else
    ui_print "- Extracting x86 libraries"
    extract "$ZIPFILE" 'lib/x86/libzn_loader.so' "$MODPATH/lib" true
    extract_plugins 'x86' "$MODPATH/lib/plugins"
    extract "$ZIPFILE" 'lib/x86/libzn_loader.so' "$MODPATH/lib64" true
    extract_plugins 'x86' "$MODPATH/lib64/plugins"
    extract "$ZIPFILE" 'bin/x86/znnd' "$MODPATH/bin" true
  fi
elif [ "$ARCH" = "arm" ] || [ "$ARCH" = "arm64" ]; then
  if [ "$IS64BIT" = "true" ]; then
    ui_print "- Extracting arm64 libraries"
    extract "$ZIPFILE" 'lib/arm64-v8a/libzn_loader.so' "$MODPATH/lib64" true
    extract_plugins 'arm64-v8a' "$MODPATH/lib64/plugins"
    extract "$ZIPFILE" 'bin/arm64-v8a/znnd' "$MODPATH/bin" true
    if zip_has_file 'lib/armeabi-v7a/libzn_loader.so'; then
      ui_print "- Extracting arm libraries"
      extract "$ZIPFILE" 'lib/armeabi-v7a/libzn_loader.so' "$MODPATH/lib" true
      extract_plugins 'armeabi-v7a' "$MODPATH/lib/plugins"
    fi
    if zip_has_file 'bin/armeabi-v7a/znnd'; then
      extract_znnd32 'bin/armeabi-v7a/znnd'
    fi
  else
    ui_print "- Extracting arm libraries"
    extract "$ZIPFILE" "lib/$ARM32_ABI/libzn_loader.so" "$MODPATH/lib" true
    extract_plugins "$ARM32_ABI" "$MODPATH/lib/plugins"
    extract "$ZIPFILE" "lib/$ARM32_ABI/libzn_loader.so" "$MODPATH/lib64" true
    extract_plugins "$ARM32_ABI" "$MODPATH/lib64/plugins"
    extract "$ZIPFILE" "bin/$ARM32_ABI/znnd" "$MODPATH/bin" true
  fi
elif [ "$ARCH" = "riscv64" ]; then
  ui_print "- Extracting RISC-V libraries"
  extract "$ZIPFILE" 'lib/riscv64/libzn_loader.so' "$MODPATH/lib" true
  extract_plugins 'riscv64' "$MODPATH/lib/plugins"
  extract "$ZIPFILE" 'lib/riscv64/libzn_loader.so' "$MODPATH/lib64" true
  extract_plugins 'riscv64' "$MODPATH/lib64/plugins"
  extract "$ZIPFILE" 'bin/riscv64/znnd' "$MODPATH/bin" true
elif [ "$ARCH" = "mips" ] || [ "$ARCH" = "mips64" ]; then
  ui_print "- Extracting MIPS libraries"
  if [ "$IS64BIT" = "true" ]; then
    extract "$ZIPFILE" 'lib/mips64/libzn_loader.so' "$MODPATH/lib64" true
    extract_plugins 'mips64' "$MODPATH/lib64/plugins"
    extract "$ZIPFILE" 'bin/mips64/znnd' "$MODPATH/bin" true
    if zip_has_file "lib/$MIPS32_ABI/libzn_loader.so"; then
      extract "$ZIPFILE" "lib/$MIPS32_ABI/libzn_loader.so" "$MODPATH/lib" true
      extract_plugins "$MIPS32_ABI" "$MODPATH/lib/plugins"
    fi
    if zip_has_file "bin/$MIPS32_ABI/znnd"; then
      extract_znnd32 "bin/$MIPS32_ABI/znnd"
    fi
  else
    extract "$ZIPFILE" 'lib/mips/libzn_loader.so' "$MODPATH/lib" true
    extract_plugins 'mips' "$MODPATH/lib/plugins"
    extract "$ZIPFILE" 'lib/mips/libzn_loader.so' "$MODPATH/lib64" true
    extract_plugins 'mips' "$MODPATH/lib64/plugins"
    extract "$ZIPFILE" 'bin/mips/znnd' "$MODPATH/bin" true
  fi
fi

rm -rf "$MODPATH/webroot"
if unzip -l "$ZIPFILE" 'webroot/*' >/dev/null 2>&1 &&
  unzip -l "$ZIPFILE" 'webroot/*' 2>/dev/null | grep -Eq '(^|[[:space:]])webroot/'; then
  ui_print "- Extracting WebUI"
  webroot_stage="$TMPDIR/.webroot"
  webroot_list="$TMPDIR/.webroot.list"
  rm -rf "$webroot_stage" "$webroot_list"
  mkdir -p "$webroot_stage" || abort_verify "Unable to create WebUI staging directory"
  unzip -o "$ZIPFILE" 'webroot/*' -d "$webroot_stage" >&2 ||
    abort_verify "Unable to extract WebUI"
  reject_stage_symlinks "$webroot_stage" "webroot"
  [ -L "$webroot_stage/webroot" ] && abort_verify "Symlink not allowed in webroot"
  [ -d "$webroot_stage/webroot" ] || abort_verify "WebUI directory missing after extract"
  find "$webroot_stage/webroot" -type f ! -name '*.sha256' >"$webroot_list" ||
    abort_verify "Unable to scan WebUI files"
  found_webroot=false
  while IFS= read -r web_file; do
    [ -n "$web_file" ] || continue
    found_webroot=true
    rel_path="${web_file#"$webroot_stage/"}"
    hash_file="$web_file.sha256"
    verify_sha256 "$web_file" "$hash_file" "$rel_path"
    dest_file="$MODPATH/$rel_path"
    dest_dir=$(dirname "$dest_file")
    mkdir -p "$dest_dir" || abort_verify "Unable to create directory for $rel_path"
    mv -f "$web_file" "$dest_file" || abort_verify "Failed to install $rel_path"
  done <"$webroot_list"
  [ "$found_webroot" = "true" ] || abort_verify "No WebUI files found in package"
  rm -rf "$webroot_stage" "$webroot_list"
  ui_print "- Verified WebUI"
fi

legacy_config="/data/adb/modules/zygisknextsu/config"
active_config="/data/adb/zygisknextsu/config"
if [ ! -e "$active_config" ] && [ -f "$legacy_config" ] && [ ! -L "$legacy_config" ]; then
  mkdir -p /data/adb/zygisknextsu || abort_verify "Unable to create config directory"
  legacy_mode=$(stat -c '%a' "$legacy_config" 2>/dev/null || echo 644)
  cp -f "$legacy_config" "$active_config.tmp" || abort_verify "Failed to migrate legacy config"
  chmod "$legacy_mode" "$active_config.tmp" 2>/dev/null || chmod 0644 "$active_config.tmp"
  mv -f "$active_config.tmp" "$active_config" || abort_verify "Failed to install migrated config"
fi

if [ "$ARCH" = "arm64" ] && [ "$IS64BIT" = "true" ]; then
  if zip_has_file 'znn.kpm'; then
    extract "$ZIPFILE" 'znn.kpm' "$MODPATH"
    if [ "$APATCH" ] && [ "$APATCH_VER_CODE" -ge 11278 ]; then
      ui_print "- Installing KernelPatch module"
      kpm_dir="/data/adb/ap/kpm/$KPM_ID"
      kpm_tmp="$kpm_dir/$KPM_ID.kpm.tmp"
      kpm_dest="$kpm_dir/$KPM_ID.kpm"
      mkdir -p "$kpm_dir" || abort_verify "Unable to create KPM directory"
      rm -f "$kpm_tmp"
      cp -f "$MODPATH/znn.kpm" "$kpm_tmp" || {
        rm -f "$kpm_tmp"
        abort_verify "Failed to stage KernelPatch module"
      }
      chmod 600 "$kpm_tmp" || {
        rm -f "$kpm_tmp"
        abort_verify "Failed to set permissions on KernelPatch module"
      }
      chown 0:0 "$kpm_tmp" 2>/dev/null || true
      mv -f "$kpm_tmp" "$kpm_dest" || {
        rm -f "$kpm_tmp"
        abort_verify "Failed to install KernelPatch module"
      }
    fi
  elif [ "$APATCH" ]; then
    rm -rf "/data/adb/ap/kpm/$KPM_ID"
  fi
fi

ui_print "- Setting permissions"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
set_perm_recursive "$MODPATH/lib" 0 0 0755 0644 u:object_r:system_lib_file:s0
set_perm_recursive "$MODPATH/lib64" 0 0 0755 0644 u:object_r:system_lib_file:s0
chmod 0755 "$MODPATH"/*.sh 2>/dev/null || true

ui_print "- "
ui_print "! This module is not a Zygisk implementation, "
ui_print "! install it separately if you needed"
ui_print "- "

ui_print "- Welcome to ZNNext!"
