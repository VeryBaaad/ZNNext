# shellcheck disable=SC2034
SKIPUNZIP=1

DEBUG=@DEBUG@
MIN_SDK=@MIN_SDK@
MIN_KSU_VERSION=@MIN_KSU_VERSION@
MIN_KSUD_VERSION=@MIN_KSUD_VERSION@
MIN_MAGISK_VERSION=@MIN_MAGISK_VERSION@
MIN_APATCH_VERSION=@MIN_APATCH_VERSION@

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
: >"$MODPATH/skip_mount" || abort_verify "Failed to create skip_mount"

mkdir -p "$MODPATH/bin" || abort_verify "Failed to create bin directory"
mkdir -p "$MODPATH/lib" || abort_verify "Failed to create lib directory"
mkdir -p "$MODPATH/lib64" || abort_verify "Failed to create lib64 directory"
rm -rf "$MODPATH/lib/plugins" "$MODPATH/lib64/plugins"

if [ "$ARCH" = "x86" ] || [ "$ARCH" = "x64" ]; then
  if [ "$IS64BIT" = "true" ]; then
    ui_print "- Extracting x64 libraries"
    extract "$ZIPFILE" 'lib/x86_64/libzn_loader.so' "$MODPATH/lib64" true
    extract "$ZIPFILE" 'lib/x86_64/libzygisk.so' "$MODPATH/lib64" true
    extract "$ZIPFILE" 'bin/x86_64/znnd' "$MODPATH/bin" true
    if zip_has_file 'lib/x86/libzn_loader.so'; then
      ui_print "- Extracting x86 libraries"
      extract "$ZIPFILE" 'lib/x86/libzn_loader.so' "$MODPATH/lib" true
      extract "$ZIPFILE" 'lib/x86/libzygisk.so' "$MODPATH/lib" true
    fi
    if zip_has_file 'bin/x86/znnd'; then
      extract_znnd32 'bin/x86/znnd'
    fi
  else
    ui_print "- Extracting x86 libraries"
    extract "$ZIPFILE" 'lib/x86/libzn_loader.so' "$MODPATH/lib" true
    extract "$ZIPFILE" 'lib/x86/libzn_loader.so' "$MODPATH/lib64" true
    extract "$ZIPFILE" 'lib/x86/libzygisk.so' "$MODPATH/lib" true
    extract "$ZIPFILE" 'lib/x86/libzygisk.so' "$MODPATH/lib64" true
    extract "$ZIPFILE" 'bin/x86/znnd' "$MODPATH/bin" true
  fi
elif [ "$ARCH" = "arm" ] || [ "$ARCH" = "arm64" ]; then
  if [ "$IS64BIT" = "true" ]; then
    ui_print "- Extracting arm64 libraries"
    extract "$ZIPFILE" 'lib/arm64-v8a/libzn_loader.so' "$MODPATH/lib64" true
    extract "$ZIPFILE" 'lib/arm64-v8a/libzygisk.so' "$MODPATH/lib64" true
    extract "$ZIPFILE" 'bin/arm64-v8a/znnd' "$MODPATH/bin" true
    if zip_has_file 'lib/armeabi-v7a/libzn_loader.so'; then
      ui_print "- Extracting arm libraries"
      extract "$ZIPFILE" 'lib/armeabi-v7a/libzn_loader.so' "$MODPATH/lib" true
      extract "$ZIPFILE" 'lib/armeabi-v7a/libzygisk.so' "$MODPATH/lib" true
    fi
    if zip_has_file 'bin/armeabi-v7a/znnd'; then
      extract_znnd32 'bin/armeabi-v7a/znnd'
    fi
  else
    ui_print "- Extracting arm libraries"
    extract "$ZIPFILE" "lib/$ARM32_ABI/libzn_loader.so" "$MODPATH/lib" true
    extract "$ZIPFILE" "lib/$ARM32_ABI/libzn_loader.so" "$MODPATH/lib64" true
    extract "$ZIPFILE" "lib/$ARM32_ABI/libzygisk.so" "$MODPATH/lib" true
    extract "$ZIPFILE" "lib/$ARM32_ABI/libzygisk.so" "$MODPATH/lib64" true
    extract "$ZIPFILE" "bin/$ARM32_ABI/znnd" "$MODPATH/bin" true
  fi
elif [ "$ARCH" = "riscv64" ]; then
  ui_print "- Extracting RISC-V libraries"
  extract "$ZIPFILE" 'lib/riscv64/libzn_loader.so' "$MODPATH/lib" true
  extract "$ZIPFILE" 'lib/riscv64/libzn_loader.so' "$MODPATH/lib64" true
  extract "$ZIPFILE" 'lib/riscv64/libzygisk.so' "$MODPATH/lib" true
  extract "$ZIPFILE" 'lib/riscv64/libzygisk.so' "$MODPATH/lib64" true
  extract "$ZIPFILE" 'bin/riscv64/znnd' "$MODPATH/bin" true
elif [ "$ARCH" = "mips" ] || [ "$ARCH" = "mips64" ]; then
  ui_print "- Extracting MIPS libraries"
  if [ "$IS64BIT" = "true" ]; then
    extract "$ZIPFILE" 'lib/mips64/libzn_loader.so' "$MODPATH/lib64" true
    extract "$ZIPFILE" 'lib/mips64/libzygisk.so' "$MODPATH/lib64" true
    extract "$ZIPFILE" 'bin/mips64/znnd' "$MODPATH/bin" true
    if zip_has_file "lib/$MIPS32_ABI/libzn_loader.so"; then
      extract "$ZIPFILE" "lib/$MIPS32_ABI/libzn_loader.so" "$MODPATH/lib" true
      extract "$ZIPFILE" "lib/$MIPS32_ABI/libzygisk.so" "$MODPATH/lib" true
    fi
    if zip_has_file "bin/$MIPS32_ABI/znnd"; then
      extract_znnd32 "bin/$MIPS32_ABI/znnd"
    fi
  else
    extract "$ZIPFILE" 'lib/mips/libzn_loader.so' "$MODPATH/lib" true
    extract "$ZIPFILE" 'lib/mips/libzn_loader.so' "$MODPATH/lib64" true
    extract "$ZIPFILE" 'lib/mips/libzygisk.so' "$MODPATH/lib" true
    extract "$ZIPFILE" 'lib/mips/libzygisk.so' "$MODPATH/lib64" true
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

if [ "$APATCH" ]; then
  rm -rf /data/adb/ap/kpm/znnext
fi

ui_print "- Setting permissions"
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
set_perm_recursive "$MODPATH/lib" 0 0 0755 0644 u:object_r:system_lib_file:s0
set_perm_recursive "$MODPATH/lib64" 0 0 0755 0644 u:object_r:system_lib_file:s0
chmod 0755 "$MODPATH"/*.sh 2>/dev/null || true

install_znnctl() {
  local control_dir
  if [ "$KSU" ]; then
    control_dir=/data/adb/ksu/bin
  elif [ "$APATCH" ]; then
    control_dir=/data/adb/ap/bin
  else
    return 0
  fi
  mkdir -p "$control_dir" || abort_verify "Failed to create znnctl directory"
  rm -f "$control_dir/znnctl"
  ln -s /data/adb/modules/zygisknextsu/bin/znnd "$control_dir/znnctl" ||
    abort_verify "Failed to install znnctl"
}

install_znnctl

extract "$ZIPFILE" 'default-plugins.sh' "$TMPDIR/.vunzip"
. "$TMPDIR/.vunzip/default-plugins.sh"
install_default_plugins || ui_print "! Default plugin installation failed; install plugins manually"

ui_print "- Welcome to ZNNext!"
