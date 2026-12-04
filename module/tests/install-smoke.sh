#!/bin/sh

set -e

if [ "$#" -ne 2 ]; then
  echo "usage: $0 INITIAL_MODULE.zip UPGRADE_MODULE.zip" >&2
  exit 2
fi

exec bwrap --unshare-user --unshare-pid --die-with-parent --new-session --cap-drop ALL \
  --ro-bind /usr /usr --ro-bind-try /etc/alternatives /etc/alternatives \
  --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
  --dev /dev --tmpfs /tmp --tmpfs /data \
  --ro-bind "$(realpath "$1")" /initial.zip --ro-bind "$(realpath "$2")" /upgrade.zip \
  --clearenv --setenv PATH /usr/bin:/bin --chdir /tmp /bin/sh -e <<'SMOKE'
ui_print() { printf '%s\n' "$*"; }
abort() { ui_print "$*" >&2; exit 1; }
grep_prop() { sed -n "s/^$1=//p" "$2"; }
getprop() { [ "$1" = ro.product.cpu.abilist ] && echo arm64-v8a,armeabi-v7a; }
unzip() { bsdunzip "$@"; }
sha256sum() {
  if [ "$1" = -c ] && [ "$2" = -s ]; then
    shift 2
    command sha256sum --check --status "$@"
  else
    command sha256sum "$@"
  fi
}
set_perm_recursive() {
  find "$1" -type d -exec chmod "$4" {} +
  find "$1" -type f -exec chmod "$5" {} +
}

active=/data/adb/modules/zygisknextsu
staged=/data/adb/modules_update/zygisknextsu
config=/data/adb/zygisknextsu/config
mkdir -p /data/adb/modules /data/adb/modules_update

install_zip() (
  ZIPFILE=$1
  MODPATH=$staged
  TMPDIR=$(mktemp -d)
  BOOTMODE=true
  MAGISK_VER_CODE=99999
  API=35
  ARCH=arm64
  IS64BIT=true
  mkdir "$MODPATH"
  unzip -o "$ZIPFILE" customize.sh module.prop -d "$TMPDIR"
  set +e
  . "$TMPDIR/customize.sh"
)

zip_has_member() {
  escaped=$(printf '%s' "$2" | sed 's/[.[\*^$()+?{|]/\\&/g')
  unzip -l "$1" "$2" >/dev/null 2>&1 &&
    unzip -l "$1" "$2" 2>/dev/null | grep -Eq "(^|[[:space:]])${escaped}$"
}

check_member() {
  unzip -p "$1" "$2" >/tmp/expected-member
  cmp /tmp/expected-member "$3"
}

check_install() {
  check_member "$1" module.prop "$2/module.prop"
  cmp "$2/module.prop" "$2/module.prop.orig"
  check_member "$1" bin/arm64-v8a/znnd "$2/bin/znnd"
  test -x "$2/bin/znnd"
  test "$(stat -c '%a' "$2/bin/znnd")" = 755
  if zip_has_member "$1" bin/armeabi-v7a/znnd; then
    check_member "$1" bin/armeabi-v7a/znnd "$2/bin/znnd32"
    test -x "$2/bin/znnd32"
    test "$(stat -c '%a' "$2/bin/znnd32")" = 755
  fi
  check_member "$1" machikado.arm64 "$2/machikado"
  check_member "$1" mazoku "$2/mazoku"
  test -f "$2/machikado"
  test -f "$2/skip_mount"
  test "$(stat -c '%s' "$2/mazoku")" -eq 96
  test "$(stat -c '%s' "$2/machikado")" -eq 96
  check_member "$1" lib/arm64-v8a/libzn_loader.so "$2/lib64/libzn_loader.so"
  check_member "$1" lib/arm64-v8a/plugins/libzn_inline_dobby.so "$2/lib64/plugins/libzn_inline_dobby.so"
  check_member "$1" lib/arm64-v8a/plugins/libzn_plt_yukiplt.so "$2/lib64/plugins/libzn_plt_yukiplt.so"
  if zip_has_member "$1" lib/armeabi-v7a/libzn_loader.so; then
    check_member "$1" lib/armeabi-v7a/libzn_loader.so "$2/lib/libzn_loader.so"
    check_member "$1" lib/armeabi-v7a/plugins/libzn_inline_dobby.so "$2/lib/plugins/libzn_inline_dobby.so"
    check_member "$1" lib/armeabi-v7a/plugins/libzn_plt_yukiplt.so "$2/lib/plugins/libzn_plt_yukiplt.so"
  fi
  check_member "$1" webroot/index.html "$2/webroot/index.html"
  test -z "$(find "$2" -type l)"
}

install_zip /initial.zip
mv "$staged" "$active"
check_install /initial.zip "$active"

mkdir -p "$(dirname "$config")"
printf 'mode=proc\nhot_update=true\n' >/tmp/expected-config
cp /tmp/expected-config "$config"

cp /upgrade.zip /tmp/damaged.zip
printf 'damaged\n' >bugreport.sh
7z a -tzip -bso0 /tmp/damaged.zip bugreport.sh
if install_zip /tmp/damaged.zip >/tmp/rejected.log 2>&1; then
  abort "installer accepted an archive with a damaged bugreport.sh"
fi
grep -F 'Failed to verify bugreport.sh' /tmp/rejected.log
cmp /tmp/expected-config "$config"
check_install /initial.zip "$active"
rm -rf "$staged"

cp /upgrade.zip /tmp/damaged-plugin.zip
mkdir -p lib/arm64-v8a/plugins
printf 'damaged\n' >lib/arm64-v8a/plugins/libzn_plt_yukiplt.so
7z a -tzip -bso0 /tmp/damaged-plugin.zip lib/arm64-v8a/plugins/libzn_plt_yukiplt.so
if install_zip /tmp/damaged-plugin.zip >/tmp/rejected-plugin.log 2>&1; then
  abort "installer accepted an archive with a damaged hook plugin"
fi
grep -F 'Failed to verify lib/arm64-v8a/plugins/libzn_plt_yukiplt.so' /tmp/rejected-plugin.log
cmp /tmp/expected-config "$config"
check_install /initial.zip "$active"
rm -rf "$staged" lib

if zip_has_member /upgrade.zip lib/armeabi-v7a/libzn_loader.so.sha256; then
  cp /upgrade.zip /tmp/missing-sha.zip
  7z d -tzip -bso0 /tmp/missing-sha.zip lib/armeabi-v7a/libzn_loader.so.sha256
  if install_zip /tmp/missing-sha.zip >/tmp/rejected-missing-sha.log 2>&1; then
    abort "installer reused stale .sha256 for duplicate basename libzn_loader.so"
  fi
  cmp /tmp/expected-config "$config"
  check_install /initial.zip "$active"
  rm -rf "$staged"
fi

cp /upgrade.zip /tmp/missing-updater-sha.zip
7z d -tzip -bso0 /tmp/missing-updater-sha.zip META-INF/com/google/android/update-binary.sha256
if install_zip /tmp/missing-updater-sha.zip >/tmp/rejected-updater-sha.log 2>&1; then
  abort "installer accepted an archive without update-binary.sha256"
fi
grep -F 'META-INF/com/google/android/update-binary.sha256 not exists' /tmp/rejected-updater-sha.log
cmp /tmp/expected-config "$config"
check_install /initial.zip "$active"
rm -rf "$staged"

cp /upgrade.zip /tmp/damaged-machikado.zip
printf 'tampered\n' >machikado.arm64
7z a -tzip -bso0 /tmp/damaged-machikado.zip machikado.arm64
if install_zip /tmp/damaged-machikado.zip >/tmp/rejected-machikado.log 2>&1; then
  abort "installer accepted an archive with a tampered machikado.arm64"
fi
grep -F 'Failed to verify machikado.arm64' /tmp/rejected-machikado.log
cmp /tmp/expected-config "$config"
check_install /initial.zip "$active"
rm -rf "$staged" machikado.arm64

cp /upgrade.zip /tmp/damaged-webroot.zip
mkdir -p webroot
printf 'tampered\n' >webroot/index.html
7z a -tzip -bso0 /tmp/damaged-webroot.zip webroot/index.html
if install_zip /tmp/damaged-webroot.zip >/tmp/rejected-webroot.log 2>&1; then
  abort "installer accepted an archive with a tampered webroot/index.html"
fi
grep -F 'Failed to verify webroot/index.html' /tmp/rejected-webroot.log
cmp /tmp/expected-config "$config"
check_install /initial.zip "$active"
rm -rf "$staged" webroot

cp /upgrade.zip /tmp/symlink-webroot.zip
if command -v python3 >/dev/null 2>&1; then
  python3 -c '
import zipfile
with zipfile.ZipFile("/tmp/symlink-webroot.zip", "a") as zf:
    info = zipfile.ZipInfo("webroot/evil-link")
    info.create_system = 3
    info.external_attr = 0o120777 << 16
    zf.writestr(info, "index.html")
'
elif command -v zip >/dev/null 2>&1; then
  mkdir -p webroot
  ln -s index.html webroot/evil-link
  zip -qy /tmp/symlink-webroot.zip webroot/evil-link
  rm -rf webroot
else
  abort "python3 or zip is required to construct symlink test archive"
fi
if install_zip /tmp/symlink-webroot.zip >/tmp/rejected-webroot-link.log 2>&1; then
  abort "installer accepted an archive with a symlink inside webroot"
fi
grep -F 'Symlink not allowed in webroot' /tmp/rejected-webroot-link.log
cmp /tmp/expected-config "$config"
check_install /initial.zip "$active"
rm -rf "$staged"

if command -v python3 >/dev/null 2>&1; then
  cp /upgrade.zip /tmp/traversal.zip
  python3 -c '
import zipfile
with zipfile.ZipFile("/tmp/traversal.zip", "a") as zf:
    zf.writestr("../escape.txt", b"evil")
'
  if install_zip /tmp/traversal.zip >/tmp/rejected-traversal.log 2>&1; then
    abort "installer accepted an archive with path traversal"
  fi
  grep -F 'Unsafe path in archive' /tmp/rejected-traversal.log
  cmp /tmp/expected-config "$config"
  check_install /initial.zip "$active"
  rm -rf "$staged"

  cp /upgrade.zip /tmp/multiline-sha.zip
  python3 -c '
import zipfile
with zipfile.ZipFile("/tmp/multiline-sha.zip", "a") as zf:
    zf.writestr("bugreport.sh", b"tampered\n")
    zf.writestr(
        "bugreport.sh.sha256",
        b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  /dev/null\n#",
    )
'
  if install_zip /tmp/multiline-sha.zip >/tmp/rejected-multiline-sha.log 2>&1; then
    abort "installer accepted a multiline .sha256 injection"
  fi
  grep -F 'Invalid checksum format for bugreport.sh' /tmp/rejected-multiline-sha.log
  cmp /tmp/expected-config "$config"
  check_install /initial.zip "$active"
  rm -rf "$staged"
fi

install_zip /upgrade.zip
cmp /tmp/expected-config "$config"
check_install /initial.zip "$active"
mv "$active" /data/adb/previous-module
mv "$staged" "$active"
check_install /upgrade.zip "$active"
check_member /upgrade.zip bugreport.sh "$active/bugreport.sh"
cmp /tmp/expected-config "$config"
echo "ARM64 install, checksum rejection and upgrade passed"
SMOKE
