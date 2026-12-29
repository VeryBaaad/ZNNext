#!/system/bin/sh

MODDIR=${0%/*}

cd "$MODDIR" || exit 1

mkdir -p /data/adb/zygisknextsu

apply_zygisk_execmem() {
  builtin=false
  inject_primary=true
  inject_secondary=true
  config=/data/adb/zygisknextsu/config
  if [ -f "$config" ]; then
    value=$(sed -n 's/^builtin_zygisk=//p' "$config" | tail -n 1 | tr -d '\r')
    [ -n "$value" ] && builtin=$value
    value=$(sed -n 's/^inject_zygote=//p' "$config" | tail -n 1 | tr -d '\r')
    [ -n "$value" ] && inject_primary=$value
    value=$(sed -n 's/^inject_zygote_secondary=//p' "$config" | tail -n 1 | tr -d '\r')
    [ -n "$value" ] && inject_secondary=$value
  fi
  [ "$builtin" = "true" ] || return 0
  [ "$inject_primary" = "true" ] || [ "$inject_secondary" = "true" ] || return 0

  has_host=false
  for host_library in "$MODDIR"/lib/libzygisk.so "$MODDIR"/lib64/libzygisk.so; do
    if [ -f "$host_library" ]; then
      has_host=true
      break
    fi
  done
  [ "$has_host" = "true" ] || return 0

  abi_list=$(
    {
      getprop ro.product.cpu.abilist
      getprop ro.product.cpu.abilist32
      getprop ro.product.cpu.abilist64
      getprop ro.product.cpu.abi
      getprop ro.product.cpu.abi2
    } | tr ',\n' ' '
  )
  primary_abi=$(getprop ro.product.cpu.abi)
  secondary_abi=$(getprop ro.product.cpu.abi2)
  if [ -z "$secondary_abi" ]; then
    case "$primary_abi" in
      arm64-v8a) secondary_abi=armeabi-v7a ;;
      x86_64) secondary_abi=x86 ;;
      mips64) secondary_abi=mips ;;
    esac
  fi
  active_abis=
  if [ "$inject_primary" = "true" ]; then
    active_abis="$active_abis $primary_abi"
  fi
  if [ "$inject_secondary" = "true" ]; then
    active_abis="$active_abis $secondary_abi"
  fi

  has_primary_module=false
  has_module=false
  for abi in $active_abis; do
    [ -n "$abi" ] || continue
    case " $abi_list " in *" $abi "*) ;; *) continue ;; esac
    case "$abi" in
      arm64-v8a | x86_64 | riscv64 | mips64) host_library="$MODDIR/lib64/libzygisk.so" ;;
      *) host_library="$MODDIR/lib/libzygisk.so" ;;
    esac
    [ -f "$host_library" ] || continue
    if "$MODDIR/bin/znnd" --ctl has-zygisk-modules "$abi" >/dev/null 2>&1; then
      has_module=true
      if [ "$inject_primary" = "true" ] && [ "$abi" = "$primary_abi" ]; then
        has_primary_module=true
      fi
    fi
  done
  [ "$has_module" = "true" ] || return 0

  rule_zygote="allow zygote zygote process execmem"
  rule_zygote_dir="allow zygote adb_data_file dir search"
  rule_zygote_file="allow zygote adb_data_file file { getattr open map read }"
  rule_zygote_memfd=""
  rule_system=""
  sdk_level=$(getprop ro.build.version.sdk)
  case "$sdk_level" in
    '' | *[!0-9]*) ;;
    *)
      if [ "$sdk_level" -ge 36 ]; then
        rule_zygote_memfd="allow zygote zygote:memfd_file execute"
      fi
      ;;
  esac
  if [ "$has_primary_module" = "true" ]; then
    rule_system="allow system_server system_server process execmem"
    rule_system_dir="allow system_server adb_data_file dir search"
    rule_system_file="allow system_server adb_data_file file { getattr open map read }"
  fi
  if [ -x /data/adb/ksud ]; then
    policy_file=/data/adb/zygisknextsu/.zygisk_sepolicy
    {
      printf '%s\n' "$rule_zygote"
      printf '%s\n' "$rule_zygote_dir"
      printf '%s\n' "$rule_zygote_file"
      [ -n "$rule_zygote_memfd" ] && printf '%s\n' "$rule_zygote_memfd"
      [ -n "$rule_system" ] && printf '%s\n' "$rule_system"
      [ -n "$rule_system" ] && printf '%s\n' "$rule_system_dir"
      [ -n "$rule_system" ] && printf '%s\n' "$rule_system_file"
    } >"$policy_file"
    /data/adb/ksud sepolicy apply "$policy_file" >/dev/null 2>&1
    rm -f "$policy_file"
    return 0
  fi

  policy_tool=
  if [ -x /data/adb/ap/bin/magiskpolicy ]; then
    policy_tool=/data/adb/ap/bin/magiskpolicy
  elif [ -x /data/adb/magisk/magiskpolicy ]; then
    policy_tool=/data/adb/magisk/magiskpolicy
  fi
  if [ -n "$policy_tool" ]; then
    set -- "$rule_zygote" "$rule_zygote_dir" "$rule_zygote_file"
    [ -z "$rule_zygote_memfd" ] || set -- "$@" "$rule_zygote_memfd"
    if [ -n "$rule_system" ]; then
      set -- "$@" "$rule_system" "$rule_system_dir" "$rule_system_file"
    fi
    "$policy_tool" --live "$@" >/dev/null 2>&1
    return 0
  fi
  if [ -x /data/adb/apd ]; then
    set -- "$rule_zygote" "$rule_zygote_dir" "$rule_zygote_file"
    [ -z "$rule_zygote_memfd" ] || set -- "$@" "$rule_zygote_memfd"
    if [ -n "$rule_system" ]; then
      set -- "$@" "$rule_system" "$rule_system_dir" "$rule_system_file"
    fi
    /data/adb/apd sepolicy --live "$@" >/dev/null 2>&1
  fi
}

apply_zygisk_execmem

if [ "$ZNN_BOOT_STAGE" = late-load ]; then
  "$MODDIR/bin/znnd" --ctl late-load
  exit $?
fi

umask 077
"$MODDIR/bin/znnd" "$MODDIR" &
