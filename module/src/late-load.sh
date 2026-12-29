#!/system/bin/sh

MODDIR=${0%/*}

ZNN_BOOT_STAGE=late-load
. "$MODDIR/post-fs-data.sh"
