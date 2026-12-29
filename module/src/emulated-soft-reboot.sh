#!/system/bin/sh

MODDIR=${0%/*}

"$MODDIR/bin/znnd" --ctl exit || true
