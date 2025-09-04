#!/usr/bin/env bash

IFACE="$1"

sudo ~/bin/xdp-loader unload "$IFACE" --all 2>/dev/null || true
if [[ $? -eq 0 ]]; then
    echo "Successfully unloaded XDP programs from interface $IFACE"
else
    echo "Failed to unload XDP programs from interface $IFACE"
    exit 1
fi

