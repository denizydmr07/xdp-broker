#!/usr/bin/env bash
set -euo pipefail

IFACE="$1"                   
PIN_DIR="/sys/fs/bpf/maps/xdp/redirect/$IFACE"
PIN_MAP="$PIN_DIR/xsks"
OBJ="/usr/local/lib/xdp/xdp-redirect-map.o"
LOADER="$HOME/bin/xdp-loader"

sudo rm -rf "$PIN_DIR"
sudo "$LOADER" unload "$IFACE" --all 2>/dev/null || true
sudo mkdir -p "$PIN_DIR"

sudo "$LOADER" load --mode unspecified \
     --section xdp_redirect_map \
     --pin-path "$PIN_DIR" \
     "$IFACE" "$OBJ"
echo "Loaded; loader says maps should be in $PIN_DIR"

if [[ ! -e "$PIN_MAP" ]]; then
    MAP_ID=$(
        sudo bpftool map list |
        awk '
            /xskmap[[:space:]]+name xsks/ { gsub(":", "", $1); last=$1 }
            END { print last }'
    )

    if [[ -n "$MAP_ID" ]]; then
        sudo bpftool map pin id "$MAP_ID" "$PIN_MAP"
        echo "Pinned xsks map id $MAP_ID → $PIN_MAP"
    else
        echo "No xsks map found" >&2
        exit 1
    fi
else
    echo "xsks already pinned at $PIN_MAP"
fi
