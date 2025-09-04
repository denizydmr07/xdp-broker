#!/usr/bin/env bash

set -euo pipefail


SRC="$1"
OBJ_DIR="/usr/local/lib/xdp"
OBJ="$OBJ_DIR/xdp-redirect-map.o"
ARCH_INC="/usr/include/$(uname -m)-linux-gnu"
[[ -d "$ARCH_INC/asm" ]] || ARCH_INC="/usr/include"

echo "🔧  Compiling $SRC → $OBJ"
sudo mkdir -p "$OBJ_DIR"

sudo clang -target bpf -O2 -g \
     -I"$ARCH_INC" \
     -I/usr/include \
     -c "$SRC" -o "$OBJ"

echo "Built $OBJ"
