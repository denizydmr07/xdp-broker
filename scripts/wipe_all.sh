#!/usr/bin/env bash
set -euo pipefail

echo "Performing xskmap cleanup..."
. ../cfg/cfg.sh

for IFACE in "${IFACES[@]}"; do
    echo "  Attempting to unload XDP from $IFACE using unload_xdp_redirect.sh..."
    ./unload_xdp_redirect.sh "$IFACE" || true
done

echo "  Aggressively removing pinned map files from /sys/fs/bpf/maps/xdp/redirect/..."
sudo rm -rf /sys/fs/bpf/maps/xdp/redirect/*

echo "  Deleting any remaining unpinned xskmap BPF maps..."
sudo bpftool map list | grep "xskmap" | cut -d: -f1 | xargs -r -n1 sudo bpftool map delete id

echo ""
echo "Xskmap cleanup complete. Verifying remaining BPF maps..."
sudo bpftool map list | grep "xskmap" || echo "No xskmap BPF maps found."