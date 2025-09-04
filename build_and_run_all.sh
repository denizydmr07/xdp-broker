#!/usr/bin/env bash

set -euo pipefail

trap 'cleanup' INT TERM EXIT

cleanup () {
    for IFACE in "${IFACES[@]:-}"; do
        ./unload_xdp_redirect.sh "$IFACE" || true
    done
}

. cfg/cfg.sh

echo $PORT
for IFACE in ${IFACES[@]}; do
    echo $IFACE
done

cd scripts

./generate_xdp_prog.sh $PORT

./build_xdp_obj.sh "xdp-progs/redirect_udp.c"
                            
for IFACE in "${IFACES[@]}"; do       
    ./load_xdp_redirect.sh "$IFACE"                        
done

./run_broker.sh

for IFACE in ${IFACES[@]}; do
    ./unload_xdp_redirect.sh "$IFACE"
done
