#!/usr/bin/env bash
set -euo pipefail
. ../cfg/cfg.sh


ARGUMENTS=" "
for IFACE in "${IFACES[@]}"; do
  if [[ -d "/sys/class/net/$IFACE/queues" ]]; then
    NUM_QUEUES=$(ls "/sys/class/net/$IFACE/queues/" 2>/dev/null | grep -c '^rx-')
  else
    NUM_QUEUES=0
  fi
  (( NUM_QUEUES == 0 )) && NUM_QUEUES=1
  ARGUMENTS+="-n ${NUM_QUEUES} -i ${IFACE} "
done


RESOLVED_SERVERS=()
for SERVER in "${SERVERS[@]}"; do
  ip="${SERVER%%:*}"
  port="${SERVER##*:}"

  next_hop=$(ip route get $ip | sed -n 's/.* via \([0-9.]\+\) .*/\1/p; t; s/^\([0-9.]\+\) .*/\1/p')
  if [[ -z "$next_hop" ]]; then 
    next_hop="$ip"
  fi
  ping $next_hop -c 1
  mac=$(ip neigh | sed -n "s/^$next_hop[[:space:]]\+dev[[:space:]]\+\S\+[[:space:]]\+lladdr[[:space:]]\+\([0-9a-f:]\+\).*/\1/pI")

  resolved="${ip}:${port},${mac}"
  RESOLVED_SERVERS+=("$resolved")
done

for s in "${RESOLVED_SERVERS[@]}"; do
  ARGUMENTS+="-s $s "
done

echo "$ARGUMENTS"

cd ../src
make -j"$(nproc)"
cd ../build
sudo ./broker $ARGUMENTS