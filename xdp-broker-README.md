# xdp-broker

AF_XDP-based UDP packet broker with a poll-driven, kernel-bypassing userspace datapath. 
XDP filters on a UDP destination port and redirects packets to an `xskmap`.  
Userspace polls AF_XDP sockets, bypassing the kernel networking stack, edits L2/L3/L4 headers, fixes checksums, and transmits.

---

## Overview

- Receives IPv4 UDP packets on a Linux interface.
- XDP program matches a configured UDP destination port and redirects matching packets to an AF_XDP socket via `xskmap`.
- Userspace is single-process, **poll(2)-driven** over multiple AF_XDP sockets (one socket per RX/TX queue).
- On each ready socket, userspace reads packets from the RX ring, rewrites headers, recomputes checksums, and enqueues descriptors to the TX ring.

---

## Architecture

```
    NIC 
    → XDP (redirect on UDP dport) 
    → xskmap[rx_queue_id]
    → AF_XDP socket (userspace, polled)
    → parse / rewrite (L2/L3/L4)
    → checksum fix
    → AF_XDP TX 
→ NIC
```

- XDP attaches on the ingress interface.
- The XDP program uses `ctx->rx_queue_index` to select the xskmap entry (O(1)).
- Userspace opens one AF_XDP socket per queue and pins the corresponding fd into the xskmap for that queue.

---

## Properties

- **Traffic:** IPv4 + UDP.
- **Match key:** UDP destination port (single, configured).
- **Direction:** Ingress on specified interface(s); egress via AF_XDP TX on the same interface/queue.
- **Dispatcher:** Single process using `poll(2)` across all AF_XDP sockets.
- **State:** Stateless data path; optional backend stickiness via hashing.
- **Map pinning:** Per-interface `xskmap` pinned under `/sys/fs/bpf/maps/xdp/redirect/<iface>/xsks`.

---

## Repository Layout

- `redirect_udp.c` — XDP program: IPv4/UDP parse, dport match, redirect to `xskmap`.
- `umem.hpp` — UMEM management (frame pool, address checks, fill/comp helpers).
- `xsk_socket.hpp` / `xsk_socket.cpp` — AF_XDP socket wrapper (RX/TX rings, fill/comp).
- `broker.cpp` — Main: rlimit setup, AF_XDP socket setup, `poll` loop, packet processing, TX, recycling.
- `makefile` — Builds the userspace broker into `../build/broker`.
- `cfg.sh` — Project configuration (`PORT`, `IFACES`, `SERVERS`).
- Scripts:
  - `generate_xdp_prog.sh` — Generates XDP C source with configured UDP port.
  - `build_xdp_obj.sh` — Compiles XDP C to BPF ELF (`-target bpf`).
  - `load_xdp_redirect.sh` — Attaches XDP (SKB) and pins `xskmap`.
  - `unload_xdp_redirect.sh` — Detaches XDP.
  - `get_num_q.sh` — Reads NIC RX/TX queue counts.
  - `run_broker.sh` — Orchestrates build, MAC resolution, and broker launch.
  - `build_and_run_all.sh` — Convenience wrapper for end-to-end build+load+run.
  - `wipe_all.sh` — Unpins maps and removes artifacts under `/sys/fs/bpf/maps/xdp/redirect`.

---

## Requirements

- Linux kernel with XDP and AF_XDP support.
- NIC/driver with XDP support (SKB mode always available; zero-copy optional).
- Tooling:
  - `clang`/`llvm` for eBPF compilation.
  - `libbpf` (headers and library), `libelf`, `pkg-config`, `bpftool`.
  - `g++` (C++20).
- Privileges:
  - `CAP_BPF`, `CAP_NET_ADMIN` (or root) to load XDP and manage maps.
  - Adequate `RLIMIT_MEMLOCK` for UMEM (`ulimit -l unlimited` or equivalent).

---

## Build

### Userspace broker

- **Compiler:** g++ (GNU++20)
- **Objects:** `../build/xsk_socket.o`, `../build/broker.o`
- **Binary:** `../build/broker`

<!-- Key flags in `makefile`:

- `CXXFLAGS`: `-std=gnu++20 -O2 -Wall -I/usr/local/include`
- `LDFLAGS`: `-L/usr/local/lib -Wl,-rpath,/usr/local/lib`
- `LDLIBS`: `$(pkg-config --libs libbpf) -lelf -lpthread` -->

<!-- > If the build directory does not exist, create it: `mkdir -p ../build` -->

### XDP program

- Built by `build_xdp_obj.sh` from the generated `xdp-progs/redirect_udp.c`.
<!-- - Typical clang invocation:
  ```
  clang -O2 -g -target bpf -c redirect_udp.c -o /usr/local/lib/xdp/xdp-redirect-map.o
  ``` -->
- Map:
  - `BPF_MAP_TYPE_XSKMAP`, `max_entries = 64`, name `xsks`
- Section: `xdp_redirect_map`
<!-- - License: `GPL` -->

---

## Configuration

Edit `cfg.sh`:

```bash
# UDP destination port to match (hex or decimal). Example: 0x13BA == 5050
PORT=0x13BA

# Ingress interfaces
IFACES=(
  "wlp0s20f3"
  "veth0"
)

# Backend servers 
SERVERS=(
  "192.168.100.2:3030"
  "192.168.100.3:3030"
)
```

- The wrapper scripts resolve MAC using the neighbor table (after pinging the server) before passing to the broker.
- One AF_XDP socket is opened per RX/TX queue per interface. Queue counts are derived from sysfs via `get_num_q.sh`.

<!-- --- -->

<!-- ## Run

Typical sequence (using provided scripts):

1. Build XDP object:
   ```sh
   ./build_xdp_obj.sh
   ```
2. Attach XDP and pin `xskmap`:
   ```sh
   ./load_xdp_redirect.sh wlp0s20f3
   ```
3. Build broker:
   ```sh
   make
   ```
4. Launch broker (via wrapper):
   ```sh
   ./run_broker.sh
   ```

Direct CLI (as used by the wrapper):

- `-i <iface>`: interface name (repeatable)
- `-n <num_queues>`: queue count for the preceding `-i` (repeatable)
- `-s <ip:port[,mac]>`: backend entry (repeatable)

Example:
```sh
../build/broker   -i wlp0s20f3 -n 2   -s 192.168.100.2:5050,0c:9a:3c:86:77:5c
``` -->

---

## Datapath Details

### XDP layer

- Validates Ethernet type IPv4 and L4 protocol UDP.
- Parses UDP header; compares destination port to `PORT`.
- On match:
  - `qid = ctx->rx_queue_index`
  - If `xsks[qid]` is present → `bpf_redirect_map(xsks, qid, 0)`
  - Else → `XDP_PASS`
- On miss: `XDP_PASS`
- Per-interface pin path: `/sys/fs/bpf/maps/xdp/redirect/<iface>/xsks`
<!-- - Default attach mode: **SKB** -->

### Userspace (poll-driven)

For each ready AF_XDP socket reported by `poll(2)`:

1. **Refill** FILL ring with free UMEM frame addresses (batched).
2. **Dequeue** RX descriptors (batched).
3. **Parse** Ethernet/IPv4/UDP headers in-place from UMEM.
4. **Select backend** (hash).
5. **Rewrite** as required.
   <!-- - L2: set dst MAC (backend), set src MAC (NIC).
   - L3: adjust IPv4 src/dst if doing L3 steering.
   - L4: adjust UDP dst port if required. -->
6. **Recompute checksums** (IP header, UDP).
7. **Enqueue** TX descriptors (batched).
8. **Reap** TX completions; recycle UMEM frames.

### UMEM

- Contiguous region split into fixed-size frames.
- Free list keeps available frame addresses.
- FILL ring supplies frames to kernel for RX.
- Completion ring returns addresses after TX for reuse.
- Frame alignment and range checks on free to prevent corruption.

---

## Checksums

- **IPv4 header checksum:** recompute when any IPv4 header field changes (src/dst, TTL, flags, total length).
- **UDP checksum (IPv4):** includes pseudo-header; recompute if IPs/ports/length/payload change. IPv4 allows zero checksum but the broker maintains correct values.
<!-- - **UDP checksum (IPv6):** mandatory; not applicable in current IPv4-only implementation. -->

---

## Performance Notes

<!-- - Ensure NIC queues are configured:
  ```sh
  ethtool -l <iface>            # view channels
  sudo ethtool -L <iface> combined <N>
  ``` -->
- RSS should distribute flows over RX queues; XDP uses `rx_queue_index` to select the socket.
- Consider CPU affinity:
  - Pin the broker process to cores local to the NIC’s NUMA node (`taskset`).
  <!-- - Align NIC IRQs for `<iface>-TxRx-<q>` to the same CPUs. -->
- `XDP_USE_NEED_WAKEUP` and batching reduce syscalls on TX.
<!-- - Provide backend MACs to avoid neighbor lookups on the hot path. -->

---

<!-- ## Troubleshooting

- Inspect XDP and maps:
  ```sh
  bpftool prog show
  bpftool map show
  bpftool map dump pinned /sys/fs/bpf/maps/xdp/redirect/<iface>/xsks
  ```
- Verify neighbor table for backend MAC:
  ```sh
  ip neigh
  ```
- Capture matching traffic:
  ```sh
  tcpdump -i <iface> -nn -vv udp port <port>
  ```
- Common issues:
  - `EADDRINUSE`: AF_XDP queue already bound by another process.
  - Empty `xskmap` entries: XDP redirects to nowhere; populate map with socket fds.
  - No TX on wire: wrong destination MAC, incorrect lengths, or invalid checksums.
  - UMEM creation failure: insufficient `RLIMIT_MEMLOCK`.
  - SKB vs zero-copy: driver may not support zero-copy; SKB mode is the default.

--- -->

## Limits

- IPv4 only; no IPv6 path.
- Single UDP destination port match in XDP (compile-time).
- `xskmap.max_entries = 64` → up to 64 queues per interface.
- Stateless broker; no L7 awareness or connection tracking.

---

## Notes

- XDP section name: `xdp_redirect_map`.
- XDP object path (typical): `/usr/local/lib/xdp/xdp-redirect-map.o`.
- Pinned map directory: `/sys/fs/bpf/maps/xdp/redirect/<iface>/`.
<!-- - If building `libbpf` under `/usr/local`, ensure `-Wl,-rpath,/usr/local/lib` or set `LD_LIBRARY_PATH` accordingly. -->

---

<!-- ## License

- eBPF program declares `GPL` to access required helpers.
- Userspace licensing is independent; see project headers or add a LICENSE file. -->
