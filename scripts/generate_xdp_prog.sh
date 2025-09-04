#!/usr/bin/env bash
cd xdp-progs
cat << EOF > redirect_udp.c
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>     

/* -------- XSKMAP -------- */
struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} xsks SEC(".maps");

static __always_inline int redirect_udp(void *data, void *data_end)
{
    if (data + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr) > data_end)
        return 0;

    if (((struct ethhdr *)(data))->h_proto == bpf_htons(ETH_P_IP)) {
        if (((struct iphdr *)(data + sizeof(struct ethhdr)))->protocol == IPPROTO_UDP) {
            if (((struct udphdr *)(data + sizeof(struct ethhdr) + sizeof(struct iphdr)))->dest == bpf_htons($1)) {
                return 1;
            }
        }
    }
    return 0;
}


SEC("xdp_redirect_map")
int redirect(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u32 qid      = ctx->rx_queue_index;

    if (!redirect_udp(data, data_end)) {
        return XDP_PASS;
    }

    if (bpf_map_lookup_elem(&xsks, &qid))
        return bpf_redirect_map(&xsks, qid, 0);

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
EOF
