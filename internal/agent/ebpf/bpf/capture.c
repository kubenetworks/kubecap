#include "vmlinux.h"

/* vmlinux.h already provides the UAPI types; retain macro-only UAPI values. */
#define _LINUX_TYPES_H
#define __LINUX_BPF_H__
#define _LINUX_IP_H
#define _IPV6_H
#define _LINUX_TCP_H
#define _LINUX_UDP_H
#define _LINUX_ICMP_H
#define __UAPI_DEF_ETHHDR 0
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>

#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif
#ifndef TC_ACT_OK
#define TC_ACT_OK 0
#endif

#define MAX_FILTER_ITEMS 16
#define MAX_SNAP_LEN 2048
#define RINGBUF_BYTES (16 * 1024 * 1024)
#define PROTO_TCP 1
#define PROTO_UDP 2
#define PROTO_ICMP 4
#define PROTO_ICMP6 8
#define TOKEN_NS 1000000000ULL

struct port_range { __u16 first; __u16 last; };
struct cidr { __u8 bits; __u8 addr[16]; };
struct session_config {
    __u8 session_id[16];
    __u64 generation;
    __u32 snap_len;
    __u64 packet_rate, byte_rate;
    __u64 last_ns, packet_tokens, byte_tokens;
    __u64 packet_fraction, byte_fraction;
    struct bpf_spin_lock lock;
    __u8 protocol_mask, source_cidr_count, destination_cidr_count, source_port_count, destination_port_count;
    struct cidr source_cidrs[MAX_FILTER_ITEMS], destination_cidrs[MAX_FILTER_ITEMS];
    struct port_range source_ports[MAX_FILTER_ITEMS], destination_ports[MAX_FILTER_ITEMS];
    __u64 accepted, rate_dropped, packet_rate_dropped, byte_rate_dropped, ringbuf_dropped;
};
struct packet_event {
    __u8 session_id[16];
    __u64 generation, mono_ns;
    __u32 ifindex, original_len, captured_len;
    __u8 direction;
    unsigned char data[];
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct session_config);
} sessions SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RINGBUF_BYTES);
} events SEC(".maps");

static __always_inline int cidr_contains(const struct cidr *c, const __u8 *addr, __u8 family) {
    __u8 max_bits = family == 4 ? 32 : 128;
    if (c->bits > max_bits) return 0;
#pragma unroll
    for (int i = 0; i < 16; i++) {
        if (i * 8 >= c->bits) return 1;
        __u8 remaining = c->bits - i * 8;
        __u8 mask = remaining >= 8 ? 0xff : (__u8)(0xff << (8 - remaining));
        if ((addr[i] & mask) != (c->addr[i] & mask)) return 0;
    }
    return 1;
}
static __always_inline int cidr_list_matches(const struct cidr *list, __u8 count, const __u8 *addr, __u8 family) {
    if (!count) return 1;
#pragma unroll
    for (int i = 0; i < MAX_FILTER_ITEMS; i++) {
        if (i >= count) break;
        if (cidr_contains(&list[i], addr, family)) return 1;
    }
    return 0;
}
static __always_inline int port_list_matches(const struct port_range *list, __u8 count, __u16 port) {
    if (!count) return 1;
#pragma unroll
    for (int i = 0; i < MAX_FILTER_ITEMS; i++) {
        if (i >= count) break;
        if (port >= list[i].first && port <= list[i].last) return 1;
    }
    return 0;
}
static __always_inline int packet_matches(struct __sk_buff *skb, struct session_config *cfg) {
    if (!cfg->protocol_mask && !cfg->source_cidr_count && !cfg->destination_cidr_count && !cfg->source_port_count && !cfg->destination_port_count) return 1;
    void *data = (void *)(long)skb->data;
    void *end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end) return 0;
    __u8 family = 0, protocol = 0, mask = 0;
    __u8 src[16] = {}, dst[16] = {};
    __u16 src_port = 0, dst_port = 0;
    if (eth->h_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > end || ip->ihl < 5) return 0;
        if ((void *)ip + ip->ihl * 4 > end) return 0;
        family = 4; protocol = ip->protocol;
        __builtin_memcpy(src, &ip->saddr, 4); __builtin_memcpy(dst, &ip->daddr, 4);
        if (protocol == IPPROTO_TCP) {
            struct tcphdr *tcp = (void *)ip + ip->ihl * 4;
            if ((void *)(tcp + 1) > end) return 0;
            src_port = bpf_ntohs(tcp->source); dst_port = bpf_ntohs(tcp->dest); mask = PROTO_TCP;
        } else if (protocol == IPPROTO_UDP) {
            struct udphdr *udp = (void *)ip + ip->ihl * 4;
            if ((void *)(udp + 1) > end) return 0;
            src_port = bpf_ntohs(udp->source); dst_port = bpf_ntohs(udp->dest); mask = PROTO_UDP;
        } else if (protocol == IPPROTO_ICMP) mask = PROTO_ICMP;
    } else if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > end) return 0;
        family = 6; protocol = ip->nexthdr;
        __builtin_memcpy(src, &ip->saddr, 16); __builtin_memcpy(dst, &ip->daddr, 16);
        if (protocol == IPPROTO_TCP) {
            struct tcphdr *tcp = (void *)(ip + 1);
            if ((void *)(tcp + 1) > end) return 0;
            src_port = bpf_ntohs(tcp->source); dst_port = bpf_ntohs(tcp->dest); mask = PROTO_TCP;
        } else if (protocol == IPPROTO_UDP) {
            struct udphdr *udp = (void *)(ip + 1);
            if ((void *)(udp + 1) > end) return 0;
            src_port = bpf_ntohs(udp->source); dst_port = bpf_ntohs(udp->dest); mask = PROTO_UDP;
        } else if (protocol == IPPROTO_ICMPV6) mask = PROTO_ICMP6;
    } else return 0;
    if (cfg->protocol_mask && !(cfg->protocol_mask & mask)) return 0;
    if (!cidr_list_matches(cfg->source_cidrs, cfg->source_cidr_count, src, family)) return 0;
    if (!cidr_list_matches(cfg->destination_cidrs, cfg->destination_cidr_count, dst, family)) return 0;
    if ((mask != PROTO_TCP && mask != PROTO_UDP) && (cfg->source_port_count || cfg->destination_port_count)) return 0;
    return port_list_matches(cfg->source_ports, cfg->source_port_count, src_port) &&
           port_list_matches(cfg->destination_ports, cfg->destination_port_count, dst_port);
}
static __always_inline void refill_bucket(__u64 rate, __u64 *tokens, __u64 *fraction, __u64 elapsed) {
    if (!rate) return;
    if (elapsed >= TOKEN_NS) {
        *tokens = rate;
        *fraction = 0;
        return;
    }
    if (*tokens > rate) *tokens = rate;
    __u64 available = rate - *tokens;
    __u64 whole_rate = rate / TOKEN_NS;
    if (whole_rate && elapsed > ~0ULL / whole_rate) {
        *tokens = rate;
        *fraction = 0;
        return;
    }
    /* elapsed and rate%TOKEN_NS are both below 1e9, so this product fits. */
    __u64 partial = elapsed * (rate % TOKEN_NS) + *fraction;
    __u64 whole = elapsed * whole_rate;
    if (whole >= available) {
        *tokens = rate;
        *fraction = 0;
        return;
    }
    __u64 additional = partial / TOKEN_NS;
    if (additional >= available - whole) {
        *tokens = rate;
        *fraction = 0;
        return;
    }
    *tokens += whole + additional;
    *fraction = partial % TOKEN_NS;
}
static __always_inline int rate_allowed(struct session_config *cfg, __u32 bytes, __u64 now) {
    int allowed = 0;
    bpf_spin_lock(&cfg->lock);
    __u64 elapsed = now > cfg->last_ns ? now - cfg->last_ns : 0;
    refill_bucket(cfg->packet_rate, &cfg->packet_tokens, &cfg->packet_fraction, elapsed);
    refill_bucket(cfg->byte_rate, &cfg->byte_tokens, &cfg->byte_fraction, elapsed);
    cfg->last_ns = now;
    if (cfg->packet_tokens && cfg->byte_tokens >= bytes) {
        cfg->packet_tokens--; cfg->byte_tokens -= bytes; cfg->accepted++; allowed = 1;
    } else {
        cfg->rate_dropped++;
        if (!cfg->packet_tokens) cfg->packet_rate_dropped++;
        if (cfg->byte_tokens < bytes) cfg->byte_rate_dropped++;
    }
    bpf_spin_unlock(&cfg->lock);
    return allowed;
}
static __always_inline int capture_skb(struct __sk_buff *skb, __u8 direction) {
    __u32 key = skb->ifindex;
    struct session_config *cfg = bpf_map_lookup_elem(&sessions, &key);
    if (!cfg || !packet_matches(skb, cfg)) return TC_ACT_OK;
    __u64 now = bpf_ktime_get_ns();
    if (!rate_allowed(cfg, skb->len, now)) return TC_ACT_OK;
    __u64 captured = skb->len;
    if (captured > cfg->snap_len) captured = cfg->snap_len;
    if (captured > MAX_SNAP_LEN) captured = MAX_SNAP_LEN;
    if (!captured) return TC_ACT_OK;
    /* The verifier requires a constant reservation size; captured_len is authoritative. */
    struct packet_event *event = bpf_ringbuf_reserve(&events, sizeof(*event) + MAX_SNAP_LEN, 0);
    if (!event) {
        bpf_spin_lock(&cfg->lock); cfg->ringbuf_dropped++; bpf_spin_unlock(&cfg->lock);
        return TC_ACT_OK;
    }
    __builtin_memcpy(event->session_id, cfg->session_id, 16);
    event->generation = cfg->generation; event->mono_ns = now; event->ifindex = key;
    event->original_len = skb->len; event->captured_len = captured; event->direction = direction;
    if (bpf_skb_load_bytes(skb, 0, event->data, captured) < 0) {
        bpf_ringbuf_discard(event, 0); return TC_ACT_OK;
    }
    bpf_ringbuf_submit(event, 0);
    return TC_ACT_OK;
}
SEC("tc/ingress") int capture_ingress(struct __sk_buff *skb) { return capture_skb(skb, 1); }
SEC("tc/egress") int capture_egress(struct __sk_buff *skb) { return capture_skb(skb, 2); }
char LICENSE[] SEC("license") = "GPL";
