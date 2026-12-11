/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Shared ABI between Linux kernel control plane (airoha_npu_tunnel.c)
 * and AN7581 NPU Core 6 RV32IMC data-plane firmware (tunnel_core6.c).
 *
 * Lives in uncached tunnel_shm @ 0x84800000 (NPU alias 0x44800000, 256 KiB).
 */
#ifndef AIROHA_NPU_TUNNEL_ABI_H
#define AIROHA_NPU_TUNNEL_ABI_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u8  tun_u8;
typedef u16 tun_u16;
typedef u32 tun_u32;
#else
#include <stdint.h>
typedef uint8_t  tun_u8;
typedef uint16_t tun_u16;
typedef uint32_t tun_u32;
#endif

#define TUN3_SHM_MAGIC          0x54554E33U /* "TUN3" */
#define TUN3_SHM_ABI_VER        8U
#define TUN3_POOL_MAGIC         0x504F4F4CU /* "POOL" */

/* Physical / NPU-uncached layout inside npu-binary@84000000 (10 MiB) */
#define TUN3_PAYLOAD_PHYS       0x84700000U
#define TUN3_SHM_PHYS           0x84800000U
#define TUN3_SHM_NPU            0x44800000U
#define TUN3_RX17_DESC_PHYS     0x84840000U
#define TUN3_TX31_DESC_PHYS     0x84844000U
#define TUN3_RX17_BUF_PHYS      0x84848000U
#define TUN3_SPARE_BUF_PHYS     0x848C8000U
#define TUN3_RING_NDESC         256U
#define TUN3_RING_MASK          (TUN3_RING_NDESC - 1U)
#define TUN3_BUF_STRIDE         2048U
#define TUN3_BUF_HEADROOM       64U
#define TUN3_BUF_LEN            (TUN3_BUF_STRIDE - TUN3_BUF_HEADROOM)

#define TUN3_MAX_TUNNELS        16U
#define TUN3_MAX_ENCAP_ROUTES   32U
#define TUN3_MAX_DECAP_HOSTS    32U
#define TUN3_MAX_POLICIES        8U
#define TUN3_MAX_POLICY_ACTIONS  8U
#define TUN3_MAX_POLICY_LISTS          10U
#define TUN3_MAX_POLICY_RANGES          6144U
#define TUN3_MAX_POLICY_RANGES_PER_SET  4096U
#define TUN3_POLICY_RANGE_BUCKETS        256U
#define TUN3_POLICY_CLASS_BLOCKS       65536U
#define TUN3_POLICY_CLASS_WORDS         4096U
#define TUN3_POLICY_FLOW_CACHE_ENTRIES  512U
#define TUN3_POLICY_FLOW_CACHE_WAYS      2U
#define TUN3_POLICY_FLOW_CACHE_SETS \
	(TUN3_POLICY_FLOW_CACHE_ENTRIES / TUN3_POLICY_FLOW_CACHE_WAYS)

#define TUN3_POLICY_CLASS_NONE           0U
#define TUN3_POLICY_CLASS_ALL            1U
#define TUN3_POLICY_CLASS_MIXED          2U
#define TUN3_POLICY_CLASS_RESERVED       3U

/* Global ctrl_flags */
#define TUN3_F_OWN_RX17         (1U << 0)
#define TUN3_F_CDM_FALLBACK     (1U << 1)
#define TUN3_F_TX31_IRQ1        (1U << 2)
#define TUN3_F_PPE_RUNTIME_READY      (1U << 3)
#define TUN3_F_PPE_INJECT_VERIFIED    (1U << 4)
#define TUN3_F_PPE_FOE_FIRST_VERIFIED (1U << 5)

/* Tunnel protocols */
#define TUN3_PROTO_VXLAN        1U
#define TUN3_PROTO_GRETAP       2U
#define TUN3_PROTO_GRE          3U
#define TUN3_PROTO_IPIP         4U

/* Per-tunnel flags */
#define TUN3_T_VALID            (1U << 0)
#define TUN3_T_DECAP_EN         (1U << 1)
#define TUN3_T_ENCAP_EN         (1U << 2)
#define TUN3_T_OUTER_READY      (1U << 3)
#define TUN3_T_HAS_GRE_KEY      (1U << 4)
#define TUN3_T_MATCH_REMOTE_IP  (1U << 5)

/* Decap host flags */
#define TUN3_DH_VALID           (1U << 0)
#define TUN3_DH_REWRITE_L2      (1U << 1)
#define TUN3_DH_DEC_TTL         (1U << 2)

/* Encap route flags */
#define TUN3_ER_VALID           (1U << 0)
#define TUN3_ER_REWRITE_L2      (1U << 1)
#define TUN3_ER_DEC_TTL         (1U << 2)

struct tun3_tunnel {
	tun_u32 flags;
	tun_u32 proto;
	tun_u32 ifindex;
	tun_u32 vxlan_vni;        /* 24-bit host VNI (VXLAN) or 32-bit key (GRE) */
	tun_u32 outer_src_ip;     /* host-order IPv4 (e.g. 0xC0A8C764) */
	tun_u32 outer_dst_ip;     /* host-order IPv4 (remote peer) */
	tun_u32 outer_tx_msg0;    /* QDMA TX msg0 (DSA sp_tag / chan / queue) */
	tun_u32 outer_tx_msg1;    /* QDMA TX msg1 (fport << 20 | 0x7f << 24) */
	tun_u32 outer_ip_csum_base; /* Precomputed outer IPv4 csum constant (w/ proto) */
	tun_u16 vxlan_dport_be;   /* Wire-order BE16 UDP dst port */
	tun_u16 vxlan_dport_host; /* Host-order UDP dst port */
	tun_u8  outer_eth[16];    /* First 14B: dst_mac(6) + src_mac(6) + 08:00 */
	/* Live per-tunnel stats written by Core 6 */
	tun_u32 rx_pkts;
	tun_u32 rx_bytes_lo;
	tun_u32 rx_bytes_hi;
	tun_u32 tx_pkts;
	tun_u32 tx_bytes_lo;
	tun_u32 tx_bytes_hi;
	tun_u32 reserved[2];
};

struct tun3_encap_route {
	tun_u32 flags;
	tun_u32 dst_net;          /* host-order IPv4 network */
	tun_u32 dst_mask;         /* host-order IPv4 netmask */
	tun_u32 tunnel_idx;       /* index into tunnels[0..15] */
	tun_u8  inner_eth[16];    /* optional L2 rewrite for routed VXLAN/GRETAP */
};

struct tun3_decap_host {
	tun_u32 flags;
	tun_u32 dst_net;          /* host-order IPv4 host or subnet */
	tun_u32 dst_mask;         /* host-order IPv4 mask */
	tun_u32 tx_msg0;          /* QDMA TX msg0 (DSA sp_tag / chan / queue) */
	tun_u32 tx_msg1;          /* QDMA TX msg1 (fport << 20 | 0x7f << 24) */
	tun_u8  eth_hdr[16];      /* First 14B: dst_mac(6) + src_mac(6) + 08:00 */
	tun_u32 reserved[3];
};

#define TUN3_POLICY_VALID          (1U << 0)
#define TUN3_POLICY_MATCH_DST      (1U << 1)
#define TUN3_POLICY_DST_PREFIX     TUN3_POLICY_MATCH_DST
#define TUN3_POLICY_DST_INVERT     (1U << 2)
#define TUN3_POLICY_MATCH_SRC      (1U << 3)
#define TUN3_POLICY_SRC_INVERT     (1U << 4)
#define TUN3_POLICY_MATCH_PROTO    (1U << 5)
#define TUN3_POLICY_MATCH_DPORT    (1U << 6)
#define TUN3_POLICY_MATCH_MARK     (1U << 7)
#define TUN3_POLICY_MATCH_MARK_INV (1U << 8)
#define TUN3_POLICY_SET_MARK       (1U << 9)
#define TUN3_POLICY_REDIRECT       (1U << 10)
#define TUN3_POLICY_REWRITE_L2     (1U << 11)
#define TUN3_POLICY_DEC_TTL        (1U << 12)
#define TUN3_POLICY_MATCH_INGRESS_PORT (1U << 13)
#define TUN3_POLICY_ACTION_DIRECT      0U
#define TUN3_POLICY_DIRECT_AUTO_PPE  0U
#define TUN3_POLICY_DIRECT_LINUX     1U

#define TUN3_POLICY_ACTION_VALID       (1U << 0)
#define TUN3_POLICY_ACTION_SET_MARK    (1U << 1)
#define TUN3_POLICY_ACTION_REDIRECT    (1U << 2)
#define TUN3_POLICY_ACTION_REWRITE_L2  (1U << 3)
#define TUN3_POLICY_ACTION_PPE_LOOKUP  (1U << 4)

struct tun3_policy_range {
	tun_u32 start;
	tun_u32 end;
};

struct tun3_policy_list {
	tun_u32 list_id;
	tun_u32 generation;
	tun_u32 range_offset;
	tun_u32 range_count;
	tun_u32 bucket_start[TUN3_POLICY_RANGE_BUCKETS];
	tun_u32 bucket_end[TUN3_POLICY_RANGE_BUCKETS];
};

struct tun3_policy_rule {
	tun_u32 flags;
	tun_u32 priority;
	tun_u32 action_id;
	tun_u32 ingress_ifindex;
	tun_u32 ingress_port_mask; /* Bits indexed by QDMA RX msg1.SPORT/FE port */
	tun_u32 src_list_idx;
	tun_u32 dst_list_idx;
	tun_u32 prefix_epoch;
	tun_u32 src_list_count;
	tun_u32 dst_list_count;
	tun_u32 proto;            /* 0 = any, otherwise IANA protocol number */
	tun_u16 dport_min;
	tun_u16 dport_max;
	tun_u32 direct_mode;
	tun_u32 reserved[3];
	tun_u32 rx_pkts;
	tun_u32 tx_pkts;
	tun_u32 rx_bytes_lo;
	tun_u32 rx_bytes_hi;
	tun_u32 tx_bytes_lo;
	tun_u32 tx_bytes_hi;
};

struct tun3_policy_action {
	tun_u32 flags;
	tun_u32 action_id;
	tun_u32 set_mark;
	tun_u32 set_mark_mask;
	tun_u32 tx_msg0;
	tun_u32 tx_msg1;
	tun_u8  eth_hdr[16];
	tun_u32 reserved[2];
};

struct tun3_shm {
	/* +0x000: Status & global telemetry (written by Core 6) */
	tun_u32 magic;
	tun_u32 abi_ver;
	tun_u32 hart_id;
	tun_u32 state;            /* 1=init, 2=running, 3=stopped */
	tun_u32 heartbeat;
	tun_u32 applied_cfg_seq;  /* Last cfg_seq snapshot loaded by Core 6 */
	tun_u32 rx_pkts;
	tun_u32 tx_ok;
	tun_u32 tx_err;
	tun_u32 decap_vxlan;
	tun_u32 decap_gretap;
	tun_u32 decap_gre;
	tun_u32 decap_ipip;
	tun_u32 encap_ok;
	tun_u32 cdm_fallback;
	tun_u32 drops_unknown;
	tun_u32 rx_bytes_lo;
	tun_u32 rx_bytes_hi;
	tun_u32 tx_bytes_lo;
	tun_u32 tx_bytes_hi;
	tun_u32 busy_cycles_lo;
	tun_u32 busy_cycles_hi;
	tun_u32 max_burst;
	tun_u32 rx_ring_idx;
	tun_u32 tx_ring_idx;
	tun_u32 pool_magic;
	tun_u32 flow_cache_hits;
	tun_u32 flow_cache_misses;
	tun_u32 flow_cache_inserts;
	tun_u32 flow_cache_evictions;
	tun_u32 flow_cache_stale;
	tun_u32 policy_epoch;
	tun_u32 ppe_direct_ok;
	tun_u32 ppe_direct_unavailable;
	tun_u32 ppe_direct_tx_timeout;
	tun_u32 linux_direct_fallback;

	/* +0x080: Control header (written by Linux kernel with seqlock cfg_seq) */
	tun_u32 cfg_seq;          /* Odd = kernel updating, Even = ready */
	tun_u32 ctrl_flags;
	tun_u32 tunnel_count;
	tun_u32 encap_route_count;
	tun_u32 decap_host_count;
	tun_u32 policy_rule_count;
	tun_u32 policy_range_count;
	tun_u32 policy_list_count;
	tun_u32 policy_action_count;
	tun_u32 reserved_ctrl;

	/* +0x0A0: Tables */
	struct tun3_tunnel      tunnels[TUN3_MAX_TUNNELS];
	struct tun3_encap_route encap_routes[TUN3_MAX_ENCAP_ROUTES];
	struct tun3_decap_host  decap_hosts[TUN3_MAX_DECAP_HOSTS];
	struct tun3_policy_rule policies[TUN3_MAX_POLICIES];
	struct tun3_policy_action policy_actions[TUN3_MAX_POLICY_ACTIONS];
	struct tun3_policy_list policy_lists[TUN3_MAX_POLICY_LISTS];
	struct tun3_policy_range policy_ranges[TUN3_MAX_POLICY_RANGES];
	tun_u32 policy_list_class_states[TUN3_MAX_POLICY_LISTS]
					  [TUN3_POLICY_CLASS_WORDS];

	/* Persistent zero-copy TX31 buffer ownership table */
	tun_u32 tx_pool[TUN3_RING_NDESC];
};

#ifndef __KERNEL__
_Static_assert(sizeof(struct tun3_tunnel) == 88, "tun3_tunnel size");
_Static_assert(sizeof(struct tun3_encap_route) == 32, "tun3_encap_route size");
_Static_assert(sizeof(struct tun3_decap_host) == 48, "tun3_decap_host size");
_Static_assert(sizeof(struct tun3_policy_range) == 8, "tun3_policy_range size");
_Static_assert(sizeof(struct tun3_policy_list) == 2064,
	       "tun3_policy_list size");
_Static_assert(sizeof(struct tun3_policy_rule) == 88, "tun3_policy_rule size");
_Static_assert(sizeof(struct tun3_policy_action) == 48,
	       "tun3_policy_action size");
_Static_assert(sizeof(struct tun3_shm) < 0x40000, "tun3_shm fits in 256KiB");
#endif

#endif /* AIROHA_NPU_TUNNEL_ABI_H */
