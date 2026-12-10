/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HG5585F_TUNNEL_CORE6_H
#define HG5585F_TUNNEL_CORE6_H

#include <stdint.h>

#define TUNNEL_SHM_MAGIC        0x54554E32U /* "TUN2" - zero-copy pipelined ABI */
#define TUNNEL_SHM_ABI_VER      2U
#define TUNNEL_POOL_MAGIC       0x504F4F4CU /* "POOL" */

/* Physical / NPU-uncached layout inside npu-binary@84000000 (10 MiB) */
#define TUNNEL_SHM_PHYS         0x84800000U
#define TUNNEL_SHM_NPU          0x44800000U
#define TUNNEL_TXBUF_PHYS       0x84820000U
#define TUNNEL_TXBUF_NPU        0x44820000U

/* Kernel-reserved QDMA0 RX17 & QDMA1 TX31 rings (patch 998-91) */
#define TUNNEL_RX17_DESC_PHYS   0x84840000U
#define TUNNEL_TX31_DESC_PHYS   0x84844000U
#define TUNNEL_RX17_BUF_PHYS    0x84848000U
#define TUNNEL_SPARE_BUF_PHYS   0x848C8000U
#define TUNNEL_RING_NDESC       256U
#define TUNNEL_RING_MASK        (TUNNEL_RING_NDESC - 1U)
#define TUNNEL_BUF_STRIDE       2048U
#define TUNNEL_BUF_HEADROOM     64U
#define TUNNEL_BUF_LEN          (TUNNEL_BUF_STRIDE - TUNNEL_BUF_HEADROOM)

#define TUNNEL_CFG_IFC_EN       (1U << 0)
#define TUNNEL_CFG_TX_EN        (1U << 1)
#define TUNNEL_CFG_GRE_EN       (1U << 2)
#define TUNNEL_CFG_IPIP_EN      (1U << 3)
#define TUNNEL_CFG_OWN_RX17     (1U << 4) /* Use full 256-desc zero-copy swap pipeline */
#define TUNNEL_CFG_ENCAP_RX_EN  (1U << 5) /* Inline zero-copy VXLAN encap on matched dport */

#define TUNNEL_PROTO_VXLAN      1U
#define TUNNEL_PROTO_GRETAP     2U
#define TUNNEL_PROTO_GRE        3U
#define TUNNEL_PROTO_IPIP       4U
#define TUNNEL_PROTO_ENCAP_VX   5U

#define TUNNEL_MAX_VXLAN_PORTS  4U
#define TUNNEL_MAX_EVENTS       16U

struct airoha_npu_aux_slot {
    uint32_t magic;
    uint32_t hart_id;
    uint32_t state;
    uint32_t heartbeat;
    uint32_t mcycle;
    uint32_t cmd;
    uint32_t entry_addr;
    uint32_t arg_addr;
    uint32_t result;
    uint32_t fault_mcause;
    uint32_t fault_mepc;
    uint32_t fault_mtval;
    uint32_t runs;
    uint32_t reserved[3];
};

struct tunnel_event {
    uint32_t seq;
    uint32_t proto;
    uint32_t rx_len;
    uint32_t inner_len;
    uint32_t strip_len;
    uint32_t dport;
    uint32_t vni;
    uint32_t outer_src_ip;
    uint32_t outer_dst_ip;
    uint32_t inner_ethertype;
    uint32_t tx_ok;
    uint32_t rx_idx;
    uint32_t tx_idx;
    uint32_t crsn_sport;
    uint32_t reserved[2];
};

struct tunnel_shm {
    /* +0x000: Status & high-speed counters */
    uint32_t magic;
    uint32_t abi_ver;
    uint32_t hart_id;
    uint32_t state;          /* 1=init, 2=running, 3=stopped */
    uint32_t heartbeat;
    uint32_t rx_pkts;
    uint32_t tx_ok;
    uint32_t tx_err;
    uint32_t decap_vxlan;
    uint32_t decap_gretap;
    uint32_t decap_gre;
    uint32_t decap_ipip;
    uint32_t encap_ok;
    uint32_t drops_unknown;
    uint32_t rx_ring_idx;
    uint32_t tx_ring_idx;

    /* +0x040: Configuration (written by ARM64 before run) */
    uint32_t cfg_flags;
    uint32_t vxlan_port_count;
    uint32_t vxlan_ports[TUNNEL_MAX_VXLAN_PORTS];
    uint32_t decap_out_fport; /* 9=GDM4(lan1), 1=GDM1(eth0), 0=no TX */
    uint32_t orig_ifc_cfg;
    uint8_t  l3_inner_eth[16]; /* 14B: dst_mac(6)+src_mac(6)+0x0800(2) */

    /* +0x070: Interactive & Inline ENCAP parameters */
    uint32_t encap_cmd;       /* Mailbox: 1=VXLAN, 2=GRETAP, 3=GRE, 4=IPIP */
    uint32_t encap_dport;     /* Outer VXLAN UDP dst port */
    uint32_t encap_vni;       /* 24-bit VNI */
    uint32_t encap_fport;     /* Target fport (e.g. 9=GDM4/lan1) */
    uint32_t encap_outer_src_ip;
    uint32_t encap_outer_dst_ip;
    uint32_t encap_inner_len;
    uint32_t encap_tx_len;
    uint8_t  encap_outer_eth[16]; /* 14B outer Eth header */
    uint8_t  encap_inner_buf[256];

    /* +0x1A0: Extended telemetry & inline encap match config */
    uint32_t rx_bytes_lo;
    uint32_t rx_bytes_hi;
    uint32_t tx_bytes_lo;
    uint32_t tx_bytes_hi;
    uint32_t busy_cycles_lo;
    uint32_t busy_cycles_hi;
    uint32_t max_burst;
    uint32_t encap_match_proto; /* 6=TCP or 17=UDP for inline zero-copy encap */
    uint32_t encap_match_dport; /* Plain dst port to steer via IFC rule 56 -> encap */
    uint32_t pool_magic;        /* Preserves tx_pool across Core 6 hot-reloads */
    uint32_t reserved_ext[6];

    /* +0x1E0: Last 16 decoded RX tunnel events (16 * 64B = 1024B) */
    struct tunnel_event events[TUNNEL_MAX_EVENTS];

    /* +0x5E0: Zero-copy TX31 buffer ownership table (256 * 4B = 1024B) */
    uint32_t tx_pool[TUNNEL_RING_NDESC];
};

_Static_assert(sizeof(struct tunnel_event) == 64, "event size");
_Static_assert(sizeof(struct tunnel_shm) < 0x10000, "shm fits in 64KiB");

#endif /* HG5585F_TUNNEL_CORE6_H */
