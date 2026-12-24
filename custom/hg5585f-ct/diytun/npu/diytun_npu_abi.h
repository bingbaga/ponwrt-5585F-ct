/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Generic NPU Core 6 header/steering ABI for diytun (mieru-style TCP TUN prototype).
 *
 * Security boundary:
 *   - Control plane (kernel) validates all buffer pool pointers and QDMA metadata;
 *     userspace supplies ONLY logical match rules, header templates, and patch ops.
 *   - No cryptographic keys or XChaCha20-Poly1305 state live in this ABI:
 *     AEAD, PBKDF2 key rotation, padding, replay window, and TCP mux stay on A53 NEON.
 *
 * Reference layout mirrors tunnel_core6_abi.h (not auto-loaded on live Core 6).
 */
#ifndef DIYTUN_NPU_ABI_H
#define DIYTUN_NPU_ABI_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u8  dtun_u8;
typedef u16 dtun_u16;
typedef u32 dtun_u32;
#else
#include <stdint.h>
typedef uint8_t  dtun_u8;
typedef uint16_t dtun_u16;
typedef uint32_t dtun_u32;
#endif

#define DTUN_SHM_MAGIC          0x4454554EU /* "DTUN" */
#define DTUN_SHM_ABI_VER        1U
#define DTUN_POOL_MAGIC         0x44504F4CU /* "DPOL" (distinct from TUN3 "POOL") */

/* Physical / NPU-uncached layout inside npu-binary@84000000 (shared budget) */
#define DTUN_PAYLOAD_PHYS       0x84700000U
#define DTUN_SHM_PHYS           0x84800000U
#define DTUN_SHM_NPU            0x44800000U
#define DTUN_RX17_DESC_PHYS     0x84840000U
#define DTUN_TX31_DESC_PHYS     0x84844000U
#define DTUN_RX17_BUF_PHYS      0x84848000U
#define DTUN_SPARE_BUF_PHYS     0x848C8000U
#define DTUN_RING_NDESC         256U
#define DTUN_RING_MASK          (DTUN_RING_NDESC - 1U)
#define DTUN_BUF_STRIDE         2048U
#define DTUN_BUF_HEADROOM       64U
#define DTUN_BUF_LEN            (DTUN_BUF_STRIDE - DTUN_BUF_HEADROOM)

#define DTUN_MAX_RULES          16U
#define DTUN_MAX_PATCHES        4U
#define DTUN_MAX_TMPL_LEN       64U

/* Global ctrl_flags */
#define DTUN_F_OWN_RX17         (1U << 0)
#define DTUN_F_CDM_FALLBACK     (1U << 1)

/* Rule direction / flags */
#define DTUN_R_VALID            (1U << 0)
#define DTUN_R_DIR_ENCAP        (1U << 1) /* Inner IP -> prepend outer template */
#define DTUN_R_DIR_DECAP        (1U << 2) /* Outer TCP/UDP -> strip & steer to A53/port */
#define DTUN_R_REWRITE_L2       (1U << 3)
#define DTUN_R_DEC_TTL          (1U << 4)
#define DTUN_R_FALLBACK_CDM1    (1U << 5) /* Always deliver payload to CDM1 (A53) */

/* Patch ops executed after PREPEND (no arbitrary offsets past tmpl_len) */
#define DTUN_PATCH_NONE         0U
#define DTUN_PATCH_IP4_TOTLEN   1U /* Write BE16 outer IPv4 total_len */
#define DTUN_PATCH_IP4_CSUM     2U /* Recompute IPv4 header checksum from csum_base */
#define DTUN_PATCH_BE16_CONST   3U /* Write patch.imm[15:0] as BE16 */
#define DTUN_PATCH_BE32_CONST   4U /* Write patch.imm[31:0] as BE32 */

/* Match IP protocol selector */
#define DTUN_PROTO_ANY          0U
#define DTUN_PROTO_TCP          6U
#define DTUN_PROTO_UDP          17U

struct dtun_patch_desc {
	dtun_u8  op;
	dtun_u8  offset;          /* Byte offset inside prepended template (< tmpl_len) */
	dtun_u16 reserved;
	dtun_u32 imm;
};

struct dtun_rule {
	dtun_u32 flags;
	dtun_u8  ip_proto;        /* 0=any, 6=TCP, 17=UDP */
	dtun_u8  strip_bytes;     /* Bytes to strip for DECAP (bounded) */
	dtun_u8  tmpl_len;        /* Bytes to prepend for ENCAP (<= 64) */
	dtun_u8  patch_count;     /* <= DTUN_MAX_PATCHES */

	dtun_u32 src_ip;          /* host-order IPv4 */
	dtun_u32 src_mask;
	dtun_u32 dst_ip;          /* host-order IPv4 */
	dtun_u32 dst_mask;
	dtun_u16 sport;           /* host-order L4 src port (0 = wildcard) */
	dtun_u16 dport;           /* host-order L4 dst port (0 = wildcard) */

	dtun_u32 outer_ip_off;    /* Offset of outer IPv4 header in template */
	dtun_u32 outer_ip_csum_base;
	dtun_u32 tx_msg0;         /* Kernel-populated QDMA TX msg0 (DSA sp_tag/queue) */
	dtun_u32 tx_msg1;         /* Kernel-populated QDMA TX msg1 (fport | meter) */

	dtun_u8  tmpl[DTUN_MAX_TMPL_LEN];
	dtun_u8  eth_rewrite[16]; /* First 14B: dst_mac(6) + src_mac(6) + ethertype(2) */
	struct dtun_patch_desc patches[DTUN_MAX_PATCHES];

	dtun_u32 hit_pkts;
	dtun_u32 hit_bytes_lo;
	dtun_u32 hit_bytes_hi;
	dtun_u32 reserved;
};

struct dtun_shm {
	/* +0x000: Status & telemetry written by Core 6 */
	dtun_u32 magic;
	dtun_u32 abi_ver;
	dtun_u32 hart_id;
	dtun_u32 state;           /* 1=init, 2=running, 3=stopped */
	dtun_u32 heartbeat;
	dtun_u32 applied_cfg_seq;
	dtun_u32 rx_pkts;
	dtun_u32 tx_ok;
	dtun_u32 tx_err;
	dtun_u32 encap_ok;
	dtun_u32 decap_ok;
	dtun_u32 cdm_fallback;
	dtun_u32 drops_bad_buf;
	dtun_u32 drops_unknown;
	dtun_u32 busy_cycles_lo;
	dtun_u32 busy_cycles_hi;
	dtun_u32 rx_ring_idx;
	dtun_u32 tx_ring_idx;
	dtun_u32 pool_magic;
	dtun_u32 reserved_stat[13];

	/* +0x080: Control header written by Linux kernel with seqlock cfg_seq */
	dtun_u32 cfg_seq;         /* Odd = updating, Even = ready */
	dtun_u32 ctrl_flags;
	dtun_u32 rule_count;
	dtun_u32 reserved_ctrl[5];

	/* +0x0A0: Generic match/header/steering rules */
	struct dtun_rule rules[DTUN_MAX_RULES];

	/* Kernel-owned TX31 buffer base addresses (validated before every DMA use) */
	dtun_u32 tx_pool[DTUN_RING_NDESC];
};

#endif /* DIYTUN_NPU_ABI_H */
