/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AN7581 NPU Core 6 Multi-Tunnel Zero-Copy Pipelined Data-Plane Firmware (TUN3 ABI v3)
 *
 * Driven by Linux kernel control plane (airoha_npu_tunnel.c):
 *   - Up to 16 simultaneous tunnels: VXLAN (any custom UDP port + VNI),
 *     GRETAP (IP/47 0x6558), GRE L3 (IP/47 0x0800), IPIP (IP/4)
 *   - Up to 32 LPM encap routes (inner dst subnet -> tunnel_idx, in-place zero-copy encap)
 *   - Up to 32 LPM decap hosts (inner dst host/subnet -> wired fport + DSA sp_tag + MAC)
 *   - Zero-downtime live table reload via seqlock cfg_seq
 *   - Slow-path fallback to CDM1 (fport=0) for local/ARP/broadcast/Wi-Fi/unknown flows
 *   - Strictly zero .rodata / .data / .bss (D-cache safe across infinite hot-reloads)
 */

#include "tunnel_core6_abi.h"

#define QDMA0_BASE         0x1FB54000U
#define QDMA0_RX17_BASE    (QDMA0_BASE + 0x0E20U)
#define QDMA0_RX17_SIZE    (QDMA0_BASE + 0x0E24U)
#define QDMA0_RX17_CPU     (QDMA0_BASE + 0x0E28U)
#define QDMA0_RX17_DMA     (QDMA0_BASE + 0x0E2CU)
#define QDMA0_RX17_SG_CFG  (QDMA0_BASE + 0x0E34U)

#define QDMA1_BASE         0x1FB56000U
#define QDMA1_RX17_BASE    (QDMA1_BASE + 0x0E20U)
#define QDMA1_RX17_SIZE    (QDMA1_BASE + 0x0E24U)
#define QDMA1_RX17_CPU     (QDMA1_BASE + 0x0E28U)
#define QDMA1_RX17_SG_CFG  (QDMA1_BASE + 0x0E34U)
#define QDMA1_TX31_BASE    (QDMA1_BASE + 0x0DE0U)
#define QDMA1_TX31_CPU     (QDMA1_BASE + 0x0DE8U)

#define QDMA_DESC_DONE     0x80000000U
#define CDM1_TX_MSG1       0x7F000000U /* fport=0 (CDM1), meter=0x7f */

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

struct qdma_desc {
	uint32_t tcp_ts_reply;
	uint32_t ctrl;
	uint32_t addr;
	uint32_t data;
	uint32_t msg0;
	uint32_t msg1;
	uint32_t msg2;
	uint32_t msg3;
};

/* L1 D-cache resident pre-packed tunnel descriptor */
struct local_tunnel {
	uint32_t flags;
	uint32_t proto;
	uint32_t vxlan_vni;
	uint32_t outer_remote_ip;
	uint32_t outer_tx_msg0;
	uint32_t outer_tx_msg1;
	uint32_t outer_ip_csum_base;
	uint32_t outer_src_be;
	uint32_t outer_dst_be;
	uint32_t outer_dport_hi;
	uint32_t outer_vni_be;
	uint16_t vxlan_dport_be;
	uint16_t outer_eth_h0;
	uint16_t pppoe_sid;
	uint16_t outer_vlan_id;
	uint16_t outer_vlan_proto;
	uint16_t vxlan_sport_host;
	uint16_t max_inner_len;
	uint32_t outer_eth_w0;
	uint32_t outer_eth_w1;
	uint32_t outer_eth_w2;
	uint32_t outer_l2_w2;   /* VLAN+PPPoE prepacked word[2] at slot+12 */
	uint32_t outer_l2_w3;   /* VLAN+PPPoE prepacked word[3] at slot+16 */
	uint32_t outer_l2_w4;   /* VLAN+PPPoE prepacked word[4] at slot+20 */
	uint16_t outer_l2_len_pre;
	uint16_t outer_sport_be;
};

struct local_decap_host {
	uint32_t flags;
	uint32_t dst_net;
	uint32_t dst_mask;
	uint32_t tx_msg0;
	uint32_t tx_msg1;
	uint32_t eth_w0;        /* bytes 2..5 (LE) */
	uint32_t eth_w1;        /* bytes 6..9 (LE) */
	uint16_t eth_h0;        /* bytes 0..1 (LE) */
	uint16_t eth_h5;        /* bytes 10..11 (LE) */
	uint8_t  eth_hdr[14];
};

struct local_tables {
	uint32_t ctrl_flags;
	uint32_t tunnel_count;
	uint32_t encap_route_count;
	uint32_t decap_host_count;
	struct local_tunnel     tunnels[TUN3_MAX_TUNNELS];
	struct tun3_encap_route encap_routes[TUN3_MAX_ENCAP_ROUTES];
	struct local_decap_host decap_hosts[TUN3_MAX_DECAP_HOSTS];
};

static inline uint32_t npu_uncached(uint32_t phys)
{
	return 0x40000000U | (phys & 0x3FFFFFFFU);
}

static inline int buf_slot_idx(uint32_t p)
{
	if (p & (TUN3_BUF_STRIDE - 1U))
		return -1;
	if (p >= TUN3_RX17_BUF_PHYS &&
	    p < (TUN3_SPARE_BUF_PHYS + TUN3_RING_NDESC * TUN3_BUF_STRIDE))
		return (int)((p - TUN3_RX17_BUF_PHYS) / TUN3_BUF_STRIDE); /* 0..511 */
	if (p >= TUN3_Q1_RX17_BUF_PHYS &&
	    p < (TUN3_Q1_RX17_BUF_PHYS + TUN3_Q1_RX17_NDESC * TUN3_BUF_STRIDE))
		return 512 + (int)((p - TUN3_Q1_RX17_BUF_PHYS) / TUN3_BUF_STRIDE); /* 512..767 */
	return -1;
}

static inline int is_valid_buf_base(uint32_t p)
{
	return buf_slot_idx(p) >= 0;
}

static inline void io_fence(void)
{
	__asm__ volatile ("fence iorw, iorw" ::: "memory");
}

static inline void w_fence(void)
{
	__asm__ volatile ("fence rw, w" ::: "memory");
}

static inline uint32_t rd32(uint32_t addr)
{
	return *(volatile uint32_t *)addr;
}

static inline void wr32(uint32_t addr, uint32_t val)
{
	*(volatile uint32_t *)addr = val;
	io_fence();
}

static inline uint32_t read_mcycle(void)
{
	uint32_t v;
	__asm__ volatile ("csrr %0, mcycle" : "=r" (v));
	return v;
}

static inline uint32_t bswap32(uint32_t v)
{
	return ((v & 0x000000FFU) << 24) | ((v & 0x0000FF00U) << 8) |
	       ((v & 0x00FF0000U) >> 8)  | ((v & 0xFF000000U) >> 24);
}

static inline uint16_t get_be16(const volatile uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static inline uint32_t get_be32(const volatile uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void put_be16(volatile uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xFFU);
}

static inline void put_be32(volatile uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)((v >> 16) & 0xFFU);
	p[2] = (uint8_t)((v >> 8) & 0xFFU);
	p[3] = (uint8_t)(v & 0xFFU);
}

static inline void add64(volatile uint32_t *lo, volatile uint32_t *hi, uint32_t delta)
{
	uint32_t old = *lo;
	uint32_t nw = old + delta;
	*lo = nw;
	if (nw < old)
		(*hi)++;
}

static void copy_bytes_local(volatile uint8_t *dst, const uint8_t *src, uint32_t n)
{
	for (uint32_t i = 0; i < n; i++)
		dst[i] = src[i];
}

/* Decrement IPv4 TTL by 1 and incrementally update IPv4 checksum (RFC 1624) */
static inline int dec_ipv4_ttl(volatile uint8_t *iph)
{
	uint8_t ttl = iph[8];
	uint32_t csum;

	if (ttl <= 1U)
		return 0;
	iph[8] = (uint8_t)(ttl - 1U);
	csum = get_be16(iph + 10U) + 0x0100U;
	csum = (csum & 0xFFFFU) + (csum >> 16);
	if (csum == 0xFFFFU)
		csum = 0U;
	put_be16(iph + 10U, (uint16_t)csum);
	return 1;
}

/* Ultra-fast aligned 32-bit VXLAN outer header writer (1x u16 + 12x u32) at pkt - 50 (slot + 14) */
static inline void write_vxlan_hdr_aligned(volatile uint8_t *out,
					   const struct local_tunnel *t,
					   uint32_t inner_len, uint32_t ip_id_raw)
{
	uint32_t ip_id = ip_id_raw & 0xFFFFU;
	uint32_t ip_total = 36U + inner_len;
	uint32_t udp_len = 16U + inner_len;
	uint32_t sport = 0xC000U | (t->vxlan_vni & 0x3FFFU);
	uint32_t sum = t->outer_ip_csum_base + ip_total + ip_id;
	sum = (sum & 0xFFFFU) + (sum >> 16);
	uint32_t csum = (~(sum + (sum >> 16))) & 0xFFFFU;

	volatile uint16_t *h0 = (volatile uint16_t *)out;
	volatile uint32_t *w = (volatile uint32_t *)(out + 2U);

	*h0 = t->outer_eth_h0;
	w[0] = t->outer_eth_w0;
	w[1] = t->outer_eth_w1;
	w[2] = t->outer_eth_w2;
	w[3] = 0x00000045U | ((ip_total & 0xFFU) << 24) | ((ip_total & 0xFF00U) << 8);
	w[4] = ((ip_id >> 8) & 0xFFU) | ((ip_id & 0xFFU) << 8) | 0x00400000U;
	w[5] = 0x00001140U | ((csum & 0xFFU) << 24) | ((csum & 0xFF00U) << 8);
	w[6] = t->outer_src_be;
	w[7] = t->outer_dst_be;
	w[8] = ((sport >> 8) & 0xFFU) | ((sport & 0xFFU) << 8) | t->outer_dport_hi;
	w[9] = ((udp_len >> 8) & 0xFFU) | ((udp_len & 0xFFU) << 8);
	w[10] = 0x00000008U;
	w[11] = t->outer_vni_be;
}

static inline uint32_t outer_l2_len(const struct local_tunnel *t)
{
	uint32_t n = 14U;

	if (t->flags & TUN3_T_OUTER_VLAN)
		n += 4U;
	if (t->flags & TUN3_T_OUTER_PPPOE)
		n += 8U;
	return n;
}

/* Write outer Ethernet + optional 802.1Q VLAN + optional PPPoE/PPP IPv4 header.
 * Byte/be16 safe so 2-byte aligned headroom offsets (e.g. pkt - 62) never fault. */
static inline uint32_t write_outer_l2(volatile uint8_t *out,
				      const struct local_tunnel *t,
				      uint32_t ip_total)
{
	uint32_t off = 12U;

	out[0] = (uint8_t)(t->outer_eth_h0 & 0xFFU);
	out[1] = (uint8_t)(t->outer_eth_h0 >> 8);
	out[2] = (uint8_t)(t->outer_eth_w0 & 0xFFU);
	out[3] = (uint8_t)((t->outer_eth_w0 >> 8) & 0xFFU);
	out[4] = (uint8_t)((t->outer_eth_w0 >> 16) & 0xFFU);
	out[5] = (uint8_t)(t->outer_eth_w0 >> 24);
	out[6] = (uint8_t)(t->outer_eth_w1 & 0xFFU);
	out[7] = (uint8_t)((t->outer_eth_w1 >> 8) & 0xFFU);
	out[8] = (uint8_t)((t->outer_eth_w1 >> 16) & 0xFFU);
	out[9] = (uint8_t)(t->outer_eth_w1 >> 24);
	out[10] = (uint8_t)(t->outer_eth_w2 & 0xFFU);
	out[11] = (uint8_t)((t->outer_eth_w2 >> 8) & 0xFFU);

	if (t->flags & TUN3_T_OUTER_VLAN) {
		put_be16(out + off, t->outer_vlan_proto ? t->outer_vlan_proto : 0x8100U);
		put_be16(out + off + 2U, t->outer_vlan_id & 0x0FFFU);
		off += 4U;
	}
	if (t->flags & TUN3_T_OUTER_PPPOE) {
		put_be16(out + off, 0x8864U);
		out[off + 2U] = 0x11U;
		out[off + 3U] = 0x00U;
		put_be16(out + off + 4U, t->pppoe_sid);
		put_be16(out + off + 6U, (uint16_t)(2U + ip_total));
		put_be16(out + off + 8U, 0x0021U);
		off += 10U;
	} else {
		put_be16(out + off, 0x0800U);
		off += 2U;
	}
	return off;
}

/* Fast aligned 32-bit VXLAN outer header writer for VLAN + PPPoE (oh=62, out=slot+2).
 * 1x u16 + 15x u32 stores instead of 62 byte stores over uncached DRAM. */
static inline void write_vxlan_hdr_vlan_pppoe(volatile uint8_t *out,
					      const struct local_tunnel *t,
					      uint32_t inner_len, uint32_t ip_id_raw)
{
	uint32_t ip_id = ip_id_raw & 0xFFFFU;
	uint32_t ip_total = 36U + inner_len;
	uint32_t udp_len = 16U + inner_len;
	uint32_t pppoe_len = 2U + ip_total;
	uint32_t sport = (t->flags & TUN3_T_FIXED_SPORT) ?
			 t->vxlan_sport_host :
			 (0xC000U | (t->vxlan_vni & 0x3FFFU));
	uint32_t sum = t->outer_ip_csum_base + ip_total + ip_id;
	sum = (sum & 0xFFFFU) + (sum >> 16);
	uint32_t csum = (~(sum + (sum >> 16))) & 0xFFFFU;

	volatile uint16_t *h0 = (volatile uint16_t *)out;
	volatile uint32_t *w = (volatile uint32_t *)(out + 2U); /* slot_base + 4 */

	*h0 = t->outer_eth_h0;
	w[0] = t->outer_eth_w0;
	w[1] = t->outer_eth_w1;
	w[2] = t->outer_l2_w2;
	w[3] = t->outer_l2_w3;
	w[4] = t->outer_l2_w4;
	w[5] = ((pppoe_len >> 8) & 0xFFU) | ((pppoe_len & 0xFFU) << 8) | 0x21000000U;
	w[6] = 0x00000045U | ((ip_total & 0xFFU) << 24) | ((ip_total & 0xFF00U) << 8);
	w[7] = ((ip_id >> 8) & 0xFFU) | ((ip_id & 0xFFU) << 8) | 0x00400000U;
	w[8] = 0x00001140U | ((csum & 0xFFU) << 24) | ((csum & 0xFF00U) << 8);
	w[9] = t->outer_src_be;
	w[10] = t->outer_dst_be;
	w[11] = ((sport >> 8) & 0xFFU) | ((sport & 0xFFU) << 8) | t->outer_dport_hi;
	w[12] = ((udp_len >> 8) & 0xFFU) | ((udp_len & 0xFFU) << 8);
	w[13] = 0x00000008U;
	w[14] = t->outer_vni_be;
}

/* Decrement IPv4 TTL on 4-byte aligned word at (iph + 8): [ttl, proto, csum_hi, csum_lo]. */
static inline int dec_ipv4_ttl_w(volatile uint32_t *w_ttl_csum)
{
	uint32_t v = *w_ttl_csum;
	uint32_t ttl = v & 0xFFU;
	if (ttl <= 1U)
		return 0;
	uint32_t csum = (((v >> 8) & 0xFF00U) | (v >> 24)) + 0x0100U;
	csum = (csum & 0xFFFFU) + (csum >> 16);
	if (csum == 0xFFFFU)
		csum = 0U;
	*w_ttl_csum = (v & 0x0000FF00U) | (ttl - 1U) |
		      ((csum & 0xFF00U) << 8) | ((csum & 0x00FFU) << 24);
	return 1;
}

/* Decrement IPv4 TTL for plain Eth+IPv4 (l3_off=14, iph+8 at pw[5] byte 2, csum at pw[6] lo16). */
static inline int dec_ipv4_ttl_eth14(volatile uint32_t *pw)
{
	uint32_t w5 = pw[5];
	uint32_t ttl = (w5 >> 16) & 0xFFU;
	if (ttl <= 1U)
		return 0;
	uint32_t w6 = pw[6];
	uint32_t csum = (((w6 & 0xFFU) << 8) | ((w6 >> 8) & 0xFFU)) + 0x0100U;
	csum = (csum & 0xFFFFU) + (csum >> 16);
	if (csum == 0xFFFFU)
		csum = 0U;
	pw[5] = (w5 & 0xFF00FFFFU) | ((ttl - 1U) << 16);
	pw[6] = (w6 & 0xFFFF0000U) | ((csum >> 8) & 0xFFU) | ((csum & 0xFFU) << 8);
	return 1;
}

/* Alignment-safe VXLAN outer header writer supporting VLAN / PPPoE / fixed sport */
static inline void write_vxlan_hdr_l2(volatile uint8_t *out,
				      const struct local_tunnel *t,
				      uint32_t inner_len, uint32_t ip_id_raw)
{
	uint32_t ip_id = ip_id_raw & 0xFFFFU;
	uint32_t ip_total = 36U + inner_len;
	uint32_t udp_len = 16U + inner_len;
	uint32_t sport = (t->flags & TUN3_T_FIXED_SPORT) ?
			 t->vxlan_sport_host :
			 (0xC000U | (t->vxlan_vni & 0x3FFFU));
	uint32_t sum = t->outer_ip_csum_base + ip_total + ip_id;
	sum = (sum & 0xFFFFU) + (sum >> 16);
	uint32_t csum = (~(sum + (sum >> 16))) & 0xFFFFU;
	uint32_t o = write_outer_l2(out, t, ip_total);

	out[o] = 0x45U;
	out[o + 1U] = 0x00U;
	put_be16(out + o + 2U, (uint16_t)ip_total);
	put_be16(out + o + 4U, (uint16_t)ip_id);
	put_be16(out + o + 6U, 0x4000U);
	out[o + 8U] = 64U;
	out[o + 9U] = 17U;
	put_be16(out + o + 10U, (uint16_t)csum);
	put_be32(out + o + 12U, bswap32(t->outer_src_be));
	put_be32(out + o + 16U, bswap32(t->outer_dst_be));
	put_be16(out + o + 20U, (uint16_t)sport);
	out[o + 22U] = (uint8_t)(t->vxlan_dport_be & 0xFFU);
	out[o + 23U] = (uint8_t)(t->vxlan_dport_be >> 8);
	put_be16(out + o + 24U, (uint16_t)udp_len);
	put_be16(out + o + 26U, 0U);
	put_be32(out + o + 28U, 0x08000000U);
	put_be32(out + o + 32U, (t->vxlan_vni & 0x00FFFFFFU) << 8);
}

/* Generic in-place outer header writer for GRETAP, GRE L3, IPIP (supports VLAN/PPPoE) */
static inline void write_gre_ipip_hdr(volatile uint8_t *out,
				      const struct local_tunnel *t,
				      uint32_t ip_total, uint8_t ip_proto,
				      uint32_t ip_id_raw, uint16_t gre_etype)
{
	uint32_t ip_id = ip_id_raw & 0xFFFFU;
	uint32_t sum = t->outer_ip_csum_base + ip_total + ip_id;
	sum = (sum & 0xFFFFU) + (sum >> 16);
	uint32_t csum = (~(sum + (sum >> 16))) & 0xFFFFU;
	uint32_t o = write_outer_l2(out, t, ip_total);

	/* 20B Outer IPv4 */
	out[o] = 0x45U;
	out[o + 1U] = 0x00U;
	put_be16(out + o + 2U, (uint16_t)ip_total);
	put_be16(out + o + 4U, (uint16_t)ip_id);
	put_be16(out + o + 6U, 0x4000U);
	out[o + 8U] = 64U;
	out[o + 9U] = ip_proto;
	put_be16(out + o + 10U, (uint16_t)csum);
	put_be32(out + o + 12U, bswap32(t->outer_src_be));
	put_be32(out + o + 16U, bswap32(t->outer_dst_be));

	if (gre_etype) {
		if (t->flags & TUN3_T_HAS_GRE_KEY) {
			put_be16(out + o + 20U, 0x2000U);
			put_be16(out + o + 22U, gre_etype);
			put_be32(out + o + 24U, t->vxlan_vni);
		} else {
			put_be16(out + o + 20U, 0U);
			put_be16(out + o + 22U, gre_etype);
		}
	}
}

static void reload_tables(struct local_tables *lt, volatile struct tun3_shm *shm)
{
	uint32_t seq1, seq2;

	do {
		seq1 = shm->cfg_seq;
		if (seq1 & 1U)
			continue;
		io_fence();

		lt->ctrl_flags = shm->ctrl_flags;
		uint32_t tc = shm->tunnel_count;
		if (tc > TUN3_MAX_TUNNELS) tc = TUN3_MAX_TUNNELS;
		lt->tunnel_count = tc;

		uint32_t rc = shm->encap_route_count;
		if (rc > TUN3_MAX_ENCAP_ROUTES) rc = TUN3_MAX_ENCAP_ROUTES;
		lt->encap_route_count = rc;

		uint32_t dc = shm->decap_host_count;
		if (dc > TUN3_MAX_DECAP_HOSTS) dc = TUN3_MAX_DECAP_HOSTS;
		lt->decap_host_count = dc;

		for (uint32_t i = 0; i < tc; i++) {
			volatile struct tun3_tunnel *st = &shm->tunnels[i];
			struct local_tunnel *dt = &lt->tunnels[i];
			uint8_t eth[14];
			uint32_t dport_h = st->vxlan_dport_host & 0xFFFFU;
			uint32_t vni = st->vxlan_vni;

			dt->flags = st->flags;
			dt->proto = st->proto;
			dt->vxlan_vni = vni;
			dt->outer_remote_ip = st->outer_dst_ip;
			dt->outer_tx_msg0 = st->outer_tx_msg0;
			dt->outer_tx_msg1 = st->outer_tx_msg1;
			dt->outer_ip_csum_base = st->outer_ip_csum_base;
			dt->vxlan_dport_be = st->vxlan_dport_be;
			dt->pppoe_sid = st->pppoe_sid;
			dt->outer_vlan_id = st->outer_vlan_id;
			dt->outer_vlan_proto = st->outer_vlan_proto;
			dt->vxlan_sport_host = st->vxlan_sport_host;
			dt->max_inner_len = st->max_inner_len;
			dt->outer_src_be = bswap32(st->outer_src_ip);
			dt->outer_dst_be = bswap32(st->outer_dst_ip);
			dt->outer_dport_hi = ((dport_h & 0xFFU) << 24) | ((dport_h & 0xFF00U) << 8);
			dt->outer_vni_be = bswap32((vni & 0x00FFFFFFU) << 8);

			for (uint32_t k = 0; k < 14U; k++)
				eth[k] = st->outer_eth[k];
			dt->outer_eth_h0 = (uint16_t)eth[0] | ((uint16_t)eth[1] << 8);
			dt->outer_eth_w0 = (uint32_t)eth[2] | ((uint32_t)eth[3] << 8) |
					   ((uint32_t)eth[4] << 16) | ((uint32_t)eth[5] << 24);
			dt->outer_eth_w1 = (uint32_t)eth[6] | ((uint32_t)eth[7] << 8) |
					   ((uint32_t)eth[8] << 16) | ((uint32_t)eth[9] << 24);
			dt->outer_eth_w2 = (uint32_t)eth[10] | ((uint32_t)eth[11] << 8) |
					   ((uint32_t)eth[12] << 16) | ((uint32_t)eth[13] << 24);
			{
				uint32_t vp = st->outer_vlan_proto ? st->outer_vlan_proto : 0x8100U;
				uint32_t vid = st->outer_vlan_id & 0x0FFFU;
				uint32_t sid = st->pppoe_sid;
				dt->outer_l2_w2 = (uint32_t)eth[10] | ((uint32_t)eth[11] << 8) |
						  ((vp & 0xFF00U) << 8) | ((vp & 0x00FFU) << 24);
				dt->outer_l2_w3 = ((vid >> 8) & 0xFFU) | ((vid & 0xFFU) << 8) |
						  0x64880000U;
				dt->outer_l2_w4 = 0x00000011U | ((sid & 0xFF00U) << 8) |
						  ((sid & 0x00FFU) << 24);
				dt->outer_l2_len_pre = (uint16_t)outer_l2_len(dt);
				dt->outer_sport_be = (uint16_t)(((st->vxlan_sport_host >> 8) & 0xFFU) |
								((st->vxlan_sport_host & 0xFFU) << 8));
			}
		}

		for (uint32_t i = 0; i < rc; i++) {
			lt->encap_routes[i].flags = shm->encap_routes[i].flags;
			lt->encap_routes[i].dst_net = shm->encap_routes[i].dst_net;
			lt->encap_routes[i].dst_mask = shm->encap_routes[i].dst_mask;
			lt->encap_routes[i].tunnel_idx = shm->encap_routes[i].tunnel_idx;
			for (uint32_t k = 0; k < 14U; k++)
				lt->encap_routes[i].inner_eth[k] = shm->encap_routes[i].inner_eth[k];
		}

		for (uint32_t i = 0; i < dc; i++) {
			uint8_t dh_eth[14];
			lt->decap_hosts[i].flags = shm->decap_hosts[i].flags;
			lt->decap_hosts[i].dst_net = shm->decap_hosts[i].dst_net;
			lt->decap_hosts[i].dst_mask = shm->decap_hosts[i].dst_mask;
			lt->decap_hosts[i].tx_msg0 = shm->decap_hosts[i].tx_msg0;
			lt->decap_hosts[i].tx_msg1 = shm->decap_hosts[i].tx_msg1;
			for (uint32_t k = 0; k < 14U; k++) {
				dh_eth[k] = shm->decap_hosts[i].eth_hdr[k];
				lt->decap_hosts[i].eth_hdr[k] = dh_eth[k];
			}
			lt->decap_hosts[i].eth_h0 = (uint16_t)dh_eth[0] | ((uint16_t)dh_eth[1] << 8);
			lt->decap_hosts[i].eth_w0 = (uint32_t)dh_eth[2] | ((uint32_t)dh_eth[3] << 8) |
						    ((uint32_t)dh_eth[4] << 16) | ((uint32_t)dh_eth[5] << 24);
			lt->decap_hosts[i].eth_w1 = (uint32_t)dh_eth[6] | ((uint32_t)dh_eth[7] << 8) |
						    ((uint32_t)dh_eth[8] << 16) | ((uint32_t)dh_eth[9] << 24);
			lt->decap_hosts[i].eth_h5 = (uint16_t)dh_eth[10] | ((uint16_t)dh_eth[11] << 8);
		}

		io_fence();
		seq2 = shm->cfg_seq;
	} while (seq1 != seq2);

	shm->applied_cfg_seq = seq1;
}

static inline const struct local_decap_host *
lookup_decap_host(const struct local_tables *lt, uint32_t dst_ip)
{
	uint32_t dc = lt->decap_host_count;
	for (uint32_t i = 0; i < dc; i++) {
		const struct local_decap_host *dh = &lt->decap_hosts[i];
		if ((dh->flags & TUN3_DH_VALID) &&
		    (dst_ip & dh->dst_mask) == dh->dst_net)
			return dh;
	}
	return 0;
}

__attribute__((section(".text.entry")))
uint32_t _start(uint32_t hart_id, uint32_t arg_addr,
		volatile struct airoha_npu_aux_slot *slot)
{
	uint32_t shm_addr = arg_addr ? arg_addr : TUN3_SHM_NPU;
	volatile struct tun3_shm *shm = (volatile struct tun3_shm *)shm_addr;
	struct local_tables lt;
	uint32_t local_tx_pool[TUN3_RING_NDESC];

	uint32_t rx_base_phys = rd32(QDMA0_RX17_BASE);
	uint32_t rx_ndesc = rd32(QDMA0_RX17_SIZE) & 0xFFFFU;
	uint32_t tx_base_phys = rd32(QDMA1_TX31_BASE);
	volatile struct qdma_desc *rx_ring = (volatile struct qdma_desc *)npu_uncached(rx_base_phys);
	volatile struct qdma_desc *tx_ring = (volatile struct qdma_desc *)npu_uncached(tx_base_phys);

	int own_mode = (rx_base_phys == TUN3_RX17_DESC_PHYS &&
			tx_base_phys == TUN3_TX31_DESC_PHYS &&
			rx_ndesc == TUN3_RING_NDESC);
	uint32_t rx_mask = rx_ndesc - 1U;
	uint32_t tx_mask = TUN3_RING_MASK;
	uint32_t rx_head = rd32(QDMA0_RX17_CPU) & rx_mask;
	uint32_t rx_tail = (rx_head + 1U) & rx_mask;
	uint32_t q1_base_phys = rd32(QDMA1_RX17_BASE);
	uint32_t q1_ndesc = rd32(QDMA1_RX17_SIZE) & 0xFFFFU;
	int has_q1 = (q1_base_phys == TUN3_Q1_RX17_DESC_PHYS &&
		      q1_ndesc == TUN3_Q1_RX17_NDESC);
	volatile struct qdma_desc *rx1_ring =
		(volatile struct qdma_desc *)npu_uncached(TUN3_Q1_RX17_DESC_PHYS);
	uint32_t rx1_mask = TUN3_Q1_RX17_MASK;
	uint32_t rx1_head = has_q1 ? (rd32(QDMA1_RX17_CPU) & rx1_mask) : 0U;
	uint32_t rx1_tail = (rx1_head + 1U) & rx1_mask;
	uint32_t next_q = 0U;
	uint32_t tx_idx = rd32(QDMA1_TX31_CPU) & tx_mask;

	shm->magic = TUN3_SHM_MAGIC;
	shm->abi_ver = TUN3_SHM_ABI_VER;
	shm->hart_id = hart_id;
	shm->state = 1U;
	shm->heartbeat = 0U;
	shm->rx_pkts = 0U;
	shm->tx_ok = 0U;
	shm->tx_err = 0U;
	shm->decap_vxlan = 0U;
	shm->decap_gretap = 0U;
	shm->decap_gre = 0U;
	shm->decap_ipip = 0U;
	shm->encap_ok = 0U;
	shm->cdm_fallback = 0U;
	shm->drops_unknown = 0U;
	shm->rx_bytes_lo = 0U;
	shm->rx_bytes_hi = 0U;
	shm->tx_bytes_lo = 0U;
	shm->tx_bytes_hi = 0U;
	shm->busy_cycles_lo = 0U;
	shm->busy_cycles_hi = 0U;
	shm->max_burst = 0U;

	if (!own_mode) {
		shm->state = 0xDEAD0002U;
		return 0xDEAD0002U;
	}

	/* Ensure 1024B SG split is disabled on all owned RX17 rings */
	wr32(QDMA0_RX17_SG_CFG, 0U);
	if (has_q1)
		wr32(QDMA1_RX17_SG_CFG, 0U);

	/* Load/init L1-cached zero-copy spare buffer table; validate bounds,
	 * alignment, slot uniqueness, AND disjointness against every active
	 * descriptor in QDMA0 RX17 and QDMA1 RX17 so two descriptors can never
	 * alias the same 2 KiB buffer across Core 6 stop/start cycles. */
	{
		uint32_t seen[24];
		int pool_ok = (shm->pool_magic == TUN3_POOL_MAGIC);
		for (uint32_t i = 0; i < 24U; i++)
			seen[i] = 0U;
		for (uint32_t i = 0; i < rx_ndesc; i++) {
			if (i == rx_head)
				continue;
			int si = buf_slot_idx(rx_ring[i].addr & ~(TUN3_BUF_STRIDE - 1U));
			if (si >= 0)
				seen[(uint32_t)si >> 5] |= 1U << ((uint32_t)si & 31U);
		}
		if (has_q1) {
			for (uint32_t i = 0; i < TUN3_Q1_RX17_NDESC; i++) {
				if (i == rx1_head)
					continue;
				int si = buf_slot_idx(rx1_ring[i].addr & ~(TUN3_BUF_STRIDE - 1U));
				if (si >= 0)
					seen[(uint32_t)si >> 5] |= 1U << ((uint32_t)si & 31U);
			}
		}
		for (uint32_t i = 0; pool_ok && i < TUN3_RING_NDESC; i++) {
			uint32_t p = shm->tx_pool[i];
			int si = buf_slot_idx(p);
			if (si < 0) {
				pool_ok = 0;
			} else {
				uint32_t word = (uint32_t)si >> 5;
				uint32_t bit = 1U << ((uint32_t)si & 31U);
				if (seen[word] & bit) {
					pool_ok = 0;
				} else {
					seen[word] |= bit;
					local_tx_pool[i] = p;
				}
			}
		}
		if (!pool_ok) {
			uint32_t filled = 0U;
			for (uint32_t i = 0; i < 24U; i++)
				seen[i] = 0U;
			for (uint32_t i = 0; i < rx_ndesc; i++) {
				if (i == rx_head)
					continue;
				int si = buf_slot_idx(rx_ring[i].addr & ~(TUN3_BUF_STRIDE - 1U));
				if (si >= 0)
					seen[(uint32_t)si >> 5] |= 1U << ((uint32_t)si & 31U);
			}
			if (has_q1) {
				for (uint32_t i = 0; i < TUN3_Q1_RX17_NDESC; i++) {
					if (i == rx1_head)
						continue;
					int si = buf_slot_idx(rx1_ring[i].addr & ~(TUN3_BUF_STRIDE - 1U));
					if (si >= 0)
						seen[(uint32_t)si >> 5] |= 1U << ((uint32_t)si & 31U);
				}
			}
			/* Prefer SPARE, then RX17, then Q1 — strictly disjoint from active rings */
			for (uint32_t i = 0; i < TUN3_RING_NDESC && filled < TUN3_RING_NDESC; i++) {
				uint32_t p = TUN3_SPARE_BUF_PHYS + i * TUN3_BUF_STRIDE;
				int si = buf_slot_idx(p);
				uint32_t word = (uint32_t)si >> 5;
				uint32_t bit = 1U << ((uint32_t)si & 31U);
				if (!(seen[word] & bit)) {
					seen[word] |= bit;
					local_tx_pool[filled] = p;
					shm->tx_pool[filled] = p;
					filled++;
				}
			}
			for (uint32_t i = 0; i < TUN3_RING_NDESC && filled < TUN3_RING_NDESC; i++) {
				uint32_t p = TUN3_RX17_BUF_PHYS + i * TUN3_BUF_STRIDE;
				int si = buf_slot_idx(p);
				uint32_t word = (uint32_t)si >> 5;
				uint32_t bit = 1U << ((uint32_t)si & 31U);
				if (!(seen[word] & bit)) {
					seen[word] |= bit;
					local_tx_pool[filled] = p;
					shm->tx_pool[filled] = p;
					filled++;
				}
			}
			for (uint32_t i = 0; i < TUN3_Q1_RX17_NDESC && filled < TUN3_RING_NDESC; i++) {
				uint32_t p = TUN3_Q1_RX17_BUF_PHYS + i * TUN3_BUF_STRIDE;
				int si = buf_slot_idx(p);
				uint32_t word = (uint32_t)si >> 5;
				uint32_t bit = 1U << ((uint32_t)si & 31U);
				if (!(seen[word] & bit)) {
					seen[word] |= bit;
					local_tx_pool[filled] = p;
					shm->tx_pool[filled] = p;
					filled++;
				}
			}
			if (filled != TUN3_RING_NDESC) {
				shm->state = 0xDEAD0003U;
				return 0xDEAD0003U;
			}
			shm->pool_magic = TUN3_POOL_MAGIC;
			io_fence();
		}
	}

	/* Load initial kernel table snapshot */
	reload_tables(&lt, shm);

	shm->rx_ring_idx = rx_tail;
	shm->tx_ring_idx = tx_idx;
	shm->state = 2U;
	io_fence();

	uint32_t hb_local = 0U;
	uint32_t encap_id = 0x4000U;
	uint32_t max_burst_local = 0U;
	uint32_t local_cfg_seq = shm->applied_cfg_seq;

	uint32_t last_decap_dst = 0U;
	const struct local_decap_host *last_dh = 0;
	uint32_t last_encap_dst = 0U;
	const struct tun3_encap_route *last_er = 0;

	while (slot->cmd != 2U) {
		if ((++hb_local & 0x3FFU) == 0U)
			shm->heartbeat = hb_local;

		/* Check zero-downtime live table update from kernel */
		uint32_t cur_seq = shm->cfg_seq;
		if ((cur_seq & 1U) == 0U && cur_seq != local_cfg_seq) {
			reload_tables(&lt, shm);
			local_cfg_seq = cur_seq;
			last_dh = 0;
			last_er = 0;
		}

		int d0 = !!(rx_ring[rx_tail].ctrl & QDMA_DESC_DONE);
		int d1 = has_q1 && !!(rx1_ring[rx1_tail].ctrl & QDMA_DESC_DONE);
		if (!d0 && !d1)
			continue;

		int cur_q = (d0 && d1) ? (int)next_q : (d1 ? 1 : 0);
		next_q = (uint32_t)(cur_q ^ 1);
		volatile struct qdma_desc *cur_ring = cur_q ? rx1_ring : rx_ring;
		uint32_t cur_mask = cur_q ? rx1_mask : rx_mask;
		uint32_t cur_head = cur_q ? rx1_head : rx_head;
		uint32_t cur_tail = cur_q ? rx1_tail : rx_tail;
		uint32_t cur_cpu_reg = cur_q ? QDMA1_RX17_CPU : QDMA0_RX17_CPU;
		uint32_t ctrl = cur_ring[cur_tail].ctrl;

		uint32_t c_start = read_mcycle();
		uint32_t burst = 0U;
		uint32_t b_tx = 0U, b_dec_vx = 0U, b_dec_gt = 0U, b_dec_gre = 0U, b_dec_ip = 0U;
		uint32_t b_enc = 0U, b_cdm = 0U, b_drop = 0U, b_rxb = 0U, b_txb = 0U;
		uint32_t b_rx_tun = 0xFFU, b_rx_tp = 0U, b_rx_tb = 0U;
		uint32_t b_tx_tun = 0xFFU, b_tx_tp = 0U, b_tx_tb = 0U;
		int do_fallback = (lt.ctrl_flags & TUN3_F_CDM_FALLBACK) ? 1 : 0;

		uint32_t burst_cap = 32U;

		while (burst < burst_cap) {
			volatile struct qdma_desc *rd = &cur_ring[cur_tail];
			if (burst != 0U) {
				ctrl = rd->ctrl;
				if (!(ctrl & QDMA_DESC_DONE))
					break;
			}

			uint32_t len = ctrl & 0xFFFFU;
			uint32_t pkt_phys = rd->addr;
			uint32_t rx_slot_base = pkt_phys & ~(TUN3_BUF_STRIDE - 1U);
			uint32_t refill_base = rx_slot_base;
			uint32_t tx_phys = 0U, tx_len = 0U, tx_msg0 = 0U, tx_msg1 = 0U;
			int matched = 0;

			if (!is_valid_buf_base(rx_slot_base)) {
				shm->tx_err++;
				goto skip_desc;
			}

			b_rxb += len;

			if (len >= 34U) {
				volatile uint32_t *pw = (volatile uint32_t *)npu_uncached(pkt_phys);
				volatile uint8_t *pkt = (volatile uint8_t *)pw;
				uint32_t w3 = pw[3]; /* [12..13]=etype, [14]=ver_ihl */
				uint32_t l3_off = 0U;
				uint16_t rx_pppoe_sid = 0U;
				int has_rx_pppoe = 0;
				int checked_vlan_pppoe_vx = 0;

				/* Fast path: VLAN + PPPoE + IPv4 + UDP + VXLAN (l3_off=26, strip=62).
				 * Uses strictly 4-byte aligned reads/writes (~3x fewer DRAM ops). */
				if (len >= 96U &&
				    ((w3 & 0xFFFFU) == 0x0081U || (w3 & 0xFFFFU) == 0xA888U)) {
					uint32_t w4 = pw[4];
					uint32_t w6 = pw[6];
					if (w4 == 0x00116488U && (w6 & 0x00FFFFFFU) == 0x00452100U) {
						uint32_t w5 = pw[5];
						uint32_t w8 = pw[8];
						rx_pppoe_sid = (uint16_t)(((w5 & 0xFFU) << 8) | ((w5 >> 8) & 0xFFU));
						has_rx_pppoe = 1;
						l3_off = 26U;
						if ((w8 >> 24) == 17U) {
							uint32_t w13 = pw[13];
							if ((w13 >> 16) & 0x08U) {
								uint32_t w12 = pw[12];
								uint32_t w14 = pw[14];
								uint32_t w15 = pw[15];
								uint16_t dport_be = (uint16_t)(w12 & 0xFFFFU);
								uint32_t vni = (((w14 >> 16) & 0xFFU) << 16) |
									       (((w14 >> 24) & 0xFFU) << 8) |
									       (w15 & 0xFFU);
								uint32_t tc = lt.tunnel_count;
								uint32_t outer_src = 0U;
								int outer_src_loaded = 0;

								checked_vlan_pppoe_vx = 1;
								for (uint32_t i = 0; i < tc; i++) {
									const struct local_tunnel *t = &lt.tunnels[i];
									if (!(t->flags & TUN3_T_DECAP_EN) ||
									    t->proto != TUN3_PROTO_VXLAN ||
									    t->vxlan_dport_be != dport_be ||
									    t->vxlan_vni != vni)
										continue;
									if ((t->flags & TUN3_T_OUTER_PPPOE) &&
									    rx_pppoe_sid != t->pppoe_sid)
										continue;
									if (t->flags & TUN3_T_MATCH_REMOTE_IP) {
										if (!outer_src_loaded) {
											uint32_t w9 = pw[9];
											uint32_t w10 = pw[10];
											outer_src = (((w9 >> 16) & 0xFFU) << 24) |
												    (((w9 >> 24) & 0xFFU) << 16) |
												    ((w10 & 0xFFU) << 8) |
												    ((w10 >> 8) & 0xFFU);
											outer_src_loaded = 1;
										}
										if (outer_src != t->outer_remote_ip)
											continue;
									}
									/* Inner Eth @ offset 62 (w15 hi16), IPv4 @ offset 76 (pw[19]) */
									uint32_t w18 = pw[18];
									uint32_t w19 = pw[19];
									uint32_t w20 = pw[20];
									if (!((w15 >> 16) & 1U) &&
									    (w18 >> 16) == 0x0008U &&
									    (w19 & 0xFFU) == 0x45U &&
									    ((w20 >> 16) & 0xFF3FU) == 0U) {
										uint32_t w23 = pw[23];
										uint32_t in_dst = bswap32(w23);
										const struct local_decap_host *dh =
											(last_dh && in_dst == last_decap_dst) ?
											last_dh :
											lookup_decap_host(&lt, in_dst);
										if (dh) {
											last_decap_dst = in_dst;
											last_dh = dh;
											if ((dh->flags & TUN3_DH_DEC_TTL) &&
											    !dec_ipv4_ttl_w(&pw[21]))
												break;
											if (dh->flags & TUN3_DH_REWRITE_L2) {
												pw[15] = (w15 & 0x0000FFFFU) | ((uint32_t)dh->eth_h0 << 16);
												pw[16] = dh->eth_w0;
												pw[17] = dh->eth_w1;
												pw[18] = (w18 & 0xFFFF0000U) | dh->eth_h5;
											}
											tx_phys = pkt_phys + 62U;
											tx_len = len - 62U;
											tx_msg0 = dh->tx_msg0;
											tx_msg1 = dh->tx_msg1;
											b_dec_vx++;
											if (b_rx_tun != i) {
												if (b_rx_tp) {
													shm->tunnels[b_rx_tun].rx_pkts += b_rx_tp;
													add64(&shm->tunnels[b_rx_tun].rx_bytes_lo,
													      &shm->tunnels[b_rx_tun].rx_bytes_hi, b_rx_tb);
												}
												b_rx_tun = i;
												b_rx_tp = 0U;
												b_rx_tb = 0U;
											}
											b_rx_tp++;
											b_rx_tb += tx_len;
											matched = 1;
										}
									}
									break;
								}
								if (matched)
									goto send_or_drop;
								l3_off = 0U;
							}
						}
					}
				}

				if (l3_off == 0U && !checked_vlan_pppoe_vx) {
					if ((w3 & 0x00FFFFFFU) == 0x00450008U) {
						l3_off = 14U;
					} else {
						uint16_t etype = get_be16(pkt + 12U);
						uint32_t off = 14U;

						if ((etype == 0x8100U || etype == 0x88A8U) && len >= off + 4U) {
							etype = get_be16(pkt + off + 2U);
							off += 4U;
						}
						if (etype == 0x8864U && len >= off + 8U &&
						    pkt[off] == 0x11U && pkt[off + 1U] == 0x00U &&
						    get_be16(pkt + off + 6U) == 0x0021U) {
							rx_pppoe_sid = get_be16(pkt + off + 2U);
							has_rx_pppoe = 1;
							off += 8U;
							etype = 0x0800U;
						}
						if (etype == 0x0800U && len >= off + 20U && pkt[off] == 0x45U)
							l3_off = off;
					}
				}

				if (l3_off) {
					uint8_t ip_proto = (l3_off == 14U) ?
							   (uint8_t)(pw[5] >> 24) :
							   pkt[l3_off + 9U];
					uint32_t tc = lt.tunnel_count;
					uint32_t l4_off = l3_off + 20U;

					/* 1. Try DECAP match across configured tunnels */
					if (ip_proto == 17U && len >= l4_off + 30U &&
					    (pkt[l4_off + 8U] & 0x08U)) {
						uint16_t dport_h = get_be16(pkt + l4_off + 2U);
						uint16_t dport_be = (uint16_t)((dport_h >> 8) | (dport_h << 8));
						uint32_t vni = get_be32(pkt + l4_off + 12U) >> 8;
						uint32_t outer_src = get_be32(pkt + l3_off + 12U);
						uint32_t strip = l4_off + 16U;

						for (uint32_t i = 0; i < tc; i++) {
							const struct local_tunnel *t = &lt.tunnels[i];
							if (!(t->flags & TUN3_T_DECAP_EN) ||
							    t->proto != TUN3_PROTO_VXLAN ||
							    t->vxlan_dport_be != dport_be ||
							    t->vxlan_vni != vni)
								continue;
							if ((t->flags & TUN3_T_OUTER_PPPOE) &&
							    (!has_rx_pppoe || rx_pppoe_sid != t->pppoe_sid))
								continue;
							if ((t->flags & TUN3_T_MATCH_REMOTE_IP) &&
							    outer_src != t->outer_remote_ip)
								continue;

							/* Inspect inner L2/IPv4 for fast-path wired forward */
							volatile uint8_t *in_eth = pkt + strip;
							uint32_t in_len = len - strip;
							if (in_len >= 34U &&
							    !(in_eth[0] & 1U) &&
							    get_be16(in_eth + 12U) == 0x0800U &&
							    in_eth[14] == 0x45U &&
							    (get_be16(in_eth + 20U) & 0x3FFFU) == 0U) {
								uint32_t in_dst = get_be32(in_eth + 30U);
								const struct local_decap_host *dh = lookup_decap_host(&lt, in_dst);
								if (dh) {
									if (dh->flags & TUN3_DH_DEC_TTL) {
										if (!dec_ipv4_ttl(in_eth + 14U))
											break;
									}
									if (dh->flags & TUN3_DH_REWRITE_L2)
										copy_bytes_local(in_eth, dh->eth_hdr, 14U);
									tx_phys = pkt_phys + strip;
									tx_len = in_len;
									tx_msg0 = dh->tx_msg0;
									tx_msg1 = dh->tx_msg1;
									b_dec_vx++;
									if (b_rx_tun != i) {
										if (b_rx_tp) {
											shm->tunnels[b_rx_tun].rx_pkts += b_rx_tp;
											add64(&shm->tunnels[b_rx_tun].rx_bytes_lo,
											      &shm->tunnels[b_rx_tun].rx_bytes_hi, b_rx_tb);
										}
										b_rx_tun = i;
										b_rx_tp = 0U;
										b_rx_tb = 0U;
									}
									b_rx_tp++;
									b_rx_tb += in_len;
									matched = 1;
								}
							}
							break;
						}
					} else if (ip_proto == 47U && len >= l4_off + 4U) {
						uint16_t gflags = get_be16(pkt + l4_off);
						uint16_t gproto = get_be16(pkt + l4_off + 2U);
						uint32_t glen = 4U;
						uint32_t gkey = 0U;
						if (gflags & 0x8000U) glen += 4U;
						if ((gflags & 0x2000U) && len >= l4_off + glen + 4U) {
							gkey = get_be32(pkt + l4_off + glen);
							glen += 4U;
						}
						if (gflags & 0x1000U) glen += 4U;
						uint32_t strip = l4_off + glen;

						if (strip + 20U <= len) {
							uint32_t want_proto = (gproto == 0x6558U) ? TUN3_PROTO_GRETAP :
									      (gproto == 0x0800U) ? TUN3_PROTO_GRE : 0U;
							uint32_t src_ip = get_be32(pkt + l3_off + 12U);
							for (uint32_t i = 0; want_proto && i < tc; i++) {
								const struct local_tunnel *t = &lt.tunnels[i];
								if (!(t->flags & TUN3_T_DECAP_EN) ||
								    t->proto != want_proto)
									continue;
								if ((t->flags & TUN3_T_OUTER_PPPOE) &&
								    (!has_rx_pppoe || rx_pppoe_sid != t->pppoe_sid))
									continue;
								if ((t->flags & TUN3_T_MATCH_REMOTE_IP) &&
								    src_ip != t->outer_remote_ip)
									continue;
								if ((t->flags & TUN3_T_HAS_GRE_KEY) &&
								    (!(gflags & 0x2000U) || gkey != t->vxlan_vni))
									continue;

								uint32_t in_len = len - strip;
								if (want_proto == TUN3_PROTO_GRETAP && in_len >= 34U) {
									volatile uint8_t *in_eth = pkt + strip;
									if (!(in_eth[0] & 1U) &&
									    get_be16(in_eth + 12U) == 0x0800U &&
									    in_eth[14] == 0x45U) {
										const struct local_decap_host *dh = lookup_decap_host(&lt, get_be32(in_eth + 30U));
										if (dh) {
											if ((dh->flags & TUN3_DH_DEC_TTL) && !dec_ipv4_ttl(in_eth + 14U))
												break;
											if (dh->flags & TUN3_DH_REWRITE_L2)
												copy_bytes_local(in_eth, dh->eth_hdr, 14U);
											tx_phys = pkt_phys + strip;
											tx_len = in_len;
											tx_msg0 = dh->tx_msg0;
											tx_msg1 = dh->tx_msg1;
											b_dec_gt++;
											shm->tunnels[i].rx_pkts++;
											add64(&shm->tunnels[i].rx_bytes_lo,
											      &shm->tunnels[i].rx_bytes_hi, in_len);
											matched = 1;
										}
									}
								} else if (want_proto == TUN3_PROTO_GRE && in_len >= 20U) {
									volatile uint8_t *in_ip = pkt + strip;
									if (in_ip[0] == 0x45U && (get_be16(in_ip + 6U) & 0x3FFFU) == 0U) {
										const struct local_decap_host *dh = lookup_decap_host(&lt, get_be32(in_ip + 16U));
										if (dh) {
											if ((dh->flags & TUN3_DH_DEC_TTL) && !dec_ipv4_ttl(in_ip))
												break;
											copy_bytes_local(in_ip - 14U, dh->eth_hdr, 14U);
											tx_phys = pkt_phys + strip - 14U;
											tx_len = in_len + 14U;
											if (tx_len < 60U) tx_len = 60U;
											tx_msg0 = dh->tx_msg0;
											tx_msg1 = dh->tx_msg1;
											b_dec_gre++;
											shm->tunnels[i].rx_pkts++;
											add64(&shm->tunnels[i].rx_bytes_lo,
											      &shm->tunnels[i].rx_bytes_hi, in_len);
											matched = 1;
										}
									}
								}
								break;
							}
						}
					} else if (ip_proto == 4U && len >= l4_off + 20U) {
						uint32_t src_ip = get_be32(pkt + l3_off + 12U);
						volatile uint8_t *in_ip = pkt + l4_off;
						uint32_t in_len = len - l4_off;
						for (uint32_t i = 0; i < tc; i++) {
							const struct local_tunnel *t = &lt.tunnels[i];
							if (!(t->flags & TUN3_T_DECAP_EN) ||
							    t->proto != TUN3_PROTO_IPIP)
								continue;
							if ((t->flags & TUN3_T_OUTER_PPPOE) &&
							    (!has_rx_pppoe || rx_pppoe_sid != t->pppoe_sid))
								continue;
							if ((t->flags & TUN3_T_MATCH_REMOTE_IP) &&
							    src_ip != t->outer_remote_ip)
								continue;
							if (in_ip[0] == 0x45U && (get_be16(in_ip + 6U) & 0x3FFFU) == 0U) {
								const struct local_decap_host *dh = lookup_decap_host(&lt, get_be32(in_ip + 16U));
								if (dh) {
									if ((dh->flags & TUN3_DH_DEC_TTL) && !dec_ipv4_ttl(in_ip))
										break;
									copy_bytes_local(in_ip - 14U, dh->eth_hdr, 14U);
									tx_phys = pkt_phys + l4_off - 14U;
									tx_len = in_len + 14U;
									if (tx_len < 60U) tx_len = 60U;
									tx_msg0 = dh->tx_msg0;
									tx_msg1 = dh->tx_msg1;
									b_dec_ip++;
									shm->tunnels[i].rx_pkts++;
									add64(&shm->tunnels[i].rx_bytes_lo,
									      &shm->tunnels[i].rx_bytes_hi, in_len);
									matched = 1;
								}
							}
							break;
						}
					}

					/* 2. If not decapsulated, check ENCAP routes (only plain inner Eth+IPv4) */
					if (!matched && l3_off == 14U && len <= 1500U && lt.encap_route_count) {
						uint32_t w7 = pw[7]; /* [28..29]=src_lo16, [30..31]=dst_hi16 */
						uint32_t w8 = pw[8]; /* [32..33]=dst_lo16 */
						uint32_t dst_ip = (((w7 >> 16) & 0xFFU) << 24) |
								  (((w7 >> 24) & 0xFFU) << 16) |
								  ((w8 & 0xFFU) << 8) |
								  ((w8 >> 8) & 0xFFU);
						const struct tun3_encap_route *er = 0;
						if (last_er && dst_ip == last_encap_dst) {
							er = last_er;
						} else {
							uint32_t rc = lt.encap_route_count;
							for (uint32_t i = 0; i < rc; i++) {
								const struct tun3_encap_route *cand = &lt.encap_routes[i];
								if ((cand->flags & TUN3_ER_VALID) &&
								    (dst_ip & cand->dst_mask) == cand->dst_net) {
									er = cand;
									last_encap_dst = dst_ip;
									last_er = cand;
									break;
								}
							}
						}
						if (er && er->tunnel_idx < tc) {
							const struct local_tunnel *t = &lt.tunnels[er->tunnel_idx];
							uint32_t max_len = t->max_inner_len ? t->max_inner_len : 1500U;
							if ((t->flags & (TUN3_T_ENCAP_EN | TUN3_T_OUTER_READY)) ==
							    (TUN3_T_ENCAP_EN | TUN3_T_OUTER_READY) &&
							    len <= max_len) {
								uint32_t l2_oh = t->outer_l2_len_pre;

								if (t->proto == TUN3_PROTO_VXLAN) {
									uint32_t oh = l2_oh + 36U;
									if (oh <= TUN3_BUF_HEADROOM) {
										if (!(er->flags & TUN3_ER_DEC_TTL) || dec_ipv4_ttl_eth14(pw)) {
											if (er->flags & TUN3_ER_REWRITE_L2)
												copy_bytes_local(pkt, er->inner_eth, 14U);
											if (oh == 62U &&
											    (t->flags & (TUN3_T_OUTER_PPPOE | TUN3_T_OUTER_VLAN)) ==
											    (TUN3_T_OUTER_PPPOE | TUN3_T_OUTER_VLAN))
												write_vxlan_hdr_vlan_pppoe(pkt - 62U, t, len, encap_id++);
											else if (t->flags & (TUN3_T_OUTER_PPPOE | TUN3_T_OUTER_VLAN | TUN3_T_FIXED_SPORT))
												write_vxlan_hdr_l2(pkt - oh, t, len, encap_id++);
											else
												write_vxlan_hdr_aligned(pkt - 50U, t, len, encap_id++);
											tx_phys = pkt_phys - oh;
											tx_len = len + oh;
											matched = 1;
										}
									}
								} else if (t->proto == TUN3_PROTO_GRETAP) {
									uint32_t gh = (t->flags & TUN3_T_HAS_GRE_KEY) ? 8U : 4U;
									uint32_t oh = l2_oh + 20U + gh;
									if (oh <= TUN3_BUF_HEADROOM &&
									    (!(er->flags & TUN3_ER_DEC_TTL) || dec_ipv4_ttl_eth14(pw))) {
										if (er->flags & TUN3_ER_REWRITE_L2)
											copy_bytes_local(pkt, er->inner_eth, 14U);
										write_gre_ipip_hdr(pkt - oh, t, 20U + gh + len, 47U, encap_id++, 0x6558U);
										tx_phys = pkt_phys - oh;
										tx_len = len + oh;
										matched = 1;
									}
								} else if (t->proto == TUN3_PROTO_GRE) {
									uint32_t gh = (t->flags & TUN3_T_HAS_GRE_KEY) ? 8U : 4U;
									uint32_t oh = l2_oh + 20U + gh - 14U;
									uint32_t l3_len = len - 14U;
									if (oh <= TUN3_BUF_HEADROOM && dec_ipv4_ttl_eth14(pw)) {
										write_gre_ipip_hdr(pkt - oh, t, 20U + gh + l3_len, 47U, encap_id++, 0x0800U);
										tx_phys = pkt_phys - oh;
										tx_len = l3_len + l2_oh + 20U + gh;
										matched = 1;
									}
								} else if (t->proto == TUN3_PROTO_IPIP) {
									uint32_t oh = l2_oh + 20U - 14U;
									uint32_t l3_len = len - 14U;
									if (oh <= TUN3_BUF_HEADROOM && dec_ipv4_ttl_eth14(pw)) {
										write_gre_ipip_hdr(pkt - oh, t, 20U + l3_len, 4U, encap_id++, 0U);
										tx_phys = pkt_phys - oh;
										tx_len = l3_len + l2_oh + 20U;
										matched = 1;
									}
								}
								if (matched) {
									tx_msg0 = t->outer_tx_msg0;
									tx_msg1 = t->outer_tx_msg1;
									b_enc++;
									if (b_tx_tun != er->tunnel_idx) {
										if (b_tx_tp) {
											shm->tunnels[b_tx_tun].tx_pkts += b_tx_tp;
											add64(&shm->tunnels[b_tx_tun].tx_bytes_lo,
											      &shm->tunnels[b_tx_tun].tx_bytes_hi, b_tx_tb);
										}
										b_tx_tun = er->tunnel_idx;
										b_tx_tp = 0U;
										b_tx_tb = 0U;
									}
									b_tx_tp++;
									b_tx_tb += len;
								}
							}
						}
					}
				}
			}

send_or_drop:
			/* 3. Slow-path fallback to CDM1 (fport=0) for unmatched/local/ARP/Wi-Fi packets */
			if (!matched) {
				if (do_fallback && len >= 14U && len <= 1600U) {
					tx_phys = pkt_phys;
					tx_len = len;
					tx_msg0 = 0U;
					tx_msg1 = CDM1_TX_MSG1;
					b_cdm++;
					matched = 1;
				} else {
					b_drop++;
				}
			}

			if (matched) {
				volatile struct qdma_desc *td = &tx_ring[tx_idx];
				if (!(td->ctrl & QDMA_DESC_DONE)) {
					uint32_t wt0 = read_mcycle();
					int ok = 1;
					while (!(td->ctrl & QDMA_DESC_DONE)) {
						if ((uint32_t)(read_mcycle() - wt0) > 8800000U) {
							shm->tx_err++;
							ok = 0;
							break;
						}
					}
					if (!ok)
						goto do_refill;
				}
				uint32_t next_tx = (tx_idx + 1U) & tx_mask;
				uint32_t swap_base = local_tx_pool[tx_idx];
				if (!is_valid_buf_base(swap_base)) {
					shm->tx_err++;
					goto do_refill;
				}
				refill_base = swap_base;
				local_tx_pool[tx_idx] = rx_slot_base;

				td->addr = tx_phys;
				td->data = next_tx;
				td->msg0 = tx_msg0;
				td->msg1 = tx_msg1;
				td->msg2 = 0xFFFFU;
				td->msg3 = 0U;
				td->ctrl = tx_len & 0xFFFFU;

				tx_idx = next_tx;
				b_tx++;
				b_txb += tx_len;
			}

do_refill:
			{
				volatile struct qdma_desc *refill = &cur_ring[cur_head];
				uint32_t next_rx = (cur_head + 1U) & cur_mask;
				refill->addr = refill_base + TUN3_BUF_HEADROOM;
				refill->data = next_rx;
				refill->ctrl = TUN3_BUF_LEN;
			}

skip_desc:
			cur_head = cur_tail;
			cur_tail = (cur_tail + 1U) & cur_mask;
			burst++;
		}

		/* Single batched doorbell + single burst telemetry flush */
		w_fence();
		if (b_tx)
			*(volatile uint32_t *)QDMA1_TX31_CPU = tx_idx;
		*(volatile uint32_t *)cur_cpu_reg = cur_head;
		if (cur_q) {
			rx1_head = cur_head;
			rx1_tail = cur_tail;
		} else {
			rx_head = cur_head;
			rx_tail = cur_tail;
		}

		uint32_t c_delta = (uint32_t)(read_mcycle() - c_start);

		shm->rx_pkts += burst;
		if (b_tx) {
			shm->tx_ok += b_tx;
			shm->tx_ring_idx = tx_idx;
			add64(&shm->tx_bytes_lo, &shm->tx_bytes_hi, b_txb);
		}
		if (b_dec_vx)  shm->decap_vxlan += b_dec_vx;
		if (b_dec_gt)  shm->decap_gretap += b_dec_gt;
		if (b_dec_gre) shm->decap_gre += b_dec_gre;
		if (b_dec_ip)  shm->decap_ipip += b_dec_ip;
		if (b_enc)     shm->encap_ok += b_enc;
		if (b_cdm)     shm->cdm_fallback += b_cdm;
		if (b_rx_tp) {
			shm->tunnels[b_rx_tun].rx_pkts += b_rx_tp;
			add64(&shm->tunnels[b_rx_tun].rx_bytes_lo,
			      &shm->tunnels[b_rx_tun].rx_bytes_hi, b_rx_tb);
		}
		if (b_tx_tp) {
			shm->tunnels[b_tx_tun].tx_pkts += b_tx_tp;
			add64(&shm->tunnels[b_tx_tun].tx_bytes_lo,
			      &shm->tunnels[b_tx_tun].tx_bytes_hi, b_tx_tb);
		}
		if (b_drop)    shm->drops_unknown += b_drop;
		shm->rx_ring_idx = rx_tail;
		add64(&shm->rx_bytes_lo, &shm->rx_bytes_hi, b_rxb);
		add64(&shm->busy_cycles_lo, &shm->busy_cycles_hi, c_delta);
		if (burst > max_burst_local) {
			max_burst_local = burst;
			shm->max_burst = max_burst_local;
		}
	}

	for (uint32_t i = 0; i < TUN3_RING_NDESC; i++)
		shm->tx_pool[i] = local_tx_pool[i];

	shm->heartbeat = hb_local;
	shm->state = 3U;
	io_fence();
	return 0U;
}
