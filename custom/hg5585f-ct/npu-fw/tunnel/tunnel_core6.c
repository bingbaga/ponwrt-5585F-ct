/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AN7581 NPU Core 6 Multi-Tunnel Zero-Copy Pipelined Data-Plane Firmware (TUN3 ABI v6)
 *
 * Driven by Linux kernel control plane (airoha_npu_tunnel.c):
 *   - Up to 16 simultaneous tunnels: VXLAN (any custom UDP port + VNI),
 *     GRETAP (IP/47 0x6558), GRE L3 (IP/47 0x0800), IPIP (IP/4)
 *   - Up to 32 LPM encap routes (inner dst subnet -> tunnel_idx, in-place zero-copy encap)
 *   - Up to 32 LPM decap hosts (inner dst host/subnet -> wired fport + DSA sp_tag + MAC)
 *   - Zero-downtime live table reload via seqlock cfg_seq
 *   - Slow-path fallback to CDM1 (fport=0) for local/ARP/broadcast/Wi-Fi/unknown flows
 *   - QDMA1 TX31 routed to dedicated IRQ1 + Core 6 self-drain -> 0 ARM64 IRQs
 *   - Strictly zero .rodata / .data / .bss (D-cache safe across infinite hot-reloads)
 */

#include "tunnel_core6_abi.h"
#include "tunnel_core6_policy.h"

#define QDMA0_BASE         0x1FB54000U
#define QDMA0_RX17_BASE    (QDMA0_BASE + 0x0E20U)
#define QDMA0_RX17_SIZE    (QDMA0_BASE + 0x0E24U)
#define QDMA0_RX17_CPU     (QDMA0_BASE + 0x0E28U)
#define QDMA0_RX17_DMA     (QDMA0_BASE + 0x0E2CU)
#define QDMA0_RX17_SG_CFG  (QDMA0_BASE + 0x0E34U)

#define QDMA1_BASE         0x1FB56000U
#define QDMA1_INT_EN0_B0   (QDMA1_BASE + 0x0028U)
#define QDMA1_IRQ1_CLR     (QDMA1_BASE + 0x0064U)
#define QDMA1_IRQ1_STAT    (QDMA1_BASE + 0x0068U)
#define QDMA1_TX31_BASE    (QDMA1_BASE + 0x0DE0U)
#define QDMA1_TX31_BLK     (QDMA1_BASE + 0x0DE4U)
#define QDMA1_TX31_CPU     (QDMA1_BASE + 0x0DE8U)
#define QDMA1_TX31_DMA     (QDMA1_BASE + 0x0DECU)

#define QDMA1_IRQ1_MASKS   0x00000030U /* IRQ1_INT_MASK | IRQ1_FULL_INT_MASK */
#define QDMA_DESC_DONE     0x80000000U
#define CDM1_TX_MSG1       0x7F000000U /* fport=0 (CDM1), meter=0x7f */
#define TUN3_CONFIG_WAIT_CYCLES 88000000U /* 100 ms at the 880 MHz NPU clock */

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
	uint32_t outer_eth_w0;
	uint32_t outer_eth_w1;
	uint32_t outer_eth_w2;
};

struct local_tables {
	uint32_t ctrl_flags;
	uint32_t tunnel_count;
	uint32_t encap_route_count;
	uint32_t decap_host_count;
	uint32_t policy_rule_count;
	uint32_t policy_action_count;
	uint32_t policy_list_count;
	uint32_t policy_fallback_epoch;
	uint32_t cfg_seq;
	struct tun3_policy_rule policy_rules[TUN3_MAX_POLICIES];
	struct tun3_policy_action policy_actions[TUN3_MAX_POLICY_ACTIONS];
	struct local_tunnel     tunnels[TUN3_MAX_TUNNELS];
	struct tun3_encap_route encap_routes[TUN3_MAX_ENCAP_ROUTES];
	struct tun3_decap_host  decap_hosts[TUN3_MAX_DECAP_HOSTS];
};

static inline uint32_t npu_uncached(uint32_t phys)
{
	return 0x40000000U | (phys & 0x3FFFFFFFU);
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

static void copy_policy_rule(struct tun3_policy_rule *dst,
			     const volatile struct tun3_policy_rule *src)
{
	volatile uint32_t *from = (volatile uint32_t *)src;
	uint32_t *to = (uint32_t *)dst;

	for (uint32_t word = 0;
	     word < sizeof(*dst) / sizeof(uint32_t); word++)
		to[word] = from[word];
}

static void copy_policy_words(void *dst, const volatile void *src, uint32_t size)
{
	volatile uint32_t *from = (volatile uint32_t *)src;
	uint32_t *to = (uint32_t *)dst;
	uint32_t words = size / sizeof(uint32_t);

	for (uint32_t word = 0; word < words; word++)
		to[word] = from[word];
}

static inline void drain_qdma1_irq1(void)
{
	uint32_t st = rd32(QDMA1_IRQ1_STAT);
	uint32_t cnt = (st >> 16) & 0xFFFU;
	if (cnt) {
		if (cnt > 127U)
			cnt = 127U;
		*(volatile uint32_t *)QDMA1_IRQ1_CLR = cnt;
	}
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
	if (csum >= 0xFFFFU)
		csum = (csum & 0xFFFFU) + 1U;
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

/* Generic in-place outer header writer for GRETAP (-38), GRE L3 (-24), IPIP (-20) */
static inline void write_gre_ipip_hdr(volatile uint8_t *out,
				      const struct local_tunnel *t,
				      uint32_t ip_total, uint8_t ip_proto,
				      uint32_t ip_id_raw, uint16_t gre_etype)
{
	uint32_t ip_id = ip_id_raw & 0xFFFFU;
	uint32_t sum = t->outer_ip_csum_base + ip_total + ip_id;
	sum = (sum & 0xFFFFU) + (sum >> 16);
	uint32_t csum = (~(sum + (sum >> 16))) & 0xFFFFU;

	/* 14B Outer Eth */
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
	out[12] = 0x08U;
	out[13] = 0x00U;

	/* 20B Outer IPv4 */
	out[14] = 0x45U;
	out[15] = 0x00U;
	put_be16(out + 16U, (uint16_t)ip_total);
	put_be16(out + 18U, (uint16_t)ip_id);
	put_be16(out + 20U, 0x4000U);
	out[22] = 64U;
	out[23] = ip_proto;
	put_be16(out + 24U, (uint16_t)csum);
	put_be32(out + 26U, bswap32(t->outer_src_be));
	put_be32(out + 30U, bswap32(t->outer_dst_be));

	if (gre_etype) {
		if (t->flags & TUN3_T_HAS_GRE_KEY) {
			put_be16(out + 34U, 0x2000U);
			put_be16(out + 36U, gre_etype);
			put_be32(out + 38U, t->vxlan_vni);
		} else {
			put_be16(out + 34U, 0U);
			put_be16(out + 36U, gre_etype);
		}
	}
}

static void reload_tables(struct local_tables *lt, volatile struct tun3_shm *shm)
{
	uint32_t seq1, seq2;
	uint32_t started = read_mcycle();

	do {
		if ((uint32_t)(read_mcycle() - started) > TUN3_CONFIG_WAIT_CYCLES) {
			lt->policy_rule_count = 0;
			return;
		}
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

		uint32_t pc = shm->policy_rule_count;
		if (pc > TUN3_MAX_POLICIES) pc = TUN3_MAX_POLICIES;
		lt->policy_rule_count = pc;
		uint32_t ac = shm->policy_action_count;
		if (ac > TUN3_MAX_POLICY_ACTIONS) ac = TUN3_MAX_POLICY_ACTIONS;
		lt->policy_action_count = ac;
		uint32_t lc = shm->policy_list_count;
		if (lc > TUN3_MAX_POLICY_LISTS) lc = TUN3_MAX_POLICY_LISTS;
		lt->policy_list_count = lc;
		lt->policy_fallback_epoch = shm->policy_epoch;
		for (uint32_t i = 0; i < pc; i++)
			copy_policy_rule(&lt->policy_rules[i], &shm->policies[i]);
		for (uint32_t i = 0; i < ac; i++)
			copy_policy_words(&lt->policy_actions[i], &shm->policy_actions[i],
					  sizeof(lt->policy_actions[i]));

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
			lt->decap_hosts[i].flags = shm->decap_hosts[i].flags;
			lt->decap_hosts[i].dst_net = shm->decap_hosts[i].dst_net;
			lt->decap_hosts[i].dst_mask = shm->decap_hosts[i].dst_mask;
			lt->decap_hosts[i].tx_msg0 = shm->decap_hosts[i].tx_msg0;
			lt->decap_hosts[i].tx_msg1 = shm->decap_hosts[i].tx_msg1;
			for (uint32_t k = 0; k < 14U; k++)
				lt->decap_hosts[i].eth_hdr[k] = shm->decap_hosts[i].eth_hdr[k];
		}

		io_fence();
		seq2 = shm->cfg_seq;
	} while (seq1 != seq2);

	lt->cfg_seq = seq1;
	shm->applied_cfg_seq = seq1;
}

static inline const struct tun3_decap_host *
lookup_decap_host(const struct local_tables *lt, uint32_t dst_ip)
{
	uint32_t dc = lt->decap_host_count;
	for (uint32_t i = 0; i < dc; i++) {
		const struct tun3_decap_host *dh = &lt->decap_hosts[i];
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
	struct tun3_policy_flow_entry flow_cache[TUN3_POLICY_FLOW_CACHE_ENTRIES];
	uint32_t flow_age = 1U;
	uint32_t local_tx_pool[TUN3_RING_NDESC];

	for (uint32_t i = 0; i < TUN3_POLICY_FLOW_CACHE_ENTRIES; i++)
		flow_cache[i].valid = 0U;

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
	uint32_t tx_idx = rd32(QDMA1_TX31_CPU) & tx_mask;
	uint32_t orig_tx31_blk = 0U;
	uint32_t orig_qdma1_ie0 = 0U;
	int irq1_hijacked = 0;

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
	shm->flow_cache_hits = 0U;
	shm->flow_cache_misses = 0U;
	shm->flow_cache_inserts = 0U;
	shm->flow_cache_evictions = 0U;
	shm->flow_cache_stale = 0U;

	if (!own_mode) {
		shm->state = 0xDEAD0002U;
		return 0xDEAD0002U;
	}

	/* Ensure 1024B SG split is disabled */
	wr32(QDMA0_RX17_SG_CFG, 0U);

	/* Load/init L1-cached zero-copy spare buffer table */
	if (shm->pool_magic != TUN3_POOL_MAGIC) {
		for (uint32_t i = 0; i < TUN3_RING_NDESC; i++) {
			uint32_t p = TUN3_SPARE_BUF_PHYS + i * TUN3_BUF_STRIDE;
			local_tx_pool[i] = p;
			shm->tx_pool[i] = p;
		}
		shm->pool_magic = TUN3_POOL_MAGIC;
		io_fence();
	} else {
		for (uint32_t i = 0; i < TUN3_RING_NDESC; i++)
			local_tx_pool[i] = shm->tx_pool[i];
	}

	/* Load initial kernel table snapshot */
	reload_tables(&lt, shm);

	if (lt.ctrl_flags & TUN3_F_TX31_IRQ1) {
		orig_tx31_blk = rd32(QDMA1_TX31_BLK);
		orig_qdma1_ie0 = rd32(QDMA1_INT_EN0_B0);
		wr32(QDMA1_INT_EN0_B0, orig_qdma1_ie0 & ~QDMA1_IRQ1_MASKS);
		wr32(QDMA1_TX31_BLK, orig_tx31_blk | (1U << 4));
		irq1_hijacked = 1;
	}

	shm->rx_ring_idx = rx_tail;
	shm->tx_ring_idx = tx_idx;
	shm->state = 2U;
	io_fence();

	uint32_t hb_local = 0U;
	uint32_t encap_id = 0x4000U;
	uint32_t max_burst_local = 0U;
	uint32_t local_cfg_seq = shm->applied_cfg_seq;

	while (slot->cmd != 2U) {
		if ((++hb_local & 0x3FFU) == 0U) {
			shm->heartbeat = hb_local;
			if (irq1_hijacked)
				drain_qdma1_irq1();
		}

		/* Check zero-downtime live table update from kernel */
		uint32_t cur_seq = shm->cfg_seq;
		if ((cur_seq & 1U) == 0U && cur_seq != local_cfg_seq) {
			reload_tables(&lt, shm);
			local_cfg_seq = cur_seq;
		}

		volatile struct qdma_desc *rd0 = &rx_ring[rx_tail];
		uint32_t ctrl = rd0->ctrl;
		if (!(ctrl & QDMA_DESC_DONE))
			continue;

		uint32_t c_start = read_mcycle();
		uint32_t burst = 0U;
		uint32_t b_tx = 0U, b_dec_vx = 0U, b_dec_gt = 0U, b_dec_gre = 0U, b_dec_ip = 0U;
		uint32_t b_enc = 0U, b_cdm = 0U, b_drop = 0U, b_rxb = 0U, b_txb = 0U;
		uint32_t b_ppe_direct = 0U, b_ppe_unavailable = 0U;
		uint32_t b_linux_direct = 0U;
		uint32_t b_rx_tun = 0xFFU, b_rx_tp = 0U, b_rx_tb = 0U;
		uint32_t b_tx_tun = 0xFFU, b_tx_tp = 0U, b_tx_tb = 0U;
		int do_fallback = (lt.ctrl_flags & TUN3_F_CDM_FALLBACK) ? 1 : 0;

		while (burst < 32U) {
			volatile struct qdma_desc *rd = &rx_ring[rx_tail];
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
			int matched = 0, tx_is_ppe_direct = 0;

			b_rxb += len;

			if (len >= 34U) {
				volatile uint32_t *pw = (volatile uint32_t *)npu_uncached(pkt_phys);
				uint32_t w3 = pw[3]; /* [12..13]=etype, [14]=ver_ihl */
				if ((w3 & 0x00FFFFFFU) == 0x00450008U) {
					volatile uint8_t *pkt = (volatile uint8_t *)pw;
					uint8_t ip_proto = (uint8_t)(pw[5] >> 24);
					uint32_t tc = lt.tunnel_count;
					uint32_t ihl = (uint32_t)(pkt[14] & 0x0FU) * 4U;
					uint32_t total_len = get_be16(pkt + 16U);

				/*
				 * ABI v8: PPe direct handoff with exact-flow memoization.
				 * The cache is only a hint; cfg_seq and rule-prefix epochs
				 * decide whether an entry can execute.
				 */
				if (lt.policy_rule_count && !(pkt[0] & 1U) &&
				    tun3_policy_ipv4_header_valid(ihl, total_len, len) &&
				    (get_be16(pkt + 20U) & 0x3FFFU) == 0U) {
					uint32_t src_ip = get_be32(pkt + 26U);
					uint32_t dst_ip = get_be32(pkt + 30U);
					uint32_t dport = 0U;
					int dport_valid = 0;
					uint32_t ingress_port = (rd->msg1 >> 21U) & 0x1FU;
					uint32_t policy_seq = shm->cfg_seq;
					struct tun3_policy_flow_key key = {
						.src_ip = src_ip,
						.dst_ip = dst_ip,
						.ingress_port = (uint8_t)ingress_port,
						.proto = ip_proto,
					};

					if (total_len >= ihl + 4U &&
					    (ip_proto == 6U || ip_proto == 17U)) {
						dport = get_be16(pkt + 14U + ihl + 2U);
						dport_valid = 1;
					}
					key.dport = (uint16_t)dport;
					key.dport_valid = (uint8_t)dport_valid;

					if (tun3_policy_snapshot_valid(policy_seq, lt.cfg_seq)) {
						struct tun3_policy_flow_entry *flow = 0;
						int lookup = tun3_policy_flow_lookup(flow_cache, &key,
								lt.policy_rules,
								lt.policy_rule_count,
								lt.policy_fallback_epoch,
								&flow);
						int match;
						uint32_t rule_idx;
						uint32_t action_id;
						uint32_t prefix_epoch;

						if (lookup == 1) {
							flow_age++;
							if (!flow_age)
								flow_age = 1U;
							flow->lru = flow_age;
							rule_idx = flow->rule_idx;
							action_id = flow->action_id;
							shm->flow_cache_hits++;
						} else {
							if (lookup == 2)
								shm->flow_cache_stale++;
							shm->flow_cache_misses++;
							match = tun3_policy_first_match(
								lt.policy_rules,
								lt.policy_rule_count,
								shm->policy_lists,
								shm->policy_ranges,
								shm->policy_list_class_states[0],
								src_ip, dst_ip, ip_proto,
								dport, dport_valid,
								ingress_port);
							if (match >= 0) {
								rule_idx = (uint32_t)match;
								action_id = lt.policy_rules[match].action_id;
								prefix_epoch = lt.policy_rules[match].prefix_epoch;
							} else {
								rule_idx = TUN3_POLICY_FLOW_NO_RULE;
								action_id = TUN3_POLICY_ACTION_DIRECT;
								prefix_epoch = lt.policy_fallback_epoch;
							}
						}

						io_fence();
						if (policy_seq == shm->cfg_seq) {
							if (lookup != 1) {
								if (tun3_policy_flow_store(flow_cache, &key,
											   (uint8_t)action_id,
											   (uint8_t)rule_idx,
											   prefix_epoch,
											   &flow_age))
									shm->flow_cache_evictions++;
								shm->flow_cache_inserts++;
							}
							if (action_id == TUN3_POLICY_ACTION_DIRECT) {
								uint32_t direct_mode =
									TUN3_POLICY_DIRECT_AUTO_PPE;
								uint32_t effective_flags;

								if (rule_idx < lt.policy_rule_count)
									direct_mode =
										lt.policy_rules[rule_idx].direct_mode;
								effective_flags =
									tun3_policy_effective_direct_flags(
										direct_mode, lt.ctrl_flags);
								if (effective_flags & TUN3_POLICY_ACTION_PPE_LOOKUP) {
									const struct tun3_policy_action *ppe_action =
										&lt.policy_actions[0];

									if (lt.policy_action_count <= 0U ||
									    (ppe_action->flags &
									     (TUN3_POLICY_ACTION_VALID |
									      TUN3_POLICY_ACTION_PPE_LOOKUP)) !=
									    (TUN3_POLICY_ACTION_VALID |
									     TUN3_POLICY_ACTION_PPE_LOOKUP)) {
										b_ppe_unavailable++;
										b_linux_direct++;
										goto cdm_fallback;
									}
									tx_phys = pkt_phys;
									tx_len = len;
									tx_msg0 = ppe_action->tx_msg0;
									tx_msg1 = ppe_action->tx_msg1;
									tx_is_ppe_direct = 1;
									if (rule_idx < lt.policy_rule_count) {
										shm->policies[rule_idx].rx_pkts++;
										shm->policies[rule_idx].tx_pkts++;
										add64(&shm->policies[rule_idx].rx_bytes_lo,
										      &shm->policies[rule_idx].rx_bytes_hi, len);
										add64(&shm->policies[rule_idx].tx_bytes_lo,
										      &shm->policies[rule_idx].tx_bytes_hi, len);
									}
									matched = 1;
								} else {
									b_linux_direct++;
									goto cdm_fallback;
								}
							} else if (action_id >= lt.policy_action_count ||
								   rule_idx >= lt.policy_rule_count) {
								goto cdm_fallback;
							} else {
								const struct tun3_policy_rule *policy_rule =
									&lt.policy_rules[rule_idx];
								const struct tun3_policy_action *action =
									&lt.policy_actions[action_id];

								if (!(action->flags & TUN3_POLICY_ACTION_VALID))
									goto cdm_fallback;
								if ((policy_rule->flags & TUN3_POLICY_DEC_TTL) &&
								    !dec_ipv4_ttl(pkt + 14U))
									goto cdm_fallback;
								if (action->flags & TUN3_POLICY_ACTION_REWRITE_L2)
									copy_bytes_local(pkt, action->eth_hdr, 14U);
								tx_phys = pkt_phys;
								tx_len = len;
								tx_msg0 = action->tx_msg0;
								tx_msg1 = action->tx_msg1;
								shm->policies[rule_idx].rx_pkts++;
								shm->policies[rule_idx].tx_pkts++;
								add64(&shm->policies[rule_idx].rx_bytes_lo,
								      &shm->policies[rule_idx].rx_bytes_hi, len);
								add64(&shm->policies[rule_idx].tx_bytes_lo,
								      &shm->policies[rule_idx].tx_bytes_hi, len);
								matched = 1;
							}
						}
					}
				}
					/* 1. Try DECAP match across configured tunnels */
					if (!matched) {
					if (ip_proto == 17U && len >= 64U &&
					    ((pw[10] >> 16) & 0x08U)) {
						uint16_t dport_be = (uint16_t)(pw[9] & 0xFFFFU);
						uint32_t w11 = pw[11];
						uint32_t vni = (((w11 >> 16) & 0xFFU) << 16) |
							       (((w11 >> 24) & 0xFFU) << 8) |
							       (pw[12] & 0xFFU);
						for (uint32_t i = 0; i < tc; i++) {
							const struct local_tunnel *t = &lt.tunnels[i];
							if (!(t->flags & TUN3_T_DECAP_EN) ||
							    t->proto != TUN3_PROTO_VXLAN ||
							    t->vxlan_dport_be != dport_be ||
							    t->vxlan_vni != vni)
								continue;
							if ((t->flags & TUN3_T_MATCH_REMOTE_IP) &&
							    get_be32(pkt + 26U) != t->outer_remote_ip)
								continue;

							/* Inspect inner L2/IPv4 for fast-path wired forward */
							volatile uint8_t *in_eth = pkt + 50U;
							uint32_t in_len = len - 50U;
							if (in_len >= 34U &&
							    !(in_eth[0] & 1U) &&
							    get_be16(in_eth + 12U) == 0x0800U &&
							    in_eth[14] == 0x45U &&
							    (get_be16(in_eth + 20U) & 0x3FFFU) == 0U) {
								uint32_t in_dst = get_be32(in_eth + 30U);
								const struct tun3_decap_host *dh = lookup_decap_host(&lt, in_dst);
								if (dh) {
									if (dh->flags & TUN3_DH_DEC_TTL) {
										if (!dec_ipv4_ttl(in_eth + 14U))
											break;
									}
									if (dh->flags & TUN3_DH_REWRITE_L2)
										copy_bytes_local(in_eth, dh->eth_hdr, 14U);
									tx_phys = pkt_phys + 50U;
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
					} else if (ip_proto == 47U) {
						uint16_t gflags = get_be16(pkt + 34U);
						uint16_t gproto = get_be16(pkt + 36U);
						uint32_t glen = 4U;
						uint32_t gkey = 0U;
						if (gflags & 0x8000U) glen += 4U;
						if (gflags & 0x2000U) {
							gkey = get_be32(pkt + 34U + glen);
							glen += 4U;
						}
						if (gflags & 0x1000U) glen += 4U;
						uint32_t strip = 34U + glen;

						if (strip + 20U <= len) {
							uint32_t want_proto = (gproto == 0x6558U) ? TUN3_PROTO_GRETAP :
									      (gproto == 0x0800U) ? TUN3_PROTO_GRE : 0U;
							uint32_t src_ip = get_be32(pkt + 26U);
							for (uint32_t i = 0; want_proto && i < tc; i++) {
								const struct local_tunnel *t = &lt.tunnels[i];
								if (!(t->flags & TUN3_T_DECAP_EN) ||
								    t->proto != want_proto)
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
										const struct tun3_decap_host *dh = lookup_decap_host(&lt, get_be32(in_eth + 30U));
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
										const struct tun3_decap_host *dh = lookup_decap_host(&lt, get_be32(in_ip + 16U));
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
					} else if (ip_proto == 4U && len >= 54U) {
						uint32_t src_ip = get_be32(pkt + 26U);
						volatile uint8_t *in_ip = pkt + 34U;
						uint32_t in_len = len - 34U;
						for (uint32_t i = 0; i < tc; i++) {
							const struct local_tunnel *t = &lt.tunnels[i];
							if (!(t->flags & TUN3_T_DECAP_EN) ||
							    t->proto != TUN3_PROTO_IPIP)
								continue;
							if ((t->flags & TUN3_T_MATCH_REMOTE_IP) &&
							    src_ip != t->outer_remote_ip)
								continue;
							if (in_ip[0] == 0x45U && (get_be16(in_ip + 6U) & 0x3FFFU) == 0U) {
								const struct tun3_decap_host *dh = lookup_decap_host(&lt, get_be32(in_ip + 16U));
								if (dh) {
									if ((dh->flags & TUN3_DH_DEC_TTL) && !dec_ipv4_ttl(in_ip))
										break;
									copy_bytes_local(in_ip - 14U, dh->eth_hdr, 14U);
									tx_phys = pkt_phys + 20U;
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
					}

					/* 2. If not decapsulated, check ENCAP routes (LPM on inner dst IP) */
					if (!matched && len <= 1500U && lt.encap_route_count) {
						uint32_t dst_ip = get_be32(pkt + 30U);
						uint32_t rc = lt.encap_route_count;
						for (uint32_t i = 0; i < rc; i++) {
							const struct tun3_encap_route *er = &lt.encap_routes[i];
							if (!(er->flags & TUN3_ER_VALID) ||
							    (dst_ip & er->dst_mask) != er->dst_net)
								continue;
							if (er->tunnel_idx >= tc)
								break;
							const struct local_tunnel *t = &lt.tunnels[er->tunnel_idx];
							if ((t->flags & (TUN3_T_ENCAP_EN | TUN3_T_OUTER_READY)) !=
							    (TUN3_T_ENCAP_EN | TUN3_T_OUTER_READY))
								break;

							if (t->proto == TUN3_PROTO_VXLAN) {
								if ((er->flags & TUN3_ER_DEC_TTL) && !dec_ipv4_ttl(pkt + 14U))
									break;
								if (er->flags & TUN3_ER_REWRITE_L2)
									copy_bytes_local(pkt, er->inner_eth, 14U);
								write_vxlan_hdr_aligned(pkt - 50U, t, len, encap_id++);
								tx_phys = pkt_phys - 50U;
								tx_len = len + 50U;
							} else if (t->proto == TUN3_PROTO_GRETAP) {
								uint32_t gh = (t->flags & TUN3_T_HAS_GRE_KEY) ? 8U : 4U;
								uint32_t oh = 34U + gh;
								if ((er->flags & TUN3_ER_DEC_TTL) && !dec_ipv4_ttl(pkt + 14U))
									break;
								if (er->flags & TUN3_ER_REWRITE_L2)
									copy_bytes_local(pkt, er->inner_eth, 14U);
								write_gre_ipip_hdr(pkt - oh, t, 20U + gh + len, 47U, encap_id++, 0x6558U);
								tx_phys = pkt_phys - oh;
								tx_len = len + oh;
							} else if (t->proto == TUN3_PROTO_GRE) {
								uint32_t gh = (t->flags & TUN3_T_HAS_GRE_KEY) ? 8U : 4U;
								uint32_t oh = 20U + gh;
								uint32_t l3_len = len - 14U;
								if (!dec_ipv4_ttl(pkt + 14U))
									break;
								write_gre_ipip_hdr(pkt - oh, t, 20U + gh + l3_len, 47U, encap_id++, 0x0800U);
								tx_phys = pkt_phys - oh;
								tx_len = l3_len + 34U + gh;
							} else if (t->proto == TUN3_PROTO_IPIP) {
								uint32_t l3_len = len - 14U;
								if (!dec_ipv4_ttl(pkt + 14U))
									break;
								write_gre_ipip_hdr(pkt - 20U, t, 20U + l3_len, 4U, encap_id++, 0U);
								tx_phys = pkt_phys - 20U;
								tx_len = l3_len + 34U;
							} else {
								break;
							}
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
							matched = 1;
							break;
						}
					}
				}
			}

			/* 3. Slow-path fallback to CDM1 (fport=0) for unmatched/local/ARP/Wi-Fi packets */
cdm_fallback:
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
								if (tx_is_ppe_direct)
									shm->ppe_direct_tx_timeout++;
							ok = 0;
							break;
						}
					}
					if (!ok)
						goto do_refill;
				}
				uint32_t next_tx = (tx_idx + 1U) & tx_mask;
				refill_base = local_tx_pool[tx_idx];
				local_tx_pool[tx_idx] = rx_slot_base;

				td->addr = tx_phys;
				td->data = next_tx;
				td->msg0 = tx_msg0;
				td->msg1 = tx_msg1;
				td->msg2 = 0xFFFFU;
				td->msg3 = 0U;
				w_fence();
				td->ctrl = tx_len & 0xFFFFU;

				tx_idx = next_tx;
					if (tx_is_ppe_direct)
						b_ppe_direct++;
				b_tx++;
				b_txb += tx_len;
			}

do_refill:
			{
				volatile struct qdma_desc *refill = &rx_ring[rx_head];
				uint32_t next_rx = (rx_head + 1U) & rx_mask;
				refill->addr = refill_base + TUN3_BUF_HEADROOM;
				refill->data = next_rx;
				w_fence();
				refill->ctrl = TUN3_BUF_LEN;
			}

			rx_head = rx_tail;
			rx_tail = (rx_tail + 1U) & rx_mask;
			burst++;
		}

		/* Single batched doorbell + single burst telemetry flush */
		w_fence();
		if (b_tx)
			*(volatile uint32_t *)QDMA1_TX31_CPU = tx_idx;
		*(volatile uint32_t *)QDMA0_RX17_CPU = rx_head;
		if (irq1_hijacked)
			drain_qdma1_irq1();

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
			if (b_ppe_direct) shm->ppe_direct_ok += b_ppe_direct;
			if (b_ppe_unavailable)
				shm->ppe_direct_unavailable += b_ppe_unavailable;
			if (b_linux_direct)
				shm->linux_direct_fallback += b_linux_direct;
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

	if (irq1_hijacked) {
		for (uint32_t i = 0; i < 16U; i++)
			drain_qdma1_irq1();
		wr32(QDMA1_TX31_BLK, orig_tx31_blk);
		wr32(QDMA1_INT_EN0_B0, orig_qdma1_ie0);
	}
	for (uint32_t i = 0; i < TUN3_RING_NDESC; i++)
		shm->tx_pool[i] = local_tx_pool[i];

	shm->heartbeat = hb_local;
	shm->state = 3U;
	io_fence();
	return 0U;
}
