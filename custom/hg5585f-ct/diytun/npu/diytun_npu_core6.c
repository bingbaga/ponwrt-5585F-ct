/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AN7581 NPU Core 6 Generic Header/Steering Helper Prototype for diytun (DTUN ABI v1)
 *
 * Role in a mieru-style encrypted TCP tunnel:
 *   - Core 6 handles deterministic outer-header framing, FE IFC steered packet
 *     matching, L2 rewrite / IPv4 DEC_TTL, QDMA1 TX31 direct forwarding, and
 *     CDM1 fallback delivery to Linux/diytun on ARM64 Cortex-A53.
 *   - ARM64 Cortex-A53 (NEON) handles XChaCha20-Poly1305 AEAD, PBKDF2 2-min key
 *     rotation, random padding, replay protection, and TCP stream reassembly.
 *
 * Safety properties:
 *   - Strictly zero .rodata / .data / .bss (D-cache safe across hot-reloads).
 *   - Strict is_valid_buf_base() guard on every tx_pool[] entry and DMA address
 *     before loading QDMA0 RX17 or dereferencing packet buffers.
 *   - Bounded loops and seqlock cfg_seq snapshot reload.
 *
 * NOTE: Build-verified prototype source only; NOT loaded onto live ponwrt Core 6.
 */

#include "diytun_npu_abi.h"

#define QDMA0_BASE         0x1FB54000U
#define QDMA0_RX17_BASE    (QDMA0_BASE + 0x0E20U)
#define QDMA0_RX17_SIZE    (QDMA0_BASE + 0x0E24U)
#define QDMA0_RX17_CPU     (QDMA0_BASE + 0x0E28U)
#define QDMA0_RX17_DMA     (QDMA0_BASE + 0x0E2CU)

#define QDMA1_BASE         0x1FB56000U
#define QDMA1_TX31_BASE    (QDMA1_BASE + 0x0DE0U)
#define QDMA1_TX31_BLK     (QDMA1_BASE + 0x0DE4U)
#define QDMA1_TX31_CPU     (QDMA1_BASE + 0x0DE8U)
#define QDMA1_TX31_DMA     (QDMA1_BASE + 0x0DECU)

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

struct local_tables {
	uint32_t ctrl_flags;
	uint32_t rule_count;
	struct dtun_rule rules[DTUN_MAX_RULES];
};

static inline uint32_t npu_uncached(uint32_t phys)
{
	return 0x40000000U | (phys & 0x3FFFFFFFU);
}

static inline int is_valid_buf_base(uint32_t p)
{
	return p >= DTUN_RX17_BUF_PHYS &&
	       p < (DTUN_SPARE_BUF_PHYS + DTUN_RING_NDESC * DTUN_BUF_STRIDE) &&
	       ((p & (DTUN_BUF_STRIDE - 1U)) == 0U);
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

static inline uint16_t get_be16(const volatile uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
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
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)(v & 0xFFU);
}

static inline void copy_bytes(volatile uint8_t *dst, const uint8_t *src, uint32_t n)
{
	for (uint32_t i = 0; i < n; i++)
		dst[i] = src[i];
}

static inline void copy_bytes_local(uint8_t *dst, const volatile uint8_t *src, uint32_t n)
{
	for (uint32_t i = 0; i < n; i++)
		dst[i] = src[i];
}

static inline void add_u64_pair(volatile uint32_t *lo, volatile uint32_t *hi, uint32_t add)
{
	uint32_t old = *lo;
	uint32_t nv = old + add;
	*lo = nv;
	if (nv < old)
		*hi += 1U;
}

static inline uint16_t ip4_fold_csum(uint32_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xFFFFU) + (sum >> 16);
	return (uint16_t)(~sum);
}

static int dec_ipv4_ttl(volatile uint8_t *iph)
{
	uint8_t ttl = iph[8];
	if (ttl <= 1U)
		return -1;
	iph[8] = (uint8_t)(ttl - 1U);
	uint32_t csum = get_be16(iph + 10U);
	csum += 0x0100U;
	csum = (csum & 0xFFFFU) + (csum >> 16);
	if (csum == 0xFFFFU)
		csum = 0U;
	put_be16(iph + 10U, (uint16_t)csum);
	return 0;
}

static void load_tables(volatile struct dtun_shm *shm, struct local_tables *lt)
{
	for (int tries = 0; tries < 8; tries++) {
		uint32_t s1 = shm->cfg_seq;
		if (s1 & 1U)
			continue;
		io_fence();
		uint32_t rc = shm->rule_count;
		if (rc > DTUN_MAX_RULES)
			rc = DTUN_MAX_RULES;
		lt->ctrl_flags = shm->ctrl_flags;
		lt->rule_count = rc;
		for (uint32_t i = 0; i < rc; i++) {
			volatile const struct dtun_rule *sr = &shm->rules[i];
			struct dtun_rule *dr = &lt->rules[i];
			dr->flags = sr->flags;
			dr->ip_proto = sr->ip_proto;
			dr->strip_bytes = sr->strip_bytes;
			dr->tmpl_len = sr->tmpl_len;
			dr->patch_count = sr->patch_count;
			dr->src_ip = sr->src_ip;
			dr->src_mask = sr->src_mask;
			dr->dst_ip = sr->dst_ip;
			dr->dst_mask = sr->dst_mask;
			dr->sport = sr->sport;
			dr->dport = sr->dport;
			dr->outer_ip_off = sr->outer_ip_off;
			dr->outer_ip_csum_base = sr->outer_ip_csum_base;
			dr->tx_msg0 = sr->tx_msg0;
			dr->tx_msg1 = sr->tx_msg1;
			if (dr->tmpl_len > DTUN_MAX_TMPL_LEN)
				dr->tmpl_len = DTUN_MAX_TMPL_LEN;
			if (dr->patch_count > DTUN_MAX_PATCHES)
				dr->patch_count = DTUN_MAX_PATCHES;
			copy_bytes_local(dr->tmpl, sr->tmpl, DTUN_MAX_TMPL_LEN);
			copy_bytes_local(dr->eth_rewrite, sr->eth_rewrite, 16U);
			for (uint32_t p = 0; p < DTUN_MAX_PATCHES; p++) {
				dr->patches[p].op = sr->patches[p].op;
				dr->patches[p].offset = sr->patches[p].offset;
				dr->patches[p].reserved = 0U;
				dr->patches[p].imm = sr->patches[p].imm;
			}
		}
		io_fence();
		if (shm->cfg_seq == s1) {
			shm->applied_cfg_seq = s1;
			return;
		}
	}
}

static int match_rule(const struct local_tables *lt, const volatile uint8_t *pkt,
		      uint32_t pkt_len)
{
	if (pkt_len < 34U)
		return -1;
	if (get_be16(pkt + 12U) != 0x0800U)
		return -1;

	const volatile uint8_t *iph = pkt + 14U;
	uint8_t ver_ihl = iph[0];
	if ((ver_ihl >> 4) != 4U)
		return -1;
	uint32_t ihl = (uint32_t)(ver_ihl & 0x0FU) * 4U;
	if (ihl < 20U || 14U + ihl > pkt_len)
		return -1;

	uint8_t proto = iph[9];
	uint32_t sip = get_be32(iph + 12U);
	uint32_t dip = get_be32(iph + 16U);
	uint16_t sport = 0, dport = 0;

	if ((proto == DTUN_PROTO_TCP || proto == DTUN_PROTO_UDP) &&
	    14U + ihl + 4U <= pkt_len) {
		sport = get_be16(pkt + 14U + ihl);
		dport = get_be16(pkt + 14U + ihl + 2U);
	}

	for (uint32_t i = 0; i < lt->rule_count; i++) {
		const struct dtun_rule *r = &lt->rules[i];
		if (!(r->flags & DTUN_R_VALID))
			continue;
		if (r->ip_proto != DTUN_PROTO_ANY && r->ip_proto != proto)
			continue;
		if ((sip & r->src_mask) != (r->src_ip & r->src_mask))
			continue;
		if ((dip & r->dst_mask) != (r->dst_ip & r->dst_mask))
			continue;
		if (r->sport && r->sport != sport)
			continue;
		if (r->dport && r->dport != dport)
			continue;
		return (int)i;
	}
	return -1;
}

static void apply_patches(const struct dtun_rule *r, volatile uint8_t *out,
			  uint32_t out_len)
{
	uint32_t ip_tot = (out_len > r->outer_ip_off) ? (out_len - r->outer_ip_off) : 0U;

	for (uint32_t i = 0; i < r->patch_count; i++) {
		const struct dtun_patch_desc *p = &r->patches[i];
		switch (p->op) {
		case DTUN_PATCH_IP4_TOTLEN:
			if ((uint32_t)p->offset + 2U <= r->tmpl_len)
				put_be16(out + p->offset, (uint16_t)ip_tot);
			break;
		case DTUN_PATCH_IP4_CSUM:
			if ((uint32_t)p->offset + 2U <= r->tmpl_len &&
			    r->outer_ip_off + 20U <= r->tmpl_len) {
				uint32_t s = r->outer_ip_csum_base + ip_tot;
				put_be16(out + p->offset, ip4_fold_csum(s));
			}
			break;
		case DTUN_PATCH_BE16_CONST:
			if ((uint32_t)p->offset + 2U <= r->tmpl_len)
				put_be16(out + p->offset, (uint16_t)(p->imm & 0xFFFFU));
			break;
		case DTUN_PATCH_BE32_CONST:
			if ((uint32_t)p->offset + 4U <= r->tmpl_len)
				put_be32(out + p->offset, p->imm);
			break;
		default:
			break;
		}
	}
}

static int emit_tx31(volatile struct dtun_shm *shm,
		     volatile struct qdma_desc *tx_ring,
		     uint32_t *tx_cpu, uint32_t buf_phys, uint32_t pkt_len,
		     uint32_t msg0, uint32_t msg1)
{
	uint32_t idx = *tx_cpu;
	volatile struct qdma_desc *td = &tx_ring[idx];

	if (!(td->ctrl & QDMA_DESC_DONE)) {
		uint32_t wt0 = read_mcycle();
		while (!(td->ctrl & QDMA_DESC_DONE)) {
			if ((uint32_t)(read_mcycle() - wt0) > 8800000U) {
				shm->tx_err++;
				return -1;
			}
		}
	}

	td->addr = buf_phys;
	td->msg0 = msg0;
	td->msg1 = msg1;
	td->msg2 = 0U;
	td->msg3 = 0U;
	w_fence();
	td->ctrl = (pkt_len & 0xFFFFU); /* Clear DONE bit: hand ownership to DMA */
	w_fence();

	idx = (idx + 1U) & DTUN_RING_MASK;
	*tx_cpu = idx;
	wr32(QDMA1_TX31_CPU, idx);
	shm->tx_ok++;
	shm->tx_ring_idx = idx;
	return 0;
}

static void recycle_tx_done(volatile struct dtun_shm *shm,
			    volatile struct qdma_desc *tx_ring,
			    uint32_t *tx_reap)
{
	uint32_t dma_idx = rd32(QDMA1_TX31_DMA) & DTUN_RING_MASK;
	uint32_t r = *tx_reap;

	for (uint32_t budget = 0; budget < 32U && r != dma_idx; budget++) {
		volatile struct qdma_desc *td = &tx_ring[r];
		if (!(td->ctrl & QDMA_DESC_DONE))
			break;
		uint32_t bp = td->addr & ~(DTUN_BUF_STRIDE - 1U);
		if (is_valid_buf_base(bp))
			shm->tx_pool[r] = bp;
		r = (r + 1U) & DTUN_RING_MASK;
	}
	*tx_reap = r;
}

__attribute__((section(".text.entry")))
void _start(volatile struct airoha_npu_aux_slot *slot)
{
	volatile struct dtun_shm *shm = (volatile struct dtun_shm *)DTUN_SHM_NPU;
	volatile struct qdma_desc *rx_ring =
		(volatile struct qdma_desc *)npu_uncached(DTUN_RX17_DESC_PHYS);
	volatile struct qdma_desc *tx_ring =
		(volatile struct qdma_desc *)npu_uncached(DTUN_TX31_DESC_PHYS);
	struct local_tables lt;
	uint32_t rx_cpu = 0U, tx_cpu = 0U, tx_reap = 0U;

	shm->magic = DTUN_SHM_MAGIC;
	shm->abi_ver = DTUN_SHM_ABI_VER;
	shm->hart_id = slot ? slot->hart_id : 6U;
	shm->state = 1U;

	/* Fail closed if kernel did not publish a validated buffer pool */
	if (shm->pool_magic != DTUN_POOL_MAGIC) {
		shm->drops_bad_buf++;
		shm->state = 3U;
		return;
	}
	{
		uint32_t seen[16];
		for (uint32_t i = 0; i < 16U; i++)
			seen[i] = 0U;
		for (uint32_t i = 0; i < DTUN_RING_NDESC; i++) {
			uint32_t p = shm->tx_pool[i];
			if (!is_valid_buf_base(p)) {
				shm->drops_bad_buf++;
				shm->state = 3U;
				return;
			}
			uint32_t slot_idx = (p - DTUN_RX17_BUF_PHYS) / DTUN_BUF_STRIDE;
			uint32_t word = slot_idx >> 5;
			uint32_t bit = 1U << (slot_idx & 31U);
			if (seen[word] & bit) {
				shm->drops_bad_buf++;
				shm->state = 3U;
				return;
			}
			seen[word] |= bit;
		}
	}

	lt.ctrl_flags = 0U;
	lt.rule_count = 0U;
	load_tables(shm, &lt);

	shm->state = 2U;
	if (slot)
		slot->state = 2U;

	while (!slot || slot->cmd == 0U) {
		uint32_t t0 = read_mcycle();

		if (shm->cfg_seq != shm->applied_cfg_seq && !(shm->cfg_seq & 1U))
			load_tables(shm, &lt);

		recycle_tx_done(shm, tx_ring, &tx_reap);

		uint32_t rx_dma = rd32(QDMA0_RX17_DMA) & DTUN_RING_MASK;
		for (uint32_t budget = 0; budget < 32U && rx_cpu != rx_dma; budget++) {
			volatile struct qdma_desc *rd = &rx_ring[rx_cpu];
			if (!(rd->ctrl & QDMA_DESC_DONE))
				break;

			uint32_t pkt_len = rd->ctrl & 0xFFFFU;
			uint32_t raw_addr = rd->addr;
			uint32_t buf_base = raw_addr & ~(DTUN_BUF_STRIDE - 1U);
			uint32_t off = raw_addr - buf_base;

			if (!is_valid_buf_base(buf_base)) {
				/* Never re-arm an unvalidated rd->addr back to DMA. */
				shm->drops_bad_buf++;
				if (is_valid_buf_base(shm->tx_pool[rx_cpu])) {
					rd->addr = shm->tx_pool[rx_cpu] + DTUN_BUF_HEADROOM;
					rd->ctrl = DTUN_BUF_LEN;
					w_fence();
					rx_cpu = (rx_cpu + 1U) & DTUN_RING_MASK;
					wr32(QDMA0_RX17_CPU, rx_cpu);
					shm->rx_ring_idx = rx_cpu;
					continue;
				}
				shm->state = 3U;
				if (slot)
					slot->state = 3U;
				return;
			}
			if (pkt_len == 0U || off + pkt_len > DTUN_BUF_STRIDE) {
				shm->drops_bad_buf++;
				goto refill_rx;
			}

			shm->rx_pkts++;
			volatile uint8_t *pkt = (volatile uint8_t *)npu_uncached(raw_addr);
			int ridx = match_rule(&lt, pkt, pkt_len);
			if (ridx < 0) {
				shm->drops_unknown++;
				if (lt.ctrl_flags & DTUN_F_CDM_FALLBACK) {
					shm->cdm_fallback++;
					emit_tx31(shm, tx_ring, &tx_cpu, raw_addr, pkt_len,
						  rd->msg0, CDM1_TX_MSG1);
				}
				goto refill_rx;
			}

			const struct dtun_rule *r = &lt.rules[ridx];
			add_u64_pair(&shm->rules[ridx].hit_bytes_lo,
				     &shm->rules[ridx].hit_bytes_hi, pkt_len);
			shm->rules[ridx].hit_pkts++;

			if ((r->flags & DTUN_R_FALLBACK_CDM1) ||
			    (r->flags & DTUN_R_DIR_DECAP)) {
				uint32_t strip = r->strip_bytes;
				uint32_t out_addr = raw_addr;
				uint32_t out_len = pkt_len;

				if ((r->flags & DTUN_R_DIR_DECAP) && strip < pkt_len) {
					out_addr += strip;
					out_len -= strip;
					shm->decap_ok++;
				}
				if ((r->flags & DTUN_R_REWRITE_L2) && out_len >= 14U)
					copy_bytes((volatile uint8_t *)npu_uncached(out_addr),
						   r->eth_rewrite, 14U);
				if ((r->flags & DTUN_R_DEC_TTL) && out_len >= 34U) {
					if (dec_ipv4_ttl((volatile uint8_t *)npu_uncached(out_addr + 14U)) < 0) {
						shm->drops_unknown++;
						goto refill_rx;
					}
				}
				uint32_t m1 = (r->flags & DTUN_R_FALLBACK_CDM1) ?
					      CDM1_TX_MSG1 : r->tx_msg1;
				emit_tx31(shm, tx_ring, &tx_cpu, out_addr, out_len,
					  r->tx_msg0, m1);
			} else if ((r->flags & DTUN_R_DIR_ENCAP) &&
				   off >= r->tmpl_len &&
				   r->tmpl_len > 0U &&
				   r->tmpl_len <= DTUN_MAX_TMPL_LEN) {
				uint32_t out_addr = raw_addr - r->tmpl_len;
				uint32_t out_len = pkt_len + r->tmpl_len;
				volatile uint8_t *out = (volatile uint8_t *)npu_uncached(out_addr);

				copy_bytes(out, r->tmpl, r->tmpl_len);
				apply_patches(r, out, out_len);
				shm->encap_ok++;
				emit_tx31(shm, tx_ring, &tx_cpu, out_addr, out_len,
					  r->tx_msg0, r->tx_msg1);
			} else {
				shm->cdm_fallback++;
				emit_tx31(shm, tx_ring, &tx_cpu, raw_addr, pkt_len,
					  rd->msg0, CDM1_TX_MSG1);
			}

refill_rx:
			/* Return RX descriptor using validated pool slot only */
			if (is_valid_buf_base(shm->tx_pool[rx_cpu]))
				rd->addr = shm->tx_pool[rx_cpu] + DTUN_BUF_HEADROOM;
			rd->ctrl = DTUN_BUF_LEN;
			w_fence();
			rx_cpu = (rx_cpu + 1U) & DTUN_RING_MASK;
			wr32(QDMA0_RX17_CPU, rx_cpu);
			shm->rx_ring_idx = rx_cpu;
		}

		shm->heartbeat++;
		if (slot)
			slot->heartbeat = shm->heartbeat;
		add_u64_pair(&shm->busy_cycles_lo, &shm->busy_cycles_hi,
			     read_mcycle() - t0);
	}

	shm->state = 3U;
	if (slot)
		slot->state = 3U;
}
