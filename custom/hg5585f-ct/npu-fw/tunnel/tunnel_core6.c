/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AN7581 NPU Core 6 Ultra-Fast Zero-Copy Pipelined Multi-Protocol Tunnel Firmware (ABI v2+)
 *
 * Extreme data-plane optimizations:
 *   1. Fast-path 4-load 32-bit aligned VXLAN/TCP/UDP classification (no byte-by-byte reads)
 *   2. Precomputed outer IPv4 header checksum base (4-insn incremental csum per packet)
 *   3. Aligned 32-bit word writes (1x u16 + 12x u32) for in-place 50B VXLAN encap header
 *   4. L1 D-cache resident local_tx_pool[256] + register-cached burst counters (flushed once/burst)
 *   5. QDMA1 TX31 routed to dedicated IRQ1 + Bank0 IRQ1 masked + Core 6 self-drain -> 0 ARM64 IRQs
 *
 * Strictly zero .rodata / .data / .bss (D-cache safe across infinite hot-reloads).
 */

#include "tunnel_core6.h"

#define FE_BASE            0x1FB50000U
#define FE_IFC_CFG         (FE_BASE + 0x0200U)
#define FE_IFC_CMD         (FE_BASE + 0x0204U)
#define FE_IFC_DATA0       (FE_BASE + 0x0210U)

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
#define IFC_RULE_BASE      50U   /* 50..53: VXLAN ports, 54: GRE, 55: IPIP, 56: inline encap */
#define IFC_NBQ_RX17       (17U << 10) /* 0x4400 */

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

/* Cached in L1 D-cache on Core 6 stack (read-only during polling loop) */
struct fast_cfg {
    uint32_t cfg_flags;
    uint32_t vxlan_count;
    uint16_t vxlan_ports_be[TUNNEL_MAX_VXLAN_PORTS]; /* wire-order BE16 */
    uint32_t decap_msg1;
    uint32_t encap_msg1;
    uint32_t decap_fport;
    uint32_t encap_fport;
    uint8_t  encap_match_proto;
    uint16_t encap_match_dport_be; /* wire-order BE16 */
    /* Pre-packed 50B VXLAN outer header constants (for pkt - 50 at slot + 14) */
    uint16_t outer_eth_h0;
    uint32_t outer_eth_w0;
    uint32_t outer_eth_w1;
    uint32_t outer_eth_w2;
    uint32_t outer_src_be;
    uint32_t outer_dst_be;
    uint32_t outer_dport_hi; /* ((dport & 0xFF) << 24) | ((dport & 0xFF00) << 8) */
    uint32_t outer_vni_be;   /* bswap32((vni & 0xFFFFFF) << 8) */
    uint32_t ip_csum_base;   /* Sum of all constant 16-bit IPv4 header words */
    uint32_t encap_vni;
    uint8_t  l3_inner_eth[16];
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

static inline uint16_t bswap16(uint16_t v)
{
    return (uint16_t)((v >> 8) | (v << 8));
}

static inline uint32_t bswap32(uint32_t v)
{
    return ((v & 0x000000FFU) << 24) | ((v & 0x0000FF00U) << 8) |
           ((v & 0x00FF0000U) >> 8)  | ((v & 0xFF000000U) >> 24);
}

static inline void add64(volatile uint32_t *lo, volatile uint32_t *hi, uint32_t delta)
{
    uint32_t old = *lo;
    uint32_t nw = old + delta;
    *lo = nw;
    if (nw < old)
        (*hi)++;
}

static inline uint16_t get_be16(const volatile uint8_t *p)
{
    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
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

static void copy_bytes(volatile uint8_t *dst, const volatile uint8_t *src, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++)
        dst[i] = src[i];
}

static uint16_t ipv4_checksum(const volatile uint8_t *hdr)
{
    uint32_t sum = 0;

    for (uint32_t i = 0; i < 20; i += 2) {
        if (i == 10)
            continue;
        sum += get_be16(hdr + i);
    }
    while (sum >> 16)
        sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFU);
}

static int ifc_wr(uint32_t bank, uint32_t rule, uint32_t page,
                  uint32_t cnt, uint32_t w0, uint32_t w1, uint32_t w2)
{
    uint32_t start = read_mcycle();

    wr32(FE_IFC_DATA0 + 0, w0);
    if (cnt >= 2)
        wr32(FE_IFC_DATA0 + 4, w1);
    if (cnt >= 3)
        wr32(FE_IFC_DATA0 + 8, w2);
    wr32(FE_IFC_CMD, 3U | (bank << 4) | (page << 8) | (rule << 16));
    while (!(rd32(FE_IFC_CMD) & QDMA_DESC_DONE)) {
        if ((uint32_t)(read_mcycle() - start) > 8800000U)
            return 0;
    }
    return 1;
}

static void ifc_clear_rule(uint32_t rule)
{
    ifc_wr(0, rule, 8, 2, 0, 0, 0);
    ifc_wr(2, rule, 2, 1, 0, 0, 0);
}

static void ifc_set_rule_rx17(uint32_t rule, uint32_t ip_proto,
                              uint32_t dport, int match_dport)
{
    ifc_wr(0, rule, 8, 2, 0, 0, 0);
    for (uint32_t p = 0; p < 8; p++) {
        if (p == 1)
            ifc_wr(0, rule, 1, 2, ip_proto, ip_proto, 0);
        else if (p == 6)
            ifc_wr(0, rule, 6, 2, match_dport ? dport : 0U,
                   match_dport ? dport : 0xFFFFU, 0);
        else
            ifc_wr(0, rule, p, 2, 0, 0, 0);
    }
    ifc_wr(2, rule, 0, 2, 0, 0, 0);
    ifc_wr(2, rule, 1, 3, 0, 0, IFC_NBQ_RX17);
    ifc_wr(2, rule, 2, 1, 0xD0000000U, 0, 0);
    ifc_wr(0, rule, 8, 2, 0x42U, match_dport ? 0xC2U : 0x42U, 0);
}

/* Drain QDMA1 IRQ1 completion queue so it never fills up while ARM64 IRQ1 is masked */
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

/* Ultra-fast aligned 32-bit VXLAN outer header writer (1x u16 + 12x u32) at pkt - 50 (slot + 14) */
static inline void write_vxlan_hdr_aligned(volatile uint8_t *out,
                                           const struct fast_cfg *c,
                                           uint32_t inner_len, uint32_t ip_id_raw)
{
    uint32_t ip_id = ip_id_raw & 0xFFFFU;
    uint32_t ip_total = 36U + inner_len;
    uint32_t udp_len = 16U + inner_len;
    uint32_t sport = 0xC000U | (c->encap_vni & 0x3FFFU);
    uint32_t sum = c->ip_csum_base + ip_total + ip_id;
    sum = (sum & 0xFFFFU) + (sum >> 16);
    uint32_t csum = (~(sum + (sum >> 16))) & 0xFFFFU;

    volatile uint16_t *h0 = (volatile uint16_t *)out;
    volatile uint32_t *w = (volatile uint32_t *)(out + 2U);

    *h0 = c->outer_eth_h0;
    w[0] = c->outer_eth_w0;
    w[1] = c->outer_eth_w1;
    w[2] = c->outer_eth_w2;
    w[3] = 0x00000045U | ((ip_total & 0xFFU) << 24) | ((ip_total & 0xFF00U) << 8);
    w[4] = ((ip_id >> 8) & 0xFFU) | ((ip_id & 0xFFU) << 8) | 0x00400000U;
    w[5] = 0x00001140U | ((csum & 0xFFU) << 24) | ((csum & 0xFF00U) << 8);
    w[6] = c->outer_src_be;
    w[7] = c->outer_dst_be;
    w[8] = ((sport >> 8) & 0xFFU) | ((sport & 0xFFU) << 8) | c->outer_dport_hi;
    w[9] = ((udp_len >> 8) & 0xFFU) | ((udp_len & 0xFFU) << 8);
    w[10] = 0x00000008U;
    w[11] = c->outer_vni_be;
}

/* Blocking TX helper for interactive mailbox encap (uses TUNNEL_TXBUF_PHYS) */
static int tx31_send_sync(volatile struct tunnel_shm *shm,
                          volatile struct qdma_desc *tx_ring,
                          uint32_t *tx_idx_io, uint32_t tx_mask,
                          uint32_t pkt_phys, uint32_t pkt_len, uint32_t fport,
                          int own_irq1)
{
    uint32_t idx = *tx_idx_io;
    uint32_t next = (idx + 1U) & tx_mask;
    volatile struct qdma_desc *d = &tx_ring[idx];
    uint32_t start = read_mcycle();

    if (pkt_len < 14U || pkt_len > 1600U || fport == 0U)
        return 0;

    while (!(d->ctrl & QDMA_DESC_DONE)) {
        if ((uint32_t)(read_mcycle() - start) > 8800000U) {
            shm->tx_err++;
            return 0;
        }
    }

    d->addr = pkt_phys;
    d->data = next;
    d->msg0 = 0U;
    d->msg1 = ((fport & 0xFU) << 20) | (0x7FU << 24);
    d->msg2 = 0xFFFFU;
    d->msg3 = 0U;
    w_fence();
    d->ctrl = pkt_len & 0xFFFFU;
    io_fence();
    wr32(QDMA1_TX31_CPU, next);

    start = read_mcycle();
    while (!(d->ctrl & QDMA_DESC_DONE)) {
        if ((uint32_t)(read_mcycle() - start) > 8800000U) {
            shm->tx_err++;
            return 0;
        }
    }
    if (own_irq1)
        drain_qdma1_irq1();

    *tx_idx_io = next;
    shm->tx_ring_idx = next;
    shm->tx_ok++;
    add64(&shm->tx_bytes_lo, &shm->tx_bytes_hi, pkt_len);
    return 1;
}

static void handle_encap_cmd(volatile struct tunnel_shm *shm,
                             const struct fast_cfg *c,
                             volatile struct qdma_desc *tx_ring,
                             uint32_t *tx_idx_io, uint32_t tx_mask,
                             int own_irq1)
{
    uint32_t cmd = shm->encap_cmd;
    uint32_t inner_len = shm->encap_inner_len;
    uint32_t fport = shm->encap_fport;
    volatile uint8_t *out = (volatile uint8_t *)TUNNEL_TXBUF_NPU;
    uint32_t off = 0;
    uint32_t ok = 0;

    if (cmd == 0U || (cmd & 0x80000000U))
        return;

    if (inner_len == 0U || inner_len > 256U || fport == 0U) {
        shm->encap_tx_len = 0;
        io_fence();
        shm->encap_cmd = cmd | 0x80000000U;
        return;
    }

    if (cmd == TUNNEL_PROTO_VXLAN) {
        uint32_t ip_id = 0x4000U + (shm->encap_ok & 0x3FFFU);
        uint32_t ip_total = 36U + inner_len;
        uint16_t sport = (uint16_t)(0xC000U | ((shm->encap_vni ^ ip_id) & 0x3FFFU));
        copy_bytes(out, shm->encap_outer_eth, 14U);
        out[14] = 0x45U;
        out[15] = 0x00U;
        put_be16(out + 16, (uint16_t)ip_total);
        put_be16(out + 18, (uint16_t)ip_id);
        put_be16(out + 20, 0x4000U);
        out[22] = 64U;
        out[23] = 17U;
        put_be16(out + 24, 0U);
        put_be32(out + 26, shm->encap_outer_src_ip);
        put_be32(out + 30, shm->encap_outer_dst_ip);
        put_be16(out + 24, ipv4_checksum(out + 14));
        put_be16(out + 34, sport);
        put_be16(out + 36, (uint16_t)shm->encap_dport);
        put_be16(out + 38, (uint16_t)(16U + inner_len));
        put_be16(out + 40, 0U);
        put_be32(out + 42, 0x08000000U);
        put_be32(out + 46, (shm->encap_vni & 0x00FFFFFFU) << 8);
        off = 50U;
    } else if (cmd == TUNNEL_PROTO_GRETAP || cmd == TUNNEL_PROTO_GRE ||
               cmd == TUNNEL_PROTO_IPIP) {
        uint8_t ip_proto = (cmd == TUNNEL_PROTO_IPIP) ? 4U : 47U;
        uint32_t ip_total = 20U + ((cmd == TUNNEL_PROTO_IPIP) ? 0U : 4U) + inner_len;
        copy_bytes(out, shm->encap_outer_eth, 14U);
        out[14] = 0x45U;
        out[15] = 0x00U;
        put_be16(out + 16, (uint16_t)ip_total);
        put_be16(out + 18, (uint16_t)(0x4000U + (shm->encap_ok & 0x3FFFU)));
        put_be16(out + 20, 0x4000U);
        out[22] = 64U;
        out[23] = ip_proto;
        put_be16(out + 24, 0U);
        put_be32(out + 26, shm->encap_outer_src_ip);
        put_be32(out + 30, shm->encap_outer_dst_ip);
        put_be16(out + 24, ipv4_checksum(out + 14));
        off = 34U;
        if (cmd == TUNNEL_PROTO_GRETAP) {
            put_be16(out + off, 0U);
            put_be16(out + off + 2, 0x6558U);
            off += 4U;
        } else if (cmd == TUNNEL_PROTO_GRE) {
            put_be16(out + off, 0U);
            put_be16(out + off + 2, 0x0800U);
            off += 4U;
        }
    } else {
        shm->encap_cmd = cmd | 0x80000000U;
        return;
    }
    (void)c;

    copy_bytes(out + off, shm->encap_inner_buf, inner_len);
    off += inner_len;
    while (off < 60U)
        out[off++] = 0U;

    ok = (uint32_t)tx31_send_sync(shm, tx_ring, tx_idx_io, tx_mask,
                                  TUNNEL_TXBUF_PHYS, off, fport, own_irq1);
    if (ok)
        shm->encap_ok++;
    shm->encap_tx_len = ok ? off : 0U;
    io_fence();
    shm->encap_cmd = cmd | 0x80000000U;
}

static inline int match_vxlan_be16(const struct fast_cfg *c, uint16_t dport_be)
{
    uint32_t n = c->vxlan_count;
    if (n >= 1U && c->vxlan_ports_be[0] == dport_be)
        return 1;
    for (uint32_t i = 1U; i < n; i++) {
        if (c->vxlan_ports_be[i] == dport_be)
            return 1;
    }
    return 0;
}

static void init_fast_cfg(struct fast_cfg *c, volatile struct tunnel_shm *shm)
{
    uint8_t eth[14];
    uint32_t n = shm->vxlan_port_count;
    uint32_t src_ip = shm->encap_outer_src_ip;
    uint32_t dst_ip = shm->encap_outer_dst_ip;
    uint32_t dport = shm->encap_dport & 0xFFFFU;
    uint32_t vni = shm->encap_vni & 0x00FFFFFFU;
    uint32_t base_sum;

    if (n > TUNNEL_MAX_VXLAN_PORTS)
        n = TUNNEL_MAX_VXLAN_PORTS;
    c->cfg_flags = shm->cfg_flags;
    c->vxlan_count = n;
    for (uint32_t i = 0; i < TUNNEL_MAX_VXLAN_PORTS; i++)
        c->vxlan_ports_be[i] = bswap16((uint16_t)(shm->vxlan_ports[i] & 0xFFFFU));

    c->decap_fport = (c->cfg_flags & TUNNEL_CFG_TX_EN) ? (shm->decap_out_fport & 0xFU) : 0U;
    c->encap_fport = shm->encap_fport & 0xFU;
    c->decap_msg1 = (c->decap_fport << 20) | (0x7FU << 24);
    c->encap_msg1 = (c->encap_fport << 20) | (0x7FU << 24);
    c->encap_match_proto = (uint8_t)(shm->encap_match_proto & 0xFFU);
    c->encap_match_dport_be = bswap16((uint16_t)(shm->encap_match_dport & 0xFFFFU));
    c->encap_vni = vni;

    for (uint32_t i = 0; i < 14U; i++) {
        eth[i] = shm->encap_outer_eth[i];
        c->l3_inner_eth[i] = shm->l3_inner_eth[i];
    }
    c->outer_eth_h0 = (uint16_t)eth[0] | ((uint16_t)eth[1] << 8);
    c->outer_eth_w0 = (uint32_t)eth[2] | ((uint32_t)eth[3] << 8) |
                      ((uint32_t)eth[4] << 16) | ((uint32_t)eth[5] << 24);
    c->outer_eth_w1 = (uint32_t)eth[6] | ((uint32_t)eth[7] << 8) |
                      ((uint32_t)eth[8] << 16) | ((uint32_t)eth[9] << 24);
    c->outer_eth_w2 = (uint32_t)eth[10] | ((uint32_t)eth[11] << 8) |
                      ((uint32_t)eth[12] << 16) | ((uint32_t)eth[13] << 24);
    c->outer_src_be = bswap32(src_ip);
    c->outer_dst_be = bswap32(dst_ip);
    c->outer_dport_hi = ((dport & 0xFFU) << 24) | ((dport & 0xFF00U) << 8);
    c->outer_vni_be = bswap32(vni << 8);

    /* Constant part of IPv4 header checksum:
     * 0x4500 + 0x4000 (DF) + 0x4011 (TTL=64, UDP=17) + src_hi + src_lo + dst_hi + dst_lo */
    base_sum = 0x4500U + 0x4000U + 0x4011U +
               (src_ip >> 16) + (src_ip & 0xFFFFU) +
               (dst_ip >> 16) + (dst_ip & 0xFFFFU);
    base_sum = (base_sum & 0xFFFFU) + (base_sum >> 16);
    c->ip_csum_base = base_sum;
}

__attribute__((section(".text.entry")))
uint32_t _start(uint32_t hart_id, uint32_t arg_addr,
                volatile struct airoha_npu_aux_slot *slot)
{
    uint32_t shm_addr = arg_addr ? arg_addr : TUNNEL_SHM_NPU;
    volatile struct tunnel_shm *shm = (volatile struct tunnel_shm *)shm_addr;
    struct fast_cfg cfg;
    uint32_t local_tx_pool[TUNNEL_RING_NDESC];

    uint32_t rx_base_phys = rd32(QDMA0_RX17_BASE);
    uint32_t rx_ndesc = rd32(QDMA0_RX17_SIZE) & 0xFFFFU;
    uint32_t tx_base_phys = rd32(QDMA1_TX31_BASE);
    volatile struct qdma_desc *rx_ring = (volatile struct qdma_desc *)npu_uncached(rx_base_phys);
    volatile struct qdma_desc *tx_ring = (volatile struct qdma_desc *)npu_uncached(tx_base_phys);

    int own_mode = (rx_base_phys == TUNNEL_RX17_DESC_PHYS &&
                    tx_base_phys == TUNNEL_TX31_DESC_PHYS &&
                    rx_ndesc == TUNNEL_RING_NDESC &&
                    (shm->cfg_flags & TUNNEL_CFG_OWN_RX17));
    uint32_t rx_mask = rx_ndesc - 1U;
    uint32_t tx_mask = own_mode ? TUNNEL_RING_MASK : 1023U;
    uint32_t rx_head = rd32(QDMA0_RX17_CPU) & rx_mask;
    uint32_t rx_tail = (rx_head + 1U) & rx_mask;
    uint32_t tx_idx = rd32(QDMA1_TX31_CPU) & tx_mask;
    uint32_t orig_tx31_blk = 0U;
    uint32_t orig_qdma1_ie0 = 0U;
    int ifc_programmed = 0;
    int irq1_hijacked = 0;

    /* Reset status counters (preserve cfg_*, encap_*, pool_magic/tx_pool) */
    shm->magic = TUNNEL_SHM_MAGIC;
    shm->abi_ver = TUNNEL_SHM_ABI_VER;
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
    shm->drops_unknown = 0U;
    shm->rx_bytes_lo = 0U;
    shm->rx_bytes_hi = 0U;
    shm->tx_bytes_lo = 0U;
    shm->tx_bytes_hi = 0U;
    shm->busy_cycles_lo = 0U;
    shm->busy_cycles_hi = 0U;
    shm->max_burst = 0U;

    if (rx_ndesc == 0U || rx_base_phys == 0U || tx_base_phys == 0U) {
        shm->state = 0xDEAD0001U;
        return 0xDEAD0001U;
    }

    init_fast_cfg(&cfg, shm);

    if (own_mode) {
        /* Disable 1024B SG split so full 1514B+ Ethernet frames arrive in 1 descriptor */
        wr32(QDMA0_RX17_SG_CFG, 0U);

        /* Load/init L1-cached local_tx_pool[256] */
        if (shm->pool_magic != TUNNEL_POOL_MAGIC) {
            for (uint32_t i = 0; i < TUNNEL_RING_NDESC; i++) {
                uint32_t p = TUNNEL_SPARE_BUF_PHYS + i * TUNNEL_BUF_STRIDE;
                local_tx_pool[i] = p;
                shm->tx_pool[i] = p;
            }
            shm->pool_magic = TUNNEL_POOL_MAGIC;
            io_fence();
        } else {
            for (uint32_t i = 0; i < TUNNEL_RING_NDESC; i++)
                local_tx_pool[i] = shm->tx_pool[i];
        }

        /* Route QDMA1 TX31 completions to dedicated IRQ1 and mask ARM64 IRQ1 */
        orig_tx31_blk = rd32(QDMA1_TX31_BLK);
        orig_qdma1_ie0 = rd32(QDMA1_INT_EN0_B0);
        wr32(QDMA1_INT_EN0_B0, orig_qdma1_ie0 & ~QDMA1_IRQ1_MASKS);
        wr32(QDMA1_TX31_BLK, orig_tx31_blk | (1U << 4));
        irq1_hijacked = 1;
    }

    shm->rx_ring_idx = rx_tail;
    shm->tx_ring_idx = tx_idx;

    /* Program FE IFC rules -> forceCPU(17) */
    if (cfg.cfg_flags & TUNNEL_CFG_IFC_EN) {
        uint32_t orig_cfg = rd32(FE_IFC_CFG);
        shm->orig_ifc_cfg = orig_cfg;
        for (uint32_t i = 0; i < cfg.vxlan_count; i++) {
            uint32_t p = shm->vxlan_ports[i];
            if (p != 0U)
                ifc_set_rule_rx17(IFC_RULE_BASE + i, 17U, p, 1);
        }
        if (cfg.cfg_flags & TUNNEL_CFG_GRE_EN)
            ifc_set_rule_rx17(IFC_RULE_BASE + 4U, 47U, 0U, 0);
        if (cfg.cfg_flags & TUNNEL_CFG_IPIP_EN)
            ifc_set_rule_rx17(IFC_RULE_BASE + 5U, 4U, 0U, 0);
        if ((cfg.cfg_flags & TUNNEL_CFG_ENCAP_RX_EN) &&
            cfg.encap_match_proto && shm->encap_match_dport)
            ifc_set_rule_rx17(IFC_RULE_BASE + 6U, cfg.encap_match_proto,
                              shm->encap_match_dport, 1);
        wr32(FE_IFC_CFG, orig_cfg | 1U);
        ifc_programmed = 1;
    }

    shm->state = 2U;
    io_fence();

    uint32_t hb_local = 0U;
    uint32_t encap_id = 0x4000U;
    uint32_t max_burst_local = 0U;

    /* Ultra-fast batched zero-copy polling loop */
    while (slot->cmd != 2U) {
        if ((++hb_local & 0x3FFU) == 0U) {
            shm->heartbeat = hb_local;
            if (irq1_hijacked)
                drain_qdma1_irq1();
        }

        /* Interactive mailbox ENCAP check (only checked when idle or between bursts) */
        if (shm->encap_cmd && !(shm->encap_cmd & 0x80000000U))
            handle_encap_cmd(shm, &cfg, tx_ring, &tx_idx, tx_mask, irq1_hijacked);

        if (!own_mode)
            continue;

        /* Check head packet first with minimal overhead */
        volatile struct qdma_desc *rd0 = &rx_ring[rx_tail];
        uint32_t ctrl = rd0->ctrl;
        if (!(ctrl & QDMA_DESC_DONE))
            continue;

        uint32_t c_start = read_mcycle();
        uint32_t burst = 0U;
        uint32_t b_tx = 0U, b_dec_vx = 0U, b_dec_gt = 0U, b_dec_gre = 0U, b_dec_ip = 0U;
        uint32_t b_enc = 0U, b_drop = 0U, b_rxb = 0U, b_txb = 0U;

        while (burst < 32U) {
            volatile struct qdma_desc *rd = &rx_ring[rx_tail];
            if (burst != 0U) {
                ctrl = rd->ctrl;
                if (!(ctrl & QDMA_DESC_DONE))
                    break;
            }

            uint32_t len = ctrl & 0xFFFFU;
            uint32_t pkt_phys = rd->addr;
            uint32_t rx_slot_base = pkt_phys & ~(TUNNEL_BUF_STRIDE - 1U);
            uint32_t refill_base = rx_slot_base;
            uint32_t tx_phys = 0U, tx_len = 0U, tx_msg1 = 0U;

            b_rxb += len;

            /* Fast path: aligned 32-bit loads on standard 14B Eth + 20B IPv4 (no VLAN/options) */
            if (len >= 54U) {
                volatile uint32_t *pw = (volatile uint32_t *)npu_uncached(pkt_phys);
                uint32_t w3 = pw[3]; /* [12..13]=etype, [14]=ver_ihl */
                if ((w3 & 0x00FFFFFFU) == 0x00450008U) {
                    uint8_t ip_proto = (uint8_t)(pw[5] >> 24); /* byte 23 */

                    if (ip_proto == 17U && len >= 64U) {
                        uint16_t dport_be = (uint16_t)(pw[9] & 0xFFFFU); /* bytes 36..37 */
                        if (match_vxlan_be16(&cfg, dport_be)) {
                            if ((pw[10] >> 16) & 0x08U) { /* byte 42 VXLAN I-flag */
                                tx_phys = pkt_phys + 50U;
                                tx_len = len - 50U;
                                tx_msg1 = cfg.decap_msg1;
                                b_dec_vx++;
                                goto do_tx;
                            }
                        }
                        if ((cfg.cfg_flags & TUNNEL_CFG_ENCAP_RX_EN) &&
                            cfg.encap_match_proto == 17U &&
                            dport_be == cfg.encap_match_dport_be &&
                            len <= 1520U) {
                            write_vxlan_hdr_aligned((volatile uint8_t *)pw - 50U,
                                                    &cfg, len, encap_id++);
                            tx_phys = pkt_phys - 50U;
                            tx_len = len + 50U;
                            tx_msg1 = cfg.encap_msg1;
                            b_enc++;
                            goto do_tx;
                        }
                    } else if ((cfg.cfg_flags & TUNNEL_CFG_ENCAP_RX_EN) &&
                               ip_proto == cfg.encap_match_proto &&
                               len <= 1520U) {
                        uint16_t dport_be = (uint16_t)(pw[9] & 0xFFFFU);
                        if (dport_be == cfg.encap_match_dport_be) {
                            write_vxlan_hdr_aligned((volatile uint8_t *)pw - 50U,
                                                    &cfg, len, encap_id++);
                            tx_phys = pkt_phys - 50U;
                            tx_len = len + 50U;
                            tx_msg1 = cfg.encap_msg1;
                            b_enc++;
                            goto do_tx;
                        }
                    } else if (ip_proto == 47U) {
                        volatile uint8_t *pkt = (volatile uint8_t *)pw;
                        uint16_t flags = get_be16(pkt + 34U);
                        uint16_t gre_proto = get_be16(pkt + 36U);
                        uint32_t gre_len = 4U;
                        if (flags & 0x8000U) gre_len += 4U;
                        if (flags & 0x2000U) gre_len += 4U;
                        if (flags & 0x1000U) gre_len += 4U;
                        uint32_t strip = 34U + gre_len;
                        if (strip < len) {
                            uint32_t in_len = len - strip;
                            if (gre_proto == 0x6558U && in_len >= 14U) {
                                tx_phys = pkt_phys + strip;
                                tx_len = in_len;
                                tx_msg1 = cfg.decap_msg1;
                                b_dec_gt++;
                                goto do_tx;
                            } else if (gre_proto == 0x0800U && in_len >= 20U) {
                                copy_bytes(pkt + strip - 14U, cfg.l3_inner_eth, 14U);
                                tx_phys = pkt_phys + strip - 14U;
                                tx_len = in_len + 14U;
                                if (tx_len < 60U) tx_len = 60U;
                                tx_msg1 = cfg.decap_msg1;
                                b_dec_gre++;
                                goto do_tx;
                            }
                        }
                    } else if (ip_proto == 4U) {
                        volatile uint8_t *pkt = (volatile uint8_t *)pw;
                        uint32_t in_len = len - 34U;
                        copy_bytes(pkt + 20U, cfg.l3_inner_eth, 14U);
                        tx_phys = pkt_phys + 20U;
                        tx_len = in_len + 14U;
                        if (tx_len < 60U) tx_len = 60U;
                        tx_msg1 = cfg.decap_msg1;
                        b_dec_ip++;
                        goto do_tx;
                    }
                }
            }
            b_drop++;
            goto do_refill;

do_tx:
            if (tx_msg1 & 0x00F00000U) {
                volatile struct qdma_desc *td = &tx_ring[tx_idx];
                if (!(td->ctrl & QDMA_DESC_DONE)) {
                    uint32_t wt0 = read_mcycle();
                    while (!(td->ctrl & QDMA_DESC_DONE)) {
                        if ((uint32_t)(read_mcycle() - wt0) > 8800000U) {
                            shm->tx_err++;
                            goto do_refill;
                        }
                    }
                }
                uint32_t next_tx = (tx_idx + 1U) & tx_mask;
                /* O(1) L1-cached zero-copy buffer swap */
                refill_base = local_tx_pool[tx_idx];
                local_tx_pool[tx_idx] = rx_slot_base;

                td->addr = tx_phys;
                td->data = next_tx;
                td->msg0 = 0U;
                td->msg1 = tx_msg1;
                td->msg2 = 0xFFFFU;
                td->msg3 = 0U;
                w_fence();
                td->ctrl = tx_len & 0xFFFFU;

                tx_idx = next_tx;
                b_tx++;
                b_txb += tx_len;
            }

do_refill:
            {
                volatile struct qdma_desc *refill = &rx_ring[rx_head];
                uint32_t next_rx = (rx_head + 1U) & rx_mask;
                refill->addr = refill_base + TUNNEL_BUF_HEADROOM;
                refill->data = next_rx;
                w_fence();
                refill->ctrl = TUNNEL_BUF_LEN;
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
        if (b_drop)    shm->drops_unknown += b_drop;
        shm->rx_ring_idx = rx_tail;
        add64(&shm->rx_bytes_lo, &shm->rx_bytes_hi, b_rxb);
        add64(&shm->busy_cycles_lo, &shm->busy_cycles_hi, c_delta);
        if (burst > max_burst_local) {
            max_burst_local = burst;
            shm->max_burst = max_burst_local;
        }
    }

    /* Cleanly restore QDMA1 IRQ1 + FE IFC + sync tx_pool back to SHM on stop */
    if (ifc_programmed) {
        wr32(FE_IFC_CFG, shm->orig_ifc_cfg);
        for (uint32_t r = 0; r < 7U; r++)
            ifc_clear_rule(IFC_RULE_BASE + r);
    }
    if (irq1_hijacked) {
        /* Drain any remaining TX31 IRQ1 entries before restoring Bank 0 IE0 */
        for (uint32_t i = 0; i < 16U; i++)
            drain_qdma1_irq1();
        wr32(QDMA1_TX31_BLK, orig_tx31_blk);
        wr32(QDMA1_INT_EN0_B0, orig_qdma1_ie0);
    }
    if (own_mode) {
        for (uint32_t i = 0; i < TUNNEL_RING_NDESC; i++)
            shm->tx_pool[i] = local_tx_pool[i];
    }

    shm->heartbeat = hb_local;
    shm->state = 3U;
    io_fence();
    return 0U;
}
