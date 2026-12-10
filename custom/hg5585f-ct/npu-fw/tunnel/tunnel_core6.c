/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AN7581 NPU Core 6 Zero-Copy Pipelined Multi-Protocol Tunnel Firmware (ABI v2)
 *
 *   - Uses kernel-reserved QDMA0 RX17 (256 desc @ 0x84840000, 64B headroom)
 *     and QDMA1 TX31 (256 desc @ 0x84844000 + 256-buf spare pool @ 0x848C8000)
 *     with O(1) zero-copy buffer swap and batched doorbells (up to 32 pkts/burst).
 *   - Supports:
 *       * Generic VXLAN decap (any dynamic custom UDP dst port, zero-copy +strip_len)
 *       * GRETAP decap (IP/47 0x6558, zero-copy +strip_len)
 *       * GRE L3 (IP/47 0x0800) & IPIP (IP/4) decap (in-place 14B Eth header, zero payload copy)
 *       * Inline zero-copy VXLAN encap (in-place -50B inside 64B headroom, zero payload copy!)
 *       * Mailbox encap (VXLAN / GRETAP / GRE / IPIP)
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
#define QDMA1_TX31_BASE    (QDMA1_BASE + 0x0DE0U)
#define QDMA1_TX31_CPU     (QDMA1_BASE + 0x0DE8U)
#define QDMA1_TX31_DMA     (QDMA1_BASE + 0x0DECU)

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

/* Blocking TX helper for interactive mailbox encap (uses TUNNEL_TXBUF_PHYS) */
static int tx31_send_sync(volatile struct tunnel_shm *shm,
                          volatile struct qdma_desc *tx_ring,
                          uint32_t *tx_idx_io, uint32_t tx_mask,
                          uint32_t pkt_phys, uint32_t pkt_len, uint32_t fport)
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

    *tx_idx_io = next;
    shm->tx_ring_idx = next;
    shm->tx_ok++;
    add64(&shm->tx_bytes_lo, &shm->tx_bytes_hi, pkt_len);
    return 1;
}

static void build_vxlan_header(volatile uint8_t *out,
                               volatile struct tunnel_shm *shm,
                               uint32_t inner_len, uint32_t ip_id)
{
    uint32_t ip_total = 20U + 8U + 8U + inner_len;
    uint16_t sport = (uint16_t)(0xC000U | ((shm->encap_vni ^ ip_id) & 0x3FFFU));
    uint16_t dport = (uint16_t)(shm->encap_dport & 0xFFFFU);
    uint16_t udp_len = (uint16_t)(8U + 8U + inner_len);

    /* Outer Eth (14B) */
    copy_bytes(out, shm->encap_outer_eth, 14U);

    /* Outer IPv4 (20B) */
    out[14] = 0x45U;
    out[15] = 0x00U;
    put_be16(out + 16, (uint16_t)ip_total);
    put_be16(out + 18, (uint16_t)ip_id);
    put_be16(out + 20, 0x4000U); /* DF */
    out[22] = 64U;
    out[23] = 17U; /* UDP */
    put_be16(out + 24, 0U);
    put_be32(out + 26, shm->encap_outer_src_ip);
    put_be32(out + 30, shm->encap_outer_dst_ip);
    put_be16(out + 24, ipv4_checksum(out + 14));

    /* Outer UDP (8B, csum=0 per RFC 7348) */
    put_be16(out + 34, sport);
    put_be16(out + 36, dport);
    put_be16(out + 38, udp_len);
    put_be16(out + 40, 0U);

    /* VXLAN (8B) */
    put_be32(out + 42, 0x08000000U);
    put_be32(out + 46, (shm->encap_vni & 0x00FFFFFFU) << 8);
}

static void handle_encap_cmd(volatile struct tunnel_shm *shm,
                             volatile struct qdma_desc *tx_ring,
                             uint32_t *tx_idx_io, uint32_t tx_mask)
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
        build_vxlan_header(out, shm, inner_len, 0x4000U + (shm->encap_ok & 0x3FFFU));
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

    copy_bytes(out + off, shm->encap_inner_buf, inner_len);
    off += inner_len;
    while (off < 60U)
        out[off++] = 0U;

    ok = (uint32_t)tx31_send_sync(shm, tx_ring, tx_idx_io, tx_mask,
                                  TUNNEL_TXBUF_PHYS, off, fport);
    if (ok)
        shm->encap_ok++;
    shm->encap_tx_len = ok ? off : 0U;
    io_fence();
    shm->encap_cmd = cmd | 0x80000000U;
}

static inline int is_configured_vxlan_port(volatile struct tunnel_shm *shm,
                                           uint32_t dport)
{
    uint32_t n = shm->vxlan_port_count;
    if (n > TUNNEL_MAX_VXLAN_PORTS)
        n = TUNNEL_MAX_VXLAN_PORTS;
    for (uint32_t i = 0; i < n; i++) {
        if (shm->vxlan_ports[i] == dport)
            return 1;
    }
    return 0;
}

/*
 * Fast-path zero-copy classifier + in-place transform.
 * Returns 1 if packet should be transmitted at (*tx_phys_out, *tx_len_out, *fport_out).
 * All transforms happen IN-PLACE inside the 2048B RX buffer (with 64B headroom):
 *   - VXLAN decap:  pkt_phys + 50 (0 bytes copied!)
 *   - GRETAP decap: pkt_phys + strip_len (0 bytes copied!)
 *   - GRE/IPIP L3:  write 14B Eth at pkt_phys + strip_len - 14 (0 payload bytes copied!)
 *   - Inline VXLAN encap: write 50B VXLAN at pkt_phys - 50 (inside 64B headroom, 0 payload bytes copied!)
 */
static int classify_and_transform(volatile struct tunnel_shm *shm,
                                  uint32_t pkt_phys, uint32_t rx_len,
                                  uint32_t msg1, uint32_t rx_idx,
                                  uint32_t tx_idx,
                                  uint32_t *tx_phys_out, uint32_t *tx_len_out,
                                  uint32_t *fport_out)
{
    volatile uint8_t *pkt = (volatile uint8_t *)npu_uncached(pkt_phys);
    uint32_t l2_off = 14U;
    uint16_t ethertype;
    uint32_t ihl;
    uint8_t ip_proto;
    uint32_t proto_kind = 0, strip_len = 0, out_len = 0, out_phys = 0;
    uint32_t dport = 0, vni = 0, inner_etype = 0, out_fport = 0;
    uint32_t cfg = shm->cfg_flags;
    uint32_t decap_fport = (cfg & TUNNEL_CFG_TX_EN) ? shm->decap_out_fport : 0U;

    shm->rx_pkts++;
    add64(&shm->rx_bytes_lo, &shm->rx_bytes_hi, rx_len);

    if (rx_len < 34U) {
        shm->drops_unknown++;
        return 0;
    }

    ethertype = get_be16(pkt + 12U);
    if (ethertype == 0x8100U && rx_len >= 38U) {
        l2_off = 18U;
        ethertype = get_be16(pkt + 16U);
    }
    if (ethertype != 0x0800U) {
        shm->drops_unknown++;
        return 0;
    }

    ihl = ((uint32_t)(pkt[l2_off] & 0x0FU)) << 2;
    if (ihl < 20U || l2_off + ihl > rx_len) {
        shm->drops_unknown++;
        return 0;
    }

    ip_proto = pkt[l2_off + 9U];

    /* 1. Inline zero-copy VXLAN ENCAP for matched plain TCP/UDP dport */
    if ((cfg & TUNNEL_CFG_ENCAP_RX_EN) &&
        ip_proto == (uint8_t)shm->encap_match_proto &&
        l2_off + ihl + 4U <= rx_len &&
        get_be16(pkt + l2_off + ihl + 2U) == (uint16_t)shm->encap_match_dport &&
        rx_len <= 1520U) {
        proto_kind = TUNNEL_PROTO_ENCAP_VX;
        dport = shm->encap_dport;
        vni = shm->encap_vni;
        inner_etype = ethertype;
        /* Write 50-byte VXLAN outer header IN-PLACE inside the 64-byte headroom! */
        build_vxlan_header(pkt - 50U, shm, rx_len, 0x4000U + (shm->encap_ok & 0x3FFFU));
        out_phys = pkt_phys - 50U;
        out_len = rx_len + 50U;
        out_fport = shm->encap_fport;
        shm->encap_ok++;
    } else if (ip_proto == 17U && l2_off + ihl + 16U + 14U <= rx_len) {
        /* 2. Generic custom-port VXLAN DECAP (zero-copy!) */
        uint32_t udp_off = l2_off + ihl;
        uint32_t vxlan_off = udp_off + 8U;
        dport = get_be16(pkt + udp_off + 2U);
        if (is_configured_vxlan_port(shm, dport) && (pkt[vxlan_off] & 0x08U)) {
            proto_kind = TUNNEL_PROTO_VXLAN;
            vni = get_be32(pkt + vxlan_off + 4U) >> 8;
            strip_len = vxlan_off + 8U;
            out_len = rx_len - strip_len;
            out_phys = pkt_phys + strip_len;
            out_fport = decap_fport;
            inner_etype = get_be16(pkt + strip_len + 12U);
            shm->decap_vxlan++;
        }
    } else if (ip_proto == 47U && l2_off + ihl + 4U < rx_len) {
        /* 3. GRETAP / GRE L3 DECAP (zero-copy / in-place 14B L2 prepend) */
        uint32_t gre_off = l2_off + ihl;
        uint16_t flags = get_be16(pkt + gre_off);
        uint16_t gre_proto = get_be16(pkt + gre_off + 2U);
        uint32_t gre_len = 4U;
        if (flags & 0x8000U) gre_len += 4U;
        if (flags & 0x2000U) gre_len += 4U;
        if (flags & 0x1000U) gre_len += 4U;
        strip_len = gre_off + gre_len;
        if (strip_len < rx_len) {
            uint32_t inner_len = rx_len - strip_len;
            if (gre_proto == 0x6558U && inner_len >= 14U) {
                proto_kind = TUNNEL_PROTO_GRETAP;
                inner_etype = get_be16(pkt + strip_len + 12U);
                out_phys = pkt_phys + strip_len;
                out_len = inner_len;
                out_fport = decap_fport;
                shm->decap_gretap++;
            } else if (gre_proto == 0x0800U && inner_len >= 20U) {
                proto_kind = TUNNEL_PROTO_GRE;
                inner_etype = 0x0800U;
                /* Write 14B Eth header in-place right before inner IPv4! */
                copy_bytes(pkt + strip_len - 14U, shm->l3_inner_eth, 14U);
                out_phys = pkt_phys + strip_len - 14U;
                out_len = inner_len + 14U;
                if (out_len < 60U) out_len = 60U;
                out_fport = decap_fport;
                shm->decap_gre++;
            }
        }
    } else if (ip_proto == 4U && l2_off + ihl + 20U <= rx_len) {
        /* 4. IPIP DECAP (in-place 14B L2 prepend, zero payload copy!) */
        uint32_t inner_len;
        proto_kind = TUNNEL_PROTO_IPIP;
        strip_len = l2_off + ihl;
        inner_len = rx_len - strip_len;
        inner_etype = 0x0800U;
        copy_bytes(pkt + strip_len - 14U, shm->l3_inner_eth, 14U);
        out_phys = pkt_phys + strip_len - 14U;
        out_len = inner_len + 14U;
        if (out_len < 60U) out_len = 60U;
        out_fport = decap_fport;
        shm->decap_ipip++;
    }

    if (proto_kind == 0U) {
        shm->drops_unknown++;
        return 0;
    }

    /* Record first 16 events only in debug/low-rate to avoid uncached write overhead at 1G+ */
    if (shm->rx_pkts <= TUNNEL_MAX_EVENTS) {
        volatile struct tunnel_event *ev = &shm->events[(shm->rx_pkts - 1U) & (TUNNEL_MAX_EVENTS - 1U)];
        ev->seq = shm->rx_pkts;
        ev->proto = proto_kind;
        ev->rx_len = rx_len;
        ev->inner_len = out_len;
        ev->strip_len = strip_len;
        ev->dport = dport;
        ev->vni = vni;
        ev->outer_src_ip = get_be32(pkt + l2_off + 12U);
        ev->outer_dst_ip = get_be32(pkt + l2_off + 16U);
        ev->inner_ethertype = inner_etype;
        ev->tx_ok = out_fport ? 1U : 0U;
        ev->rx_idx = rx_idx;
        ev->tx_idx = tx_idx;
        ev->crsn_sport = msg1;
    }

    if (!out_fport || out_len < 14U || out_len > 1600U)
        return 0;

    *tx_phys_out = out_phys;
    *tx_len_out = out_len;
    *fport_out = out_fport;
    return 1;
}

__attribute__((section(".text.entry")))
uint32_t _start(uint32_t hart_id, uint32_t arg_addr,
                volatile struct airoha_npu_aux_slot *slot)
{
    uint32_t shm_addr = arg_addr ? arg_addr : TUNNEL_SHM_NPU;
    volatile struct tunnel_shm *shm = (volatile struct tunnel_shm *)shm_addr;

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
    uint32_t rx_reload_ctrl = own_mode ? TUNNEL_BUF_LEN : 0x00000680U;
    int ifc_programmed = 0;

    /* Reset counters (preserve cfg_*, encap_*, and pool_magic/tx_pool!) */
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

    /* Initialize zero-copy spare buffer ownership table once per boot */
    if (own_mode) {
        /* Ensure RX17 SG split (1024B boundary) is disabled for full-MTU frames */
        wr32(QDMA0_RX17_SG_CFG, 0U);
        if (shm->pool_magic != TUNNEL_POOL_MAGIC) {
            for (uint32_t i = 0; i < TUNNEL_RING_NDESC; i++)
                shm->tx_pool[i] = TUNNEL_SPARE_BUF_PHYS + i * TUNNEL_BUF_STRIDE;
            shm->pool_magic = TUNNEL_POOL_MAGIC;
            io_fence();
        }
    }

    if (!own_mode) {
        /* Fallback non-owned PoC mode: find first non-DONE descriptor */
        rx_tail = 0U;
        for (uint32_t i = 0; i < rx_ndesc; i++) {
            uint32_t c = rx_ring[i].ctrl;
            if (!(c & QDMA_DESC_DONE)) {
                rx_tail = i;
                if ((c & 0xFFFFU) >= 256U)
                    rx_reload_ctrl = c & 0xFFFFU;
                break;
            }
        }
    }

    shm->rx_ring_idx = rx_tail;
    shm->tx_ring_idx = tx_idx;

    /* Program FE IFC rules -> forceCPU(17) */
    if (shm->cfg_flags & TUNNEL_CFG_IFC_EN) {
        uint32_t orig_cfg = rd32(FE_IFC_CFG);
        shm->orig_ifc_cfg = orig_cfg;
        uint32_t nports = shm->vxlan_port_count;
        if (nports > TUNNEL_MAX_VXLAN_PORTS)
            nports = TUNNEL_MAX_VXLAN_PORTS;
        for (uint32_t i = 0; i < nports; i++) {
            if (shm->vxlan_ports[i] != 0U)
                ifc_set_rule_rx17(IFC_RULE_BASE + i, 17U, shm->vxlan_ports[i], 1);
        }
        if (shm->cfg_flags & TUNNEL_CFG_GRE_EN)
            ifc_set_rule_rx17(IFC_RULE_BASE + 4U, 47U, 0U, 0);
        if (shm->cfg_flags & TUNNEL_CFG_IPIP_EN)
            ifc_set_rule_rx17(IFC_RULE_BASE + 5U, 4U, 0U, 0);
        if ((shm->cfg_flags & TUNNEL_CFG_ENCAP_RX_EN) &&
            shm->encap_match_proto && shm->encap_match_dport)
            ifc_set_rule_rx17(IFC_RULE_BASE + 6U, shm->encap_match_proto,
                              shm->encap_match_dport, 1);
        wr32(FE_IFC_CFG, orig_cfg | 1U);
        ifc_programmed = 1;
    }

    shm->state = 2U;
    io_fence();

    /* High-speed batched zero-copy polling loop */
    uint32_t hb_local = 0U;
    while (slot->cmd != 2U) {
        if ((++hb_local & 0x3FFU) == 0U)
            shm->heartbeat = hb_local;

        /* Interactive mailbox ENCAP check */
        if (shm->encap_cmd && !(shm->encap_cmd & 0x80000000U))
            handle_encap_cmd(shm, tx_ring, &tx_idx, tx_mask);

        if (own_mode) {
            /* Zero-copy pipelined burst (up to 32 packets per doorbell) */
            uint32_t burst = 0U;
            uint32_t tx_submitted = 0U;
            uint32_t c_start = 0U;

            while (burst < 32U) {
                volatile struct qdma_desc *rd = &rx_ring[rx_tail];
                uint32_t ctrl = rd->ctrl;
                if (!(ctrl & QDMA_DESC_DONE))
                    break;

                if (burst == 0U)
                    c_start = read_mcycle();

                uint32_t len = ctrl & 0xFFFFU;
                uint32_t pkt_phys = rd->addr;
                uint32_t msg1 = rd->msg1;
                uint32_t rx_slot_base = pkt_phys & ~(TUNNEL_BUF_STRIDE - 1U);
                uint32_t tx_phys = 0U, tx_len = 0U, fport = 0U;
                uint32_t refill_base = rx_slot_base;

                if (classify_and_transform(shm, pkt_phys, len, msg1,
                                           rx_tail, tx_idx,
                                           &tx_phys, &tx_len, &fport)) {
                    volatile struct qdma_desc *td = &tx_ring[tx_idx];
                    /* Wait for oldest TX31 slot (usually already DONE=1!) */
                    uint32_t wait_t0 = read_mcycle();
                    int slot_ok = 1;
                    while (!(td->ctrl & QDMA_DESC_DONE)) {
                        if ((uint32_t)(read_mcycle() - wait_t0) > 8800000U) {
                            shm->tx_err++;
                            slot_ok = 0;
                            break;
                        }
                    }
                    if (slot_ok) {
                        uint32_t next_tx = (tx_idx + 1U) & tx_mask;
                        /* O(1) ZERO-COPY BUFFER SWAP */
                        refill_base = shm->tx_pool[tx_idx];
                        shm->tx_pool[tx_idx] = rx_slot_base;

                        td->addr = tx_phys;
                        td->data = next_tx;
                        td->msg0 = 0U;
                        td->msg1 = ((fport & 0xFU) << 20) | (0x7FU << 24);
                        td->msg2 = 0xFFFFU;
                        td->msg3 = 0U;
                        w_fence();
                        td->ctrl = tx_len & 0xFFFFU;

                        tx_idx = next_tx;
                        tx_submitted++;
                        shm->tx_ok++;
                        add64(&shm->tx_bytes_lo, &shm->tx_bytes_hi, tx_len);
                    }
                }

                /* Refill old RX sentinel (rx_head) with free buffer + 64B headroom */
                volatile struct qdma_desc *refill = &rx_ring[rx_head];
                uint32_t next_rx = (rx_head + 1U) & rx_mask;
                refill->tcp_ts_reply = 0U;
                refill->addr = refill_base + TUNNEL_BUF_HEADROOM;
                refill->data = next_rx;
                refill->msg0 = 0U;
                refill->msg1 = 0U;
                refill->msg2 = 0U;
                refill->msg3 = 0U;
                w_fence();
                refill->ctrl = TUNNEL_BUF_LEN;

                rx_head = rx_tail;
                rx_tail = (rx_tail + 1U) & rx_mask;
                burst++;
            }

            if (burst) {
                w_fence();
                if (tx_submitted) {
                    wr32(QDMA1_TX31_CPU, tx_idx);
                    shm->tx_ring_idx = tx_idx;
                }
                wr32(QDMA0_RX17_CPU, rx_head);
                shm->rx_ring_idx = rx_tail;
                if (burst > shm->max_burst)
                    shm->max_burst = burst;
                add64(&shm->busy_cycles_lo, &shm->busy_cycles_hi,
                      (uint32_t)(read_mcycle() - c_start));
            }
        } else if (rx_tail < rx_ndesc - 1U) {
            /* Legacy bounded PoC mode without kernel 998-91 */
            volatile struct qdma_desc *rd = &rx_ring[rx_tail];
            uint32_t ctrl = rd->ctrl;
            if (ctrl & QDMA_DESC_DONE) {
                uint32_t tx_phys = 0U, tx_len = 0U, fport = 0U;
                if (classify_and_transform(shm, rd->addr, ctrl & 0xFFFFU,
                                           rd->msg1, rx_tail, tx_idx,
                                           &tx_phys, &tx_len, &fport)) {
                    tx31_send_sync(shm, tx_ring, &tx_idx, tx_mask,
                                   tx_phys, tx_len, fport);
                }
                rd->ctrl = rx_reload_ctrl;
                io_fence();
                rx_tail++;
                shm->rx_ring_idx = rx_tail;
            }
        }
    }

    /* Cleanly restore FE IFC on graceful stop */
    if (ifc_programmed) {
        wr32(FE_IFC_CFG, shm->orig_ifc_cfg);
        for (uint32_t r = 0; r < 7U; r++)
            ifc_clear_rule(IFC_RULE_BASE + r);
    }

    shm->heartbeat = hb_local;
    shm->state = 3U;
    io_fence();
    return 0U;
}
