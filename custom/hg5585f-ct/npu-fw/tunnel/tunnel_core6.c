/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AN7581 NPU Core 6 Multi-Protocol Tunnel Data-Plane Firmware
 *   - Generic VXLAN (any dynamic custom UDP dst port via FE IFC -> QDMA0 RX17)
 *   - GRETAP (IP/47, ethertype 0x6558) zero-copy decap + encap
 *   - GRE L3 (IP/47, ethertype 0x0800) decap + encap
 *   - IPIP   (IP/4)                    decap + encap
 *   - Direct cross-PSE TX via QDMA1 TX31 -> GDM4(lan1) / GDM1(eth0)
 *
 * Strictly zero .rodata / .data / .bss so hot-reloads via AMP Stub
 * (/sys/kernel/debug/airoha_npu_aux/tunnel_payload) are 100% immune
 * to L1 D-cache staleness.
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

#define QDMA1_BASE         0x1FB56000U
#define QDMA1_TX31_BASE    (QDMA1_BASE + 0x0DE0U)
#define QDMA1_TX31_CPU     (QDMA1_BASE + 0x0DE8U)
#define QDMA1_TX31_DMA     (QDMA1_BASE + 0x0DECU)

#define QDMA_DESC_DONE     0x80000000U
#define QDMA_TX_RING_MASK  1023U /* TX_DSCP_NUM = 1024 */
#define IFC_RULE_BASE      50U   /* Rules 50..53: VXLAN ports, 54: GRE, 55: IPIP */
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

static int qdma1_tx31_send(volatile struct tunnel_shm *shm,
                           volatile struct qdma_desc *tx_ring,
                           uint32_t pkt_phys, uint32_t pkt_len, uint32_t fport)
{
    uint32_t idx = rd32(QDMA1_TX31_CPU) & QDMA_TX_RING_MASK;
    uint32_t next = (idx + 1U) & QDMA_TX_RING_MASK;
    volatile struct qdma_desc *d = &tx_ring[idx];
    uint32_t start = read_mcycle();

    if (pkt_len < 14U || pkt_len > 1600U || fport == 0U)
        return 0;

    /* Ensure slot is free */
    while (!(d->ctrl & QDMA_DESC_DONE)) {
        if ((uint32_t)(read_mcycle() - start) > 8800000U) {
            shm->tx_err++;
            return 0;
        }
    }

    d->addr = pkt_phys;
    d->data = next;
    d->msg0 = 0U; /* chan 0, queue 0 */
    d->msg1 = ((fport & 0xFU) << 20) | (0x7FU << 24);
    d->msg2 = 0xFFFFU;
    d->msg3 = 0U;
    io_fence();
    d->ctrl = pkt_len & 0xFFFFU; /* Clear DONE bit -> hand to QDMA1 */
    io_fence();

    /* Ring TX31 doorbell */
    wr32(QDMA1_TX31_CPU, next);

    /* Wait for DMA completion (< 2 us) so RX/bounce buffer is safe to reuse */
    start = read_mcycle();
    while (!(d->ctrl & QDMA_DESC_DONE)) {
        if ((uint32_t)(read_mcycle() - start) > 8800000U) {
            shm->tx_err++;
            return 0;
        }
    }

    shm->tx_ring_idx = next;
    shm->tx_ok++;
    return 1;
}

static void handle_encap_cmd(volatile struct tunnel_shm *shm,
                             volatile struct qdma_desc *tx_ring)
{
    uint32_t cmd = shm->encap_cmd;
    uint32_t inner_len = shm->encap_inner_len;
    uint32_t fport = shm->encap_fport;
    volatile uint8_t *out = (volatile uint8_t *)TUNNEL_TXBUF_NPU;
    uint32_t off = 0;
    uint32_t ip_total = 0;
    uint8_t ip_proto = 0;
    uint32_t ok = 0;

    if (cmd == 0U || (cmd & 0x80000000U))
        return;

    if (inner_len == 0U || inner_len > 256U || fport == 0U) {
        shm->encap_tx_len = 0;
        io_fence();
        shm->encap_cmd = cmd | 0x80000000U;
        return;
    }

    /* 1. Outer Ethernet (14B) */
    copy_bytes(out, shm->encap_outer_eth, 14U);
    off = 14U;

    /* 2. Outer IPv4 (20B) */
    if (cmd == TUNNEL_PROTO_VXLAN) {
        ip_proto = 17U;
        ip_total = 20U + 8U + 8U + inner_len;
    } else if (cmd == TUNNEL_PROTO_GRETAP || cmd == TUNNEL_PROTO_GRE) {
        ip_proto = 47U;
        ip_total = 20U + 4U + inner_len;
    } else if (cmd == TUNNEL_PROTO_IPIP) {
        ip_proto = 4U;
        ip_total = 20U + inner_len;
    } else {
        shm->encap_cmd = cmd | 0x80000000U;
        return;
    }

    out[off + 0] = 0x45U;
    out[off + 1] = 0x00U;
    put_be16(out + off + 2, (uint16_t)ip_total);
    put_be16(out + off + 4, (uint16_t)(0x4000U + (shm->encap_ok & 0x3FFFU)));
    put_be16(out + off + 6, 0x4000U); /* DF */
    out[off + 8] = 64U;
    out[off + 9] = ip_proto;
    put_be16(out + off + 10, 0U);
    put_be32(out + off + 12, shm->encap_outer_src_ip);
    put_be32(out + off + 16, shm->encap_outer_dst_ip);
    put_be16(out + off + 10, ipv4_checksum(out + off));
    off += 20U;

    /* 3. Tunnel header */
    if (cmd == TUNNEL_PROTO_VXLAN) {
        uint16_t sport = (uint16_t)(0xC000U | (shm->encap_vni & 0x3FFFU));
        uint16_t dport = (uint16_t)(shm->encap_dport & 0xFFFFU);
        uint16_t udp_len = (uint16_t)(8U + 8U + inner_len);
        /* UDP (8B, csum=0 per RFC 7348) */
        put_be16(out + off + 0, sport);
        put_be16(out + off + 2, dport);
        put_be16(out + off + 4, udp_len);
        put_be16(out + off + 6, 0U);
        off += 8U;
        /* VXLAN (8B) */
        put_be32(out + off + 0, 0x08000000U);
        put_be32(out + off + 4, (shm->encap_vni & 0x00FFFFFFU) << 8);
        off += 8U;
    } else if (cmd == TUNNEL_PROTO_GRETAP) {
        put_be16(out + off + 0, 0x0000U);
        put_be16(out + off + 2, 0x6558U); /* TEB / Ethernet */
        off += 4U;
    } else if (cmd == TUNNEL_PROTO_GRE) {
        put_be16(out + off + 0, 0x0000U);
        put_be16(out + off + 2, 0x0800U); /* IPv4 */
        off += 4U;
    }

    /* 4. Inner payload */
    copy_bytes(out + off, shm->encap_inner_buf, inner_len);
    off += inner_len;

    /* Pad to min Ethernet frame 60 bytes */
    while (off < 60U)
        out[off++] = 0U;

    io_fence();
    ok = (uint32_t)qdma1_tx31_send(shm, tx_ring, TUNNEL_TXBUF_PHYS, off, fport);
    if (ok)
        shm->encap_ok++;
    shm->encap_tx_len = ok ? off : 0U;
    io_fence();
    shm->encap_cmd = cmd | 0x80000000U;
}

static int is_configured_vxlan_port(volatile struct tunnel_shm *shm, uint32_t dport)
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

static void process_rx_packet(volatile struct tunnel_shm *shm,
                              volatile struct qdma_desc *tx_ring,
                              uint32_t buf_phys, uint32_t rx_len,
                              uint32_t msg1, uint32_t rx_idx)
{
    const volatile uint8_t *pkt = (const volatile uint8_t *)npu_uncached(buf_phys);
    uint32_t l2_off = 14U;
    uint16_t ethertype;
    uint32_t ihl;
    uint8_t ip_proto;
    uint32_t outer_src, outer_dst;
    uint32_t proto_kind = 0, strip_len = 0, inner_len = 0;
    uint32_t dport = 0, vni = 0, inner_etype = 0;
    int tx_sent = 0;
    uint32_t tx_fport = (shm->cfg_flags & TUNNEL_CFG_TX_EN) ? shm->decap_out_fport : 0U;

    shm->rx_pkts++;
    if (rx_len < 34U) {
        shm->drops_unknown++;
        return;
    }

    ethertype = get_be16(pkt + 12U);
    if (ethertype == 0x8100U && rx_len >= 38U) {
        l2_off = 18U;
        ethertype = get_be16(pkt + 16U);
    }
    if (ethertype != 0x0800U) {
        shm->drops_unknown++;
        return;
    }

    ihl = ((uint32_t)(pkt[l2_off] & 0x0FU)) << 2;
    if (ihl < 20U || l2_off + ihl > rx_len) {
        shm->drops_unknown++;
        return;
    }

    ip_proto = pkt[l2_off + 9U];
    outer_src = get_be32(pkt + l2_off + 12U);
    outer_dst = get_be32(pkt + l2_off + 16U);

    if (ip_proto == 17U && l2_off + ihl + 16U + 14U <= rx_len) {
        uint32_t udp_off = l2_off + ihl;
        uint32_t vxlan_off = udp_off + 8U;
        dport = get_be16(pkt + udp_off + 2U);
        if (is_configured_vxlan_port(shm, dport) && (pkt[vxlan_off] & 0x08U)) {
            proto_kind = TUNNEL_PROTO_VXLAN;
            vni = get_be32(pkt + vxlan_off + 4U) >> 8;
            strip_len = vxlan_off + 8U;
            inner_len = rx_len - strip_len;
            inner_etype = get_be16(pkt + strip_len + 12U);
            shm->decap_vxlan++;
            /* TRUE ZERO-COPY TX: submit buf_phys + strip_len directly! */
            if (tx_fport && inner_len >= 14U)
                tx_sent = qdma1_tx31_send(shm, tx_ring, buf_phys + strip_len,
                                          inner_len, tx_fport);
        }
    } else if (ip_proto == 47U && l2_off + ihl + 4U < rx_len) {
        uint32_t gre_off = l2_off + ihl;
        uint16_t flags = get_be16(pkt + gre_off);
        uint16_t gre_proto = get_be16(pkt + gre_off + 2U);
        uint32_t gre_len = 4U;
        if (flags & 0x8000U) gre_len += 4U; /* C (checksum+reserved) */
        if (flags & 0x2000U) gre_len += 4U; /* K (key) */
        if (flags & 0x1000U) gre_len += 4U; /* S (sequence) */
        strip_len = gre_off + gre_len;
        if (strip_len < rx_len) {
            inner_len = rx_len - strip_len;
            if (gre_proto == 0x6558U && inner_len >= 14U) {
                proto_kind = TUNNEL_PROTO_GRETAP;
                inner_etype = get_be16(pkt + strip_len + 12U);
                shm->decap_gretap++;
                /* TRUE ZERO-COPY TX for GRETAP Ethernet frame! */
                if (tx_fport)
                    tx_sent = qdma1_tx31_send(shm, tx_ring, buf_phys + strip_len,
                                              inner_len, tx_fport);
            } else if (gre_proto == 0x0800U && inner_len >= 20U) {
                proto_kind = TUNNEL_PROTO_GRE;
                inner_etype = 0x0800U;
                shm->decap_gre++;
                if (tx_fport && inner_len <= 1500U) {
                    volatile uint8_t *out = (volatile uint8_t *)TUNNEL_TXBUF_NPU;
                    copy_bytes(out, shm->l3_inner_eth, 14U);
                    copy_bytes(out + 14U, pkt + strip_len, inner_len);
                    uint32_t tx_len = 14U + inner_len;
                    while (tx_len < 60U) out[tx_len++] = 0U;
                    io_fence();
                    tx_sent = qdma1_tx31_send(shm, tx_ring, TUNNEL_TXBUF_PHYS,
                                              tx_len, tx_fport);
                }
            }
        }
    } else if (ip_proto == 4U && l2_off + ihl + 20U <= rx_len) {
        proto_kind = TUNNEL_PROTO_IPIP;
        strip_len = l2_off + ihl;
        inner_len = rx_len - strip_len;
        inner_etype = 0x0800U;
        shm->decap_ipip++;
        if (tx_fport && inner_len <= 1500U) {
            volatile uint8_t *out = (volatile uint8_t *)TUNNEL_TXBUF_NPU;
            copy_bytes(out, shm->l3_inner_eth, 14U);
            copy_bytes(out + 14U, pkt + strip_len, inner_len);
            uint32_t tx_len = 14U + inner_len;
            while (tx_len < 60U) out[tx_len++] = 0U;
            io_fence();
            tx_sent = qdma1_tx31_send(shm, tx_ring, TUNNEL_TXBUF_PHYS,
                                      tx_len, tx_fport);
        }
    }

    if (proto_kind == 0U) {
        shm->drops_unknown++;
        return;
    }

    /* Record telemetry event */
    uint32_t ev_slot = (shm->rx_pkts - 1U) & (TUNNEL_MAX_EVENTS - 1U);
    volatile struct tunnel_event *ev = &shm->events[ev_slot];
    ev->seq = shm->rx_pkts;
    ev->proto = proto_kind;
    ev->rx_len = rx_len;
    ev->inner_len = inner_len;
    ev->strip_len = strip_len;
    ev->dport = dport;
    ev->vni = vni;
    ev->outer_src_ip = outer_src;
    ev->outer_dst_ip = outer_dst;
    ev->inner_ethertype = inner_etype;
    ev->tx_ok = (uint32_t)tx_sent;
    ev->rx_idx = rx_idx;
    ev->tx_idx = shm->tx_ring_idx;
    ev->crsn_sport = msg1;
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
    uint32_t rx_idx = 0;
    uint32_t rx_reload_ctrl = 0x00000680U;
    int ifc_programmed = 0;

    /* Reset status counters (preserve ARM64 cfg_* and encap_* fields!) */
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
    shm->tx_ring_idx = rd32(QDMA1_TX31_CPU) & QDMA_TX_RING_MASK;

    if (rx_ndesc == 0U || rx_base_phys == 0U || tx_base_phys == 0U) {
        shm->state = 0xDEAD0001U;
        return 0xDEAD0001U;
    }

    /* Find first non-DONE descriptor in RX17 (skips any earlier PoC frames) */
    for (uint32_t i = 0; i < rx_ndesc; i++) {
        uint32_t c = rx_ring[i].ctrl;
        if (!(c & QDMA_DESC_DONE)) {
            rx_idx = i;
            if ((c & 0xFFFFU) >= 256U)
                rx_reload_ctrl = c & 0xFFFFU;
            break;
        }
    }
    shm->rx_ring_idx = rx_idx;

    /* Optionally program FE IFC rules -> forceCPU(17) */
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
        wr32(FE_IFC_CFG, orig_cfg | 1U);
        ifc_programmed = 1;
    }

    shm->state = 2U;
    io_fence();

    /* Main zero-copy polling loop */
    while (slot->cmd != 2U) {
        shm->heartbeat++;

        /* 1. Check interactive ENCAP request from ARM64 */
        if (shm->encap_cmd && !(shm->encap_cmd & 0x80000000U))
            handle_encap_cmd(shm, tx_ring);

        /* 2. Poll QDMA0 RX17 for incoming tunnel packets */
        if (rx_idx < rx_ndesc - 1U || (shm->cfg_flags & TUNNEL_CFG_OWN_RX17)) {
            volatile struct qdma_desc *rd = &rx_ring[rx_idx];
            uint32_t ctrl = rd->ctrl;
            if (ctrl & QDMA_DESC_DONE) {
                uint32_t len = ctrl & 0xFFFFU;
                uint32_t addr = rd->addr;
                uint32_t msg1 = rd->msg1;

                process_rx_packet(shm, tx_ring, addr, len, msg1, rx_idx);

                /* Recycle descriptor ctrl; only advance CPU_IDX if exclusively owned */
                rd->ctrl = rx_reload_ctrl;
                io_fence();
                if (shm->cfg_flags & TUNNEL_CFG_OWN_RX17) {
                    wr32(QDMA0_RX17_CPU, rx_idx);
                    rx_idx = (rx_idx + 1U) % rx_ndesc;
                } else {
                    rx_idx++;
                }
                shm->rx_ring_idx = rx_idx;
            }
        }
    }

    /* Cleanly restore FE IFC on graceful stop */
    if (ifc_programmed) {
        wr32(FE_IFC_CFG, shm->orig_ifc_cfg);
        for (uint32_t r = 0; r < 6U; r++)
            ifc_clear_rule(IFC_RULE_BASE + r);
    }

    shm->state = 3U;
    io_fence();
    return 0U;
}
