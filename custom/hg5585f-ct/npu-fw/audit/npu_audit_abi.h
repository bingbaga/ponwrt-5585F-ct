#ifndef NPU_AUDIT_ABI_H
#define NPU_AUDIT_ABI_H

#ifdef NPU_AUX_H
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
#else
#include <stdint.h>
#endif

#define NPU_AUDIT_MAGIC			0x4e505541U /* "NPUA" */
#define NPU_AUDIT_ABI_VERSION		4U

#define NPU_AUDIT_SHM_PHYS		0x84520000U
#define NPU_AUDIT_SHM_UNCACHED		0x44520000U

#define NPU_AUDIT_RX16_Q0_DESC_PHYS	0x84620000U
#define NPU_AUDIT_RX16_Q0_BUF_PHYS	0x84628000U
#define NPU_AUDIT_RX16_Q0_NDESC		256U

#define NPU_AUDIT_RX16_Q1_DESC_PHYS	0x846a8000U
#define NPU_AUDIT_RX16_Q1_BUF_PHYS	0x846b0000U
#define NPU_AUDIT_RX16_Q1_NDESC		128U

#define NPU_AUDIT_RX_BUF_SIZE		2048U

/* SHM layout offsets (within 1 MiB at 0x84520000 / 0x44520000) */
#define NPU_AUDIT_OFF_HDR		0x00000U
#define NPU_AUDIT_OFF_SRAM_LOCK		0x00040U /* matches kernel 0x520040 */
#define NPU_AUDIT_OFF_STATS		0x00050U
#define NPU_AUDIT_OFF_RINGS		0x00100U
#define NPU_AUDIT_OFF_CLIENTS		0x00200U
#define NPU_AUDIT_OFF_ALERTS		0x01000U
#define NPU_AUDIT_OFF_L7_EVENTS		0x04000U
#define NPU_AUDIT_OFF_FOE_PKT_CNT	0x18000U /* 32768 bytes (Core 5) */
#define NPU_AUDIT_OFF_FOE_SIG		0x20000U /* 32768 * 2 bytes (Core 5) */
#define NPU_AUDIT_OFF_SEEN_SIG		0x30000U /* 32768 * 2 bytes (Core 4) */
#define NPU_AUDIT_OFF_CLIENT_SETS	0x40000U /* Core 4 per-client port/ip sets */
/* ABI v4: real per-client traffic aggregated by Core 4 from kernel flow records */
#define NPU_AUDIT_OFF_CLIENT_TRAFFIC	0x43400U /* 64 clients * 32 bytes */
#define NPU_AUDIT_OFF_CLIENT_PORTS	0x44000U /* 64 clients * NPU_AUDIT_PORTS_PER_CLIENT * 16 bytes */
#define NPU_AUDIT_OFF_CORE6_HDR		0x4f000U
#define NPU_AUDIT_OFF_RULES		0x50000U
#define NPU_AUDIT_OFF_RULE_HITS		0x54000U
#define NPU_AUDIT_OFF_RISK		0x58000U
#define NPU_AUDIT_OFF_OAF_DB		0x60000U
#define NPU_AUDIT_OFF_EVENT_CLASS	0xC0000U
#define NPU_AUDIT_OFF_OAF_TELEM		0xC2000U
#define NPU_AUDIT_OFF_OAF_APP_COUNTS	0xC3000U
#define NPU_AUDIT_OFF_HTTP_TARGETS	0xD0000U

#define NPU_AUDIT_MAX_CLIENTS		64U
#define NPU_AUDIT_ALERT_CAP		128U
#define NPU_AUDIT_L7_CAP		512U
#define NPU_AUDIT_FOE_MAX		32768U
#define NPU_AUDIT_FOE_SRAM_MAX		16384U
#define NPU_AUDIT_MAX_RULES		64U
#define NPU_AUDIT_RULE_HIT_CAP		128U

#define NPU_AUDIT_CLIENT_SET_CAP	32U
#define NPU_AUDIT_PORTS_PER_CLIENT	16U

/* Kernel -> Core 4 flow records live outside the 1 MiB SHM, in free NPU
 * reserved DRAM above the Core 6 tunnel spare pool (0x848c8000..0x84947fff),
 * keeping 0x84700000 exclusively for the TUN3 tunnel_core6 payload. */
#define NPU_AUDIT_FLOW_REC_PHYS		0x84980000U
#define NPU_AUDIT_FLOW_REC_UNCACHED	0x44980000U
#define NPU_AUDIT_FLOW_REC_MAGIC	0x4e504652U /* "NPFR" */
#define NPU_AUDIT_FLOW_REC_CAP		4096U

struct npu_audit_flow_rec_hdr {
	uint32_t magic;
	uint32_t count;    /* records following this header */
	uint32_t seq;      /* odd while the kernel is writing, even when stable */
	uint32_t walk_ms;
};

struct npu_audit_flow_rec {
	uint32_t client_ip; /* host byte order LAN host */
	uint32_t tx_bytes;  /* upload delta since the previous walk */
	uint32_t rx_bytes;  /* download delta since the previous walk */
	uint32_t key;       /* proto << 24 | dport << 8 */
};

struct npu_audit_client_traffic {
	uint32_t tx_lo, tx_hi, rx_lo, rx_hi;       /* cumulative LAN host upload/download */
	uint32_t tcp_lo, tcp_hi, udp_lo, udp_hi;   /* cumulative TCP / UDP (both directions) */
};

struct npu_audit_client_port {
	uint32_t tx_bytes, rx_bytes; /* cumulative per (proto, dport) */
	uint16_t dport;
	uint8_t proto;
	uint8_t flags;
	uint32_t reserved;
};

/* L7 event types */
#define NPU_AUDIT_L7_NONE		0U
#define NPU_AUDIT_L7_TLS_SNI		1U
#define NPU_AUDIT_L7_HTTP_HOST		2U
#define NPU_AUDIT_L7_DNS_QUERY		3U
#define NPU_AUDIT_L7_QUIC_INIT		4U
#define NPU_AUDIT_L7_SAMPLE		5U
#define NPU_AUDIT_L7_QUIC_SNI		6U
/* TLS handshake without a server name: classified by ALPN and port. */
#define NPU_AUDIT_L7_TLS_NO_SNI		7U
/* SubjectAltName of a plaintext TLS 1.2 server certificate. */
#define NPU_AUDIT_L7_TLS_CERT		8U
/* ALPN negotiated by the client, in flags bits 16..20. */
#define NPU_AUDIT_L7_FLAG_ALPN_SHIFT	16
#define NPU_AUDIT_L7_FLAG_ALPN_MASK	0x001f0000U
/* User-Ageny the client, in flags bits 16..20. */
#define NPU_AUDIT_L7_FLAG_ALPN_SHIFT	16
#define NPU_AUDIT_L7_FLAG_ALPN_MASK	0x001f0000U
/* User-Agent family of an HTTP request, in flags bits 21..25. */
#define NPU_AUDIT_L7_FLAG_UA_SHIFT	21
#define NPU_AUDIT_L7_FLAG_UA_MASK		0x03e00000U

#define NPU_AUDIT_L7_FLAG_SNI_DECRYPTED	0x00000001U
#define NPU_AUDIT_L7_FLAG_PLEN_SHIFT	8U
#define NPU_AUDIT_L7_FLAG_PLEN_MASK	0x1f00U

/* Anomaly alert types */
#define NPU_AUDIT_ALERT_PORT_SCAN	1U
#define NPU_AUDIT_ALERT_HIGH_FANOUT	2U
#define NPU_AUDIT_ALERT_FLOW_FLOOD	3U

/* Core runtime states */
#define NPU_AUDIT_STATE_OFF		0U
#define NPU_AUDIT_STATE_INIT		1U
#define NPU_AUDIT_STATE_RUNNING		2U
#define NPU_AUDIT_STATE_STOPPED		3U
#define NPU_AUDIT_STATE_ERROR		4U

/* Default thresholds */
#define NPU_AUDIT_DEF_MAX_SAMPLE_PKTS	8U
#define NPU_AUDIT_MAX_SAMPLE_PKTS	63U
#define NPU_AUDIT_DEF_PORT_SCAN_THRESH	20U
#define NPU_AUDIT_DEF_FANOUT_THRESH	30U
#define NPU_AUDIT_DEF_FLOW_FLOOD_THRESH	128U
#define NPU_AUDIT_DEF_WINDOW_MS		5000U
#define NPU_AUDIT_DEF_COOLDOWN_MS	10000U

/* Offset 0x00000 (64 bytes) */
struct npu_audit_hdr {
	uint32_t magic;
	uint32_t version;
	uint32_t ctrl_flags;
	uint32_t max_sample_pkts;
	uint32_t port_scan_thresh;
	uint32_t fanout_thresh;
	uint32_t flow_flood_thresh;
	uint32_t window_ms;
	uint32_t core4_state;
	uint32_t core5_state;
	uint32_t core4_heartbeat;
	uint32_t core5_heartbeat;
	uint32_t core4_scans;
	uint32_t core5_polls;
	uint32_t core4_error;
	uint32_t core5_error;
};

/* Offset 0x00040 (16 bytes) - shared Peterson lock with kernel airoha_ppe.c */
struct npu_audit_sram_lock {
	uint32_t arm_want;
	uint32_t npu_want;
	uint32_t turn;
	uint32_t npu_active;
};

/* Offset 0x00050 (176 bytes) */
struct npu_audit_stats {
	uint32_t rx16_pkts;
	uint32_t rx16_crsn_dpi;
	uint32_t rx16_other;
	uint32_t rx16_drops;
	uint32_t dpi_clears_ok;
	uint32_t dpi_clears_sram;
	uint32_t dpi_clears_dram;
	uint32_t dpi_clear_busy;
	uint32_t l7_tls;
	uint32_t l7_http;
	uint32_t l7_dns;
	uint32_t l7_quic;
	uint32_t l7_other;
	uint32_t rx16_q0_dma;
	uint32_t rx16_q0_cpu;
	uint32_t rx16_q1_dma;
	uint32_t rx16_q1_cpu;
	uint32_t foe_bound_total;
	uint32_t foe_v4_bound;
	uint32_t foe_v6_bound;
	uint32_t foe_dpi_marked;
	uint32_t active_clients;
	uint32_t alerts_total;
	uint32_t foe_tb_base;
	uint32_t gdm_rx_pkts[4];
	uint32_t gdm_tx_pkts[4];
	uint32_t gdm_rx_bytes[4];
	uint32_t gdm_tx_bytes[4];
	uint32_t uptime_ms;
	uint32_t reserved[3];
};

/* Offset 0x00100 (64 bytes) */
struct npu_audit_ring_meta {
	uint32_t l7_write_idx;
	uint32_t l7_read_idx;
	uint32_t l7_capacity;
	uint32_t l7_overflow;
	uint32_t alert_write_idx;
	uint32_t alert_read_idx;
	uint32_t alert_capacity;
	uint32_t alert_overflow;
	uint32_t client_count;
	uint32_t client_capacity;
	uint32_t client_generation;
	uint32_t rule_hit_write_idx;
	uint32_t rule_hit_read_idx;
	uint32_t rule_hit_capacity;
	uint32_t rule_hit_overflow;
	uint32_t reserved0;
};

/* Offset 0x00200 (64 * 48 = 3072 bytes) */
struct npu_audit_client {
	uint32_t ip_hbo; /* IPv4 host byte order (matches PPE orig_tuple.src_ip) */
	uint32_t active_flows;
	uint32_t new_flows_win;
	uint32_t uniq_dports;
	uint32_t uniq_dips;
	uint32_t last_seen_ms;
	uint32_t window_start_ms;
	uint32_t alert_mask;
	uint32_t cooldown_ms[3];
	uint32_t reserved;
};

/* Offset 0x01000 (128 * 64 = 8192 bytes) */
struct npu_audit_alert {
	uint32_t seq;
	uint32_t ts_ms;
	uint32_t alert_type;
	uint32_t proto;
	uint32_t client_ip;
	uint32_t metric_val;
	uint32_t threshold;
	uint32_t sample_dst_ip;
	uint32_t sample_dst_port;
	uint32_t active_flows;
	uint32_t reserved[6];
};

/* Offset 0x04000 (512 * 160 = 81920 bytes) */
struct npu_audit_l7_event {
	uint32_t seq;
	uint32_t ts_ms;
	uint16_t qdma_id;
	uint16_t foe_hash;
	uint8_t crsn;
	uint8_t sport;
	uint8_t proto_l4;
	uint8_t l7_type;
	uint16_t pkt_len;
	uint8_t ip_ver;
	uint8_t dpi_cleared;
	uint32_t flags;
	uint32_t src_ip[4];
	uint32_t dst_ip[4];
	uint16_t src_port;
	uint16_t dst_port;
	uint16_t aux_u16;
	uint16_t host_len;
	char host[80];
	uint8_t payload_head[16];
};

/* Core 4 per-client fixed-size unique sets in uncached SHM at 0x40000 */
struct npu_audit_client_set {
	uint16_t dports[NPU_AUDIT_CLIENT_SET_CAP];
	uint32_t dips[NPU_AUDIT_CLIENT_SET_CAP];
	uint32_t active_acc;
	uint32_t sample_dip;
	uint32_t sample_dport;
	uint32_t reserved;
};

/* Dedicated Core 6 state/control block at 0x4f000 (64 bytes). */
struct npu_audit_core6_hdr {
	uint32_t core6_state;
	uint32_t core6_heartbeat;
	uint32_t core6_loops;
	uint32_t core6_error;
	uint32_t rules_gen;
	uint32_t rules_active;
	uint32_t l7_cursor;
	uint32_t alert_cursor;
	uint32_t last_decay_ms;
	uint32_t rule_hits_total;
	uint32_t reserved[6];
};

#define NPU_AUDIT_RULE_DOMAIN_SUFFIX 1U
#define NPU_AUDIT_RULE_DOMAIN_EXACT  2U
#define NPU_AUDIT_RULE_DST_IP        3U
#define NPU_AUDIT_RULE_DST_PORT      4U
#define NPU_AUDIT_RULE_SEV_LOW       1U
#define NPU_AUDIT_RULE_SEV_MED       2U
#define NPU_AUDIT_RULE_SEV_HIGH      3U

/* Rule records are fixed at 120 bytes so the table is cache/index friendly. */
struct npu_audit_rule {
	uint32_t enabled;
	uint32_t type;
	uint32_t severity;
	uint32_t port;
	uint32_t ip;
	uint32_t mask;
	uint32_t match_count;
	uint32_t reserved;
	char domain[88];
};

/* Rule hit records are fixed at 112 bytes. */
struct npu_audit_rule_hit {
	uint32_t seq;
	uint32_t ts_ms;
	uint32_t rule_idx;
	uint32_t severity;
	uint32_t client_ip;
	uint32_t event_seq;
	uint32_t dst_ip;
	uint32_t dst_port;
	char host[80];
};

/* Byte scores, saturating 16-bit counters and 32-bit decay timestamps (832 bytes). */
struct npu_audit_risk {
	uint8_t score[NPU_AUDIT_MAX_CLIENTS];
	uint16_t port_scan[NPU_AUDIT_MAX_CLIENTS];
	uint16_t high_fanout[NPU_AUDIT_MAX_CLIENTS];
	uint16_t flow_flood[NPU_AUDIT_MAX_CLIENTS];
	uint16_t watch_hits[NPU_AUDIT_MAX_CLIENTS];
	uint32_t last_ms[NPU_AUDIT_MAX_CLIENTS];
};

#define NPU_AUDIT_OAF_DB_MAX		0x60000U
#define NPU_OAF_DB_MAGIC		0x4446414fU
#define NPU_OAF_DB_VERSION		1U
#define NPU_OAF_SOURCE_DB		1U
#define NPU_OAF_SOURCE_CFG		2U
#define NPU_OAF_MAX_CATS		32U
#define NPU_OAF_MAX_APPS		1024U
#define NPU_OAF_MAX_RULES		4096U
#define NPU_OAF_TOP_CAP			64U
#define NPU_OAF_EDGE_CAP		128U
#define NPU_OAF_UNCLASSIFIED		0xffffU
#define NPU_OAF_DOMAIN_SUFFIX		1U
#define NPU_OAF_DOMAIN_WILDCARD		2U
#define NPU_OAF_PORT_SIG		3U
#define NPU_OAF_HTTP_URL		4U
#define NPU_OAF_HTTP_URL_SUFFIX		5U
#define NPU_OAF_HTTP_URL_WILDCARD	6U
/* Software first-packet channel (additive, ABI v3). The ARM tap publishes
 * raw slow-path frames here and Core 5 parses them with the RX16 engine, so
 * ClientHello / DNS / QUIC Initial packets that precede FOE binding are seen. */
#define NPU_AUDIT_OFF_SW_META		0xDF000U
#define NPU_AUDIT_OFF_SW_RAW		0xE0000U
#define NPU_AUDIT_SW_RAW_CAP		48U
#define NPU_AUDIT_SW_FRAME_MAX		2560U
#define NPU_AUDIT_SW_MAGIC		0x53574131U /* "SWA1" */
#define NPU_AUDIT_SW_QDMA_ID		2U
/* Recent first-packet events, used by Core 5 to publish one event per
 * flow, protocol and name while the tap re-publishes a growing stream. */
#define NPU_AUDIT_OFF_SW_EVENTS	(NPU_AUDIT_OFF_SW_META + 32U)
#define NPU_AUDIT_SW_EVENT_CAP		64U
#define NPU_AUDIT_SW_EVENT_WINDOW_MS	3000U

struct npu_audit_sw_slot {
	uint32_t len;		/* frame length, 0 while the slot is being filled */
	uint32_t flags;
	uint8_t frame[NPU_AUDIT_SW_FRAME_MAX];
	uint8_t reserved[56];
};

struct npu_audit_sw_meta {
	uint32_t magic;
	uint32_t version;	/* NPU_AUDIT_ABI_VERSION */
	uint32_t write_idx;	/* producer: ARM tap, monotonically increasing */
	uint32_t read_idx;	/* consumer: Core 5 */
	uint32_t injected;
	uint32_t dropped;
	uint32_t parsed;
	uint32_t events;
};

#define NPU_AUDIT_HTTP_TARGET_MAX	128U

struct npu_oaf_db_hdr {
	uint32_t magic, version, flags, crc32;
	uint32_t total_bytes, gen, cat_count, app_count, rule_count;
	uint32_t cats_off, apps_off, rules_off, strings_off, strings_size;
	uint32_t source_flags, reserved;
};

struct npu_oaf_cat {
	uint16_t cat_id, reserved;
	uint32_t name_off;
	char name[32];
};

struct npu_oaf_app {
	uint32_t app_id;
	uint16_t cat_idx, flags;
	char name[40];
};

struct npu_oaf_rule {
	uint16_t app_idx;
	uint8_t proto, match_kind;
	uint16_t sport_min, sport_max, dport_min, dport_max;
	uint32_t str_off;
	uint16_t str_len;
	uint8_t sig_count, url_len;
	uint8_t sig_off[4], sig_val[4];
};

struct npu_audit_event_class {
	uint32_t event_seq;
	uint16_t app_idx, cat_idx;
};

struct npu_audit_http_target {
	uint32_t len;
	char text[NPU_AUDIT_HTTP_TARGET_MAX];
};

struct npu_oaf_app_count {
	uint32_t hits, bytes_lo, bytes_hi;
};

struct npu_oaf_top_app {
	uint16_t app_idx, cat_idx;
	uint32_t hits, bytes_lo, bytes_hi;
};

struct npu_oaf_edge {
	uint32_t client_ip;
	uint16_t app_idx, cat_idx;
	uint32_t hits, bytes_lo;
};

struct npu_audit_oaf_telem {
	uint32_t classified_events, unclassified_events, active_oaf_gen, edge_count;
	uint32_t cat_hits[NPU_OAF_MAX_CATS];
	uint32_t cat_bytes_lo[NPU_OAF_MAX_CATS], cat_bytes_hi[NPU_OAF_MAX_CATS];
	/* ABI v4: real bytes per category from kernel flow records (port rules) */
	uint32_t cat_tx_lo[NPU_OAF_MAX_CATS], cat_tx_hi[NPU_OAF_MAX_CATS];
	uint32_t cat_rx_lo[NPU_OAF_MAX_CATS], cat_rx_hi[NPU_OAF_MAX_CATS];
	struct npu_oaf_top_app top_apps[NPU_OAF_TOP_CAP];
	struct npu_oaf_edge sankey_edges[NPU_OAF_EDGE_CAP];
	uint32_t seq;
};

static inline int npu_oaf_layout_valid(const struct npu_oaf_db_hdr *db)
{
	return db->magic == NPU_OAF_DB_MAGIC && db->version == NPU_OAF_DB_VERSION &&
	       db->total_bytes >= sizeof(*db) && db->total_bytes <= NPU_AUDIT_OAF_DB_MAX &&
	       db->cat_count <= NPU_OAF_MAX_CATS && db->app_count <= NPU_OAF_MAX_APPS &&
	       db->rule_count <= NPU_OAF_MAX_RULES && db->cats_off == sizeof(*db) &&
	       db->apps_off == db->cats_off + db->cat_count * sizeof(struct npu_oaf_cat) &&
	       db->rules_off == db->apps_off + db->app_count * sizeof(struct npu_oaf_app) &&
	       db->strings_off == db->rules_off + db->rule_count * sizeof(struct npu_oaf_rule) &&
	       db->strings_off <= db->total_bytes && db->strings_size == db->total_bytes - db->strings_off;
}

#ifdef __STDC_VERSION__
_Static_assert(sizeof(struct npu_audit_hdr) == 64, "hdr size");
_Static_assert(sizeof(struct npu_audit_sram_lock) == 16, "lock size");
_Static_assert(sizeof(struct npu_audit_stats) == 176, "stats size");
_Static_assert(sizeof(struct npu_audit_ring_meta) == 64, "ring meta size");
_Static_assert(sizeof(struct npu_audit_client) == 48, "client size");
_Static_assert(sizeof(struct npu_audit_alert) == 64, "alert size");
_Static_assert(sizeof(struct npu_audit_l7_event) == 160, "l7 event size");
_Static_assert(__builtin_offsetof(struct npu_audit_l7_event, host) == 64, "l7 host offset");
_Static_assert(__builtin_offsetof(struct npu_audit_l7_event, payload_head) == 144, "l7 payload offset");
_Static_assert(sizeof(struct npu_audit_client_set) == 208, "client set size");
_Static_assert(sizeof(struct npu_audit_flow_rec_hdr) == 16, "flow rec hdr size");
_Static_assert(sizeof(struct npu_audit_flow_rec) == 16, "flow rec size");
_Static_assert(sizeof(struct npu_audit_client_traffic) == 32, "client traffic size");
_Static_assert(sizeof(struct npu_audit_client_port) == 16, "client port size");
_Static_assert(sizeof(struct npu_audit_core6_hdr) == 64, "core6 hdr size");
_Static_assert(sizeof(struct npu_audit_rule) == 120, "rule size");
_Static_assert(sizeof(struct npu_audit_rule_hit) == 112, "rule hit size");
_Static_assert(sizeof(struct npu_audit_risk) == 832, "risk size");
_Static_assert(sizeof(struct npu_oaf_db_hdr) == 64, "oaf header size");
_Static_assert(sizeof(struct npu_oaf_cat) == 40, "oaf category size");
_Static_assert(sizeof(struct npu_oaf_app) == 48, "oaf app size");
_Static_assert(sizeof(struct npu_oaf_rule) == 28, "oaf rule size");
_Static_assert(sizeof(struct npu_audit_event_class) == 8, "event class size");
_Static_assert(sizeof(struct npu_audit_http_target) == 132, "http target size");
_Static_assert(sizeof(struct npu_audit_sw_slot) == 2624, "sw slot size");
_Static_assert(sizeof(struct npu_audit_sw_meta) == 32, "sw meta size");
_Static_assert(NPU_AUDIT_OFF_HTTP_TARGETS + 128U * sizeof(struct npu_audit_http_target) <= NPU_AUDIT_OFF_SW_META, "sw meta overlap");
_Static_assert(NPU_AUDIT_OFF_SW_META + sizeof(struct npu_audit_sw_meta) <= NPU_AUDIT_OFF_SW_EVENTS, "sw events overlap");
_Static_assert(NPU_AUDIT_OFF_SW_EVENTS + NPU_AUDIT_SW_EVENT_CAP * 8U <= NPU_AUDIT_OFF_SW_RAW, "sw raw overlap");
_Static_assert(NPU_AUDIT_OFF_SW_RAW + NPU_AUDIT_SW_RAW_CAP * sizeof(struct npu_audit_sw_slot) <= 0x100000U, "sw ring exceeds SHM");
_Static_assert(sizeof(struct npu_oaf_app_count) == 12, "oaf app count size");
_Static_assert(sizeof(struct npu_oaf_top_app) == 16, "oaf top app size");
_Static_assert(sizeof(struct npu_oaf_edge) == 16, "oaf edge size");
_Static_assert(sizeof(struct npu_audit_oaf_telem) == 3988, "oaf telemetry size");
_Static_assert(NPU_AUDIT_OFF_CLIENT_SETS + NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client_set) <= NPU_AUDIT_OFF_CLIENT_TRAFFIC, "client sets overlap");
_Static_assert(NPU_AUDIT_OFF_CLIENT_TRAFFIC + NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client_traffic) <= NPU_AUDIT_OFF_CLIENT_PORTS, "client traffic overlap");
_Static_assert(NPU_AUDIT_OFF_CLIENT_PORTS + NPU_AUDIT_MAX_CLIENTS * NPU_AUDIT_PORTS_PER_CLIENT * sizeof(struct npu_audit_client_port) <= NPU_AUDIT_OFF_CORE6_HDR, "client ports overlap");
_Static_assert(NPU_AUDIT_OFF_OAF_TELEM + sizeof(struct npu_audit_oaf_telem) <= NPU_AUDIT_OFF_OAF_APP_COUNTS, "oaf telem overlap");

_Static_assert(NPU_AUDIT_OFF_HDR + sizeof(struct npu_audit_hdr) <= NPU_AUDIT_OFF_SRAM_LOCK, "hdr overlap");
_Static_assert(NPU_AUDIT_OFF_SRAM_LOCK + sizeof(struct npu_audit_sram_lock) <= NPU_AUDIT_OFF_STATS, "lock overlap");
_Static_assert(NPU_AUDIT_OFF_STATS + sizeof(struct npu_audit_stats) <= NPU_AUDIT_OFF_RINGS, "stats overlap");
_Static_assert(NPU_AUDIT_OFF_RINGS + sizeof(struct npu_audit_ring_meta) <= NPU_AUDIT_OFF_CLIENTS, "rings overlap");
_Static_assert(NPU_AUDIT_OFF_CLIENTS + NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client) <= NPU_AUDIT_OFF_ALERTS, "clients overlap");
_Static_assert(NPU_AUDIT_OFF_ALERTS + NPU_AUDIT_ALERT_CAP * sizeof(struct npu_audit_alert) <= NPU_AUDIT_OFF_L7_EVENTS, "alerts overlap");
_Static_assert(NPU_AUDIT_OFF_L7_EVENTS + NPU_AUDIT_L7_CAP * sizeof(struct npu_audit_l7_event) <= NPU_AUDIT_OFF_FOE_PKT_CNT, "l7 overlap");
_Static_assert(NPU_AUDIT_OFF_FOE_PKT_CNT + NPU_AUDIT_FOE_MAX <= NPU_AUDIT_OFF_FOE_SIG, "foe count overlap");
_Static_assert(NPU_AUDIT_OFF_FOE_SIG + NPU_AUDIT_FOE_MAX * sizeof(uint16_t) <= NPU_AUDIT_OFF_SEEN_SIG, "foe sig overlap");
_Static_assert(NPU_AUDIT_OFF_SEEN_SIG + NPU_AUDIT_FOE_MAX * sizeof(uint16_t) <= NPU_AUDIT_OFF_CLIENT_SETS, "seen sig overlap");
_Static_assert(NPU_AUDIT_OFF_CLIENT_SETS + NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client_set) <= NPU_AUDIT_OFF_CORE6_HDR, "sets overlap");
_Static_assert(NPU_AUDIT_OFF_CORE6_HDR + sizeof(struct npu_audit_core6_hdr) <= NPU_AUDIT_OFF_RULES, "core6 hdr overlap");
_Static_assert(NPU_AUDIT_OFF_RULES + NPU_AUDIT_MAX_RULES * sizeof(struct npu_audit_rule) <= NPU_AUDIT_OFF_RULE_HITS, "rules overlap");
_Static_assert(NPU_AUDIT_OFF_RULE_HITS + NPU_AUDIT_RULE_HIT_CAP * sizeof(struct npu_audit_rule_hit) <= NPU_AUDIT_OFF_RISK, "rule hits overlap");
_Static_assert(NPU_AUDIT_OFF_RISK + sizeof(struct npu_audit_risk) <= NPU_AUDIT_OFF_OAF_DB, "risk overlap");
_Static_assert(NPU_AUDIT_OFF_OAF_DB + NPU_AUDIT_OAF_DB_MAX <= NPU_AUDIT_OFF_EVENT_CLASS, "oaf db overlap");
_Static_assert(NPU_AUDIT_OFF_EVENT_CLASS + NPU_AUDIT_L7_CAP * sizeof(struct npu_audit_event_class) <= NPU_AUDIT_OFF_OAF_TELEM, "event class overlap");
_Static_assert(NPU_AUDIT_OFF_OAF_TELEM + sizeof(struct npu_audit_oaf_telem) <= NPU_AUDIT_OFF_OAF_APP_COUNTS, "oaf telemetry overlap");
_Static_assert(NPU_AUDIT_OFF_OAF_APP_COUNTS + NPU_OAF_MAX_APPS * sizeof(struct npu_oaf_app_count) <= NPU_AUDIT_OFF_HTTP_TARGETS, "oaf app counts overlap");
_Static_assert(NPU_AUDIT_OFF_HTTP_TARGETS + NPU_AUDIT_L7_CAP * sizeof(struct npu_audit_http_target) <= 0x100000U, "http targets outside shm");
#endif

#endif /* NPU_AUDIT_ABI_H */
