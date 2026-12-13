#ifndef AIROHA_NPU_AUDIT_TAP_H
#define AIROHA_NPU_AUDIT_TAP_H

#include <stdint.h>
#include <linux/filter.h>

/* Runs the first-packet tap; returns 0 after SIGINT/SIGTERM. */
int run_tap(int argc, char **argv);

/* Classic BPF socket filter: keeps only payload-bearing TCP/UDP packets whose
 * destination port is audited, so floods and download data never reach the
 * tap. Every frame it keeps also passes tap_l4_offset(). */
extern const struct sock_filter tap_filter[];
extern const uint16_t tap_filter_len;
/* Attaches tap_filter to a packet socket; returns 0 on success. */
int tap_attach_filter(int fd);

/* Returns the offset of the TCP/UDP header inside an Ethernet frame when it
 * carries payload to an audited destination port, or 0 when it must be
 * ignored. */
int tap_l4_offset(const uint8_t *frame, uint32_t len, uint8_t *proto,
		  uint16_t *dport, uint16_t *sport);

/* Like tap_l4_offset and also returns the offset of the IP header. */
int tap_offsets(const uint8_t *frame, uint32_t len, uint32_t *l3,
		  uint8_t *proto, uint16_t *dport, uint16_t *sport);

/* tap_l4_offset for frames that also fit a software ring slot. */
int tap_audited_frame(const uint8_t *frame, uint32_t len, uint32_t *l3,
		  uint8_t *proto, uint16_t *dport, uint16_t *sport);

/* Per-flow budget: at most TAP_FLOW_MAX_PKTS frames per flow and window. */
int tap_flow_allow(uint32_t key, uint32_t now_ms, uint8_t *count);

/* Returns non-zero when the same packet was already forwarded recently. The
 * same frame is visible on more than one interface (bridge and ports). */
int tap_packet_duplicate(uint32_t key, uint32_t now_ms);

/* TCP payload of one segment is stitched to the earlier segments of the
 * same flow when it continues their sequence; returns the frame to
 * publish and its length. */
const uint8_t *tap_stream_frame(const uint8_t *frame, uint32_t len,
		uint32_t l3, uint32_t l4, uint8_t proto, uint32_t key,
		uint32_t now_ms, uint32_t *out_len);

/* Packet identity that survives NAT: ports plus TCP sequence, or ports and
 * length for UDP. */
uint32_t tap_packet_key(const uint8_t *frame, uint32_t l4, uint8_t proto);

#endif
