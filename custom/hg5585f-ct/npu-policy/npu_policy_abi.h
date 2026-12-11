/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AIROHA_NPU_POLICY_ABI_H
#define AIROHA_NPU_POLICY_ABI_H

#define AIROHA_NPU_POLICY_FAMILY_NAME "airoha_policy"
#define AIROHA_NPU_POLICY_FAMILY_VERSION 5
#define AIROHA_NPU_POLICY_MAX_RANGES 6144
#define AIROHA_NPU_POLICY_MAX_RANGES_PER_SET 4096
#define AIROHA_NPU_POLICY_CIDR_TEXT_MAX 20
#define AIROHA_NPU_POLICY_MAX_RULES 8
#define AIROHA_NPU_POLICY_MAX_ACTIONS 8
#define AIROHA_NPU_POLICY_MAX_LISTS 10
#define AIROHA_NPU_POLICY_SNAPSHOT_MAGIC 0x4e503850U /* "NP8P" */
#define AIROHA_NPU_POLICY_WIRE_VALID          (1U << 0)
#define AIROHA_NPU_POLICY_WIRE_MATCH_DST      (1U << 1)
#define AIROHA_NPU_POLICY_WIRE_DST_INVERT     (1U << 2)
#define AIROHA_NPU_POLICY_WIRE_MATCH_SRC      (1U << 3)
#define AIROHA_NPU_POLICY_WIRE_SRC_INVERT     (1U << 4)
#define AIROHA_NPU_POLICY_WIRE_MATCH_PROTO    (1U << 5)
#define AIROHA_NPU_POLICY_WIRE_MATCH_DPORT    (1U << 6)
#define AIROHA_NPU_POLICY_WIRE_MATCH_INGRESS  (1U << 13)

#ifndef __KERNEL__
#include <linux/genetlink.h>
_Static_assert(sizeof(AIROHA_NPU_POLICY_FAMILY_NAME) <= GENL_NAMSIZ,
	       "genetlink family name must fit in GENL_NAMSIZ with NUL");
#else
#include <linux/types.h>
#endif

enum airoha_npu_policy_cmd {
	AIROHA_NPU_POLICY_CMD_UNSPEC,
	AIROHA_NPU_POLICY_CMD_SET,
	AIROHA_NPU_POLICY_CMD_GET,
	AIROHA_NPU_POLICY_CMD_CLEAR,
	__AIROHA_NPU_POLICY_CMD_MAX,
};
#define AIROHA_NPU_POLICY_CMD_MAX (__AIROHA_NPU_POLICY_CMD_MAX - 1)

enum airoha_npu_policy_attr {
	AIROHA_NPU_POLICY_A_UNSPEC,
	AIROHA_NPU_POLICY_A_ENABLED,
	AIROHA_NPU_POLICY_A_INGRESS,
	AIROHA_NPU_POLICY_A_EGRESS,
	AIROHA_NPU_POLICY_A_SRC,
	AIROHA_NPU_POLICY_A_SRC_PLEN,
	AIROHA_NPU_POLICY_A_DST,
	AIROHA_NPU_POLICY_A_DST_PLEN,
	AIROHA_NPU_POLICY_A_NEXT_HOP,
	AIROHA_NPU_POLICY_A_PROTOCOL,
	AIROHA_NPU_POLICY_A_DPORT_MIN,
	AIROHA_NPU_POLICY_A_DPORT_MAX,
	AIROHA_NPU_POLICY_A_MARK,
	AIROHA_NPU_POLICY_A_DEC_TTL,
	AIROHA_NPU_POLICY_A_RX_PACKETS,
	AIROHA_NPU_POLICY_A_TX_PACKETS,
	AIROHA_NPU_POLICY_A_SRC_PREFIXES,
	AIROHA_NPU_POLICY_A_DST_PREFIXES,
	AIROHA_NPU_POLICY_A_SRC_INVERT,
	AIROHA_NPU_POLICY_A_DST_INVERT,
	AIROHA_NPU_POLICY_A_CAPTURE,
	AIROHA_NPU_POLICY_A_SRC_RANGES,
	AIROHA_NPU_POLICY_A_DST_RANGES,
	AIROHA_NPU_POLICY_A_SRC_RANGE_COUNT,
	AIROHA_NPU_POLICY_A_DST_RANGE_COUNT,
	AIROHA_NPU_POLICY_A_POLICY_RULE_COUNT,
	AIROHA_NPU_POLICY_A_POLICY_LIST_COUNT,
	AIROHA_NPU_POLICY_A_POLICY_ACTION_COUNT,
	AIROHA_NPU_POLICY_A_FLOW_CACHE_HITS,
	AIROHA_NPU_POLICY_A_FLOW_CACHE_MISSES,
	AIROHA_NPU_POLICY_A_FLOW_CACHE_INSERTS,
	AIROHA_NPU_POLICY_A_FLOW_CACHE_EVICTIONS,
	AIROHA_NPU_POLICY_A_FLOW_CACHE_STALE,
	AIROHA_NPU_POLICY_A_SNAPSHOT,
	__AIROHA_NPU_POLICY_A_MAX,
};
#define AIROHA_NPU_POLICY_A_MAX (__AIROHA_NPU_POLICY_A_MAX - 1)

struct airoha_npu_policy_range {
	uint32_t start;
	uint32_t end;
};

struct airoha_npu_policy_wire_action {
	uint32_t action_id;
	uint32_t mark;
	uint32_t flags;
	char gateway[16];
	char egress[16];
};

struct airoha_npu_policy_wire_list {
	uint32_t list_id;
	uint32_t range_offset;
	uint32_t range_count;
};

struct airoha_npu_policy_wire_rule {
	uint32_t flags;
	uint32_t priority;
	uint32_t action_id;
	uint32_t src_list_id;
	uint32_t dst_list_id;
	uint32_t proto;
	uint16_t dport_min;
	uint16_t dport_max;
	uint8_t src_invert;
	uint8_t dst_invert;
	uint8_t dec_ttl;
	uint8_t direct_mode;
	char ingress[16];
};

struct airoha_npu_policy_snapshot {
	uint32_t magic;
	uint32_t version;
	uint32_t rule_count;
	uint32_t action_count;
	uint32_t list_count;
	uint32_t range_count;
	uint32_t reserved[3];
	char capture[AIROHA_NPU_POLICY_CIDR_TEXT_MAX];
	struct airoha_npu_policy_wire_action actions[AIROHA_NPU_POLICY_MAX_ACTIONS];
	struct airoha_npu_policy_wire_list lists[AIROHA_NPU_POLICY_MAX_LISTS];
	struct airoha_npu_policy_wire_rule rules[AIROHA_NPU_POLICY_MAX_RULES];
	struct airoha_npu_policy_range ranges[AIROHA_NPU_POLICY_MAX_RANGES];
};

#ifndef __KERNEL__
_Static_assert(sizeof(struct airoha_npu_policy_snapshot) < 65536,
	       "policy snapshot must fit one netlink attribute");
#endif

#endif
