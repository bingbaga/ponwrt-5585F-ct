/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AIROHA_NPU_POLICY_ABI_H
#define AIROHA_NPU_POLICY_ABI_H

#define AIROHA_NPU_POLICY_FAMILY_NAME "airoha_policy"
#define AIROHA_NPU_POLICY_FAMILY_VERSION 2
#define AIROHA_NPU_POLICY_MAX_PREFIXES 64
#define AIROHA_NPU_POLICY_CIDR_TEXT_MAX 20

#ifndef __KERNEL__
#include <linux/genetlink.h>
_Static_assert(sizeof(AIROHA_NPU_POLICY_FAMILY_NAME) <= GENL_NAMSIZ,
	       "genetlink family name must fit in GENL_NAMSIZ with NUL");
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
	__AIROHA_NPU_POLICY_A_MAX,
};
#define AIROHA_NPU_POLICY_A_MAX (__AIROHA_NPU_POLICY_A_MAX - 1)

struct airoha_npu_policy_prefix {
	uint32_t network;
	uint32_t mask;
};

static inline int airoha_npu_policy_prefix_contains(uint32_t outer_network,
							uint32_t outer_mask,
							uint32_t inner_network,
							uint32_t inner_mask)
{
	return (inner_network & outer_mask) == outer_network &&
	       (outer_mask & inner_mask) == outer_mask;
}

#endif
