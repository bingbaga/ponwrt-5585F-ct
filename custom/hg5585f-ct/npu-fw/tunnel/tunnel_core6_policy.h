/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef TUNNEL_CORE6_POLICY_H
#define TUNNEL_CORE6_POLICY_H

#include "tunnel_core6_abi.h"

static inline int tun3_prefix_match(tun_u32 address, tun_u32 network,
				    tun_u32 mask)
{
	return (address & mask) == network;
}

static inline int tun3_policy_matches(const struct tun3_policy_rule *rule,
				      tun_u32 src_ip, tun_u32 dst_ip,
				      tun_u32 proto, tun_u32 dport,
				      tun_u32 ingress_port)
{
	int match;

	if (!(rule->flags & TUN3_POLICY_VALID))
		return 0;

	if ((rule->flags & TUN3_POLICY_MATCH_INGRESS_PORT) &&
	    (ingress_port > 31U ||
	     !(rule->ingress_port_mask & (1U << ingress_port))))
		return 0;

	if (rule->flags & TUN3_POLICY_MATCH_SRC) {
		match = tun3_prefix_match(src_ip, rule->src_net, rule->src_mask);
		if (!!(rule->flags & TUN3_POLICY_SRC_INVERT) == match)
			return 0;
	}

	if (rule->flags & TUN3_POLICY_MATCH_DST) {
		match = tun3_prefix_match(dst_ip, rule->dst_net, rule->dst_mask);
		if (!!(rule->flags & TUN3_POLICY_DST_INVERT) == match)
			return 0;
	}

	if ((rule->flags & TUN3_POLICY_MATCH_PROTO) && rule->proto &&
	    rule->proto != proto)
		return 0;

	if ((rule->flags & TUN3_POLICY_MATCH_DPORT) &&
	    (dport < rule->dport_min || dport > rule->dport_max))
		return 0;

	return 1;
}

static inline int tun3_policy_mark_matches(const struct tun3_policy_rule *rule,
					   tun_u32 mark)
{
	int match;

	if (!(rule->flags & TUN3_POLICY_MATCH_MARK))
		return 1;
	match = (mark & rule->match_mark_mask) == rule->match_mark;
	return !!(rule->flags & TUN3_POLICY_MATCH_MARK_INV) ? !match : match;
}

#endif
