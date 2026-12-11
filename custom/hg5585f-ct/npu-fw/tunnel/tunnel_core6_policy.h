/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef TUNNEL_CORE6_POLICY_H
#define TUNNEL_CORE6_POLICY_H

#include "tunnel_core6_abi.h"

static inline int tun3_policy_ipv4_header_valid(tun_u32 ihl,
						tun_u32 total_len,
						tun_u32 frame_len)
{
	return frame_len >= 14U && ihl >= 20U && total_len >= ihl &&
	       total_len <= frame_len - 14U;
}

static inline int tun3_prefix_match(tun_u32 address, tun_u32 network,
				    tun_u32 mask)
{
	return (address & mask) == network;
}

static inline int tun3_prefix_list_match(const struct tun3_policy_prefix *prefixes,
					 tun_u32 count, tun_u32 address,
					 tun_u32 invert)
{
	tun_u32 i;

	if (count > TUN3_MAX_POLICY_PREFIXES || (count && !prefixes))
		return 0;

	for (i = 0; i < count; i++) {
		if (tun3_prefix_match(address, prefixes[i].network,
				      prefixes[i].mask))
			return invert ? 0 : 1;
	}

	return invert ? 1 : 0;
}

static inline int tun3_policy_matches(const struct tun3_policy_rule *rule,
				      const struct tun3_policy_prefix *src_prefixes,
				      const struct tun3_policy_prefix *dst_prefixes,
				      tun_u32 src_ip, tun_u32 dst_ip,
				      tun_u32 proto, tun_u32 dport, int dport_valid,
				      tun_u32 ingress_port)
{
	if (!(rule->flags & TUN3_POLICY_VALID))
		return 0;

	if ((rule->flags & TUN3_POLICY_MATCH_INGRESS_PORT) &&
	    (ingress_port > 31U ||
	     !(rule->ingress_port_mask & (1U << ingress_port))))
		return 0;

	if (rule->flags & TUN3_POLICY_MATCH_SRC) {
		if (!tun3_prefix_list_match(src_prefixes, rule->src_prefix_count,
					    src_ip,
					    !!(rule->flags & TUN3_POLICY_SRC_INVERT)))
			return 0;
	}

	if (rule->flags & TUN3_POLICY_MATCH_DST) {
		if (!tun3_prefix_list_match(dst_prefixes, rule->dst_prefix_count,
					    dst_ip,
					    !!(rule->flags & TUN3_POLICY_DST_INVERT)))
			return 0;
	}

	if ((rule->flags & TUN3_POLICY_MATCH_PROTO) && rule->proto &&
	    rule->proto != proto)
		return 0;

	if ((rule->flags & TUN3_POLICY_MATCH_DPORT) &&
	    (!dport_valid ||
	     (dport < rule->dport_min || dport > rule->dport_max)))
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
