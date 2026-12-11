/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef TUNNEL_CORE6_POLICY_H
#define TUNNEL_CORE6_POLICY_H

#include "tunnel_core6_abi.h"

static inline int tun3_policy_snapshot_valid(tun_u32 observed_seq,
					     tun_u32 local_seq)
{
	return !(observed_seq & 1U) && observed_seq == local_seq;
}

static inline int tun3_policy_ipv4_header_valid(tun_u32 ihl,
						tun_u32 total_len,
						tun_u32 frame_len)
{
	return frame_len >= 14U && ihl >= 20U && total_len >= ihl &&
	       total_len <= frame_len - 14U;
}

static inline int tun3_policy_range_set_contains(
	const volatile struct tun3_policy_range_set *set,
	const volatile struct tun3_policy_range *ranges,
	const volatile tun_u32 *states, tun_u32 address)
{
	tun_u32 block, shift, state, bucket, lo, hi, mid;
	const volatile struct tun3_policy_range *range;

	if (!set || set->range_count > TUN3_MAX_POLICY_RANGES_PER_SET ||
	    set->range_offset > TUN3_MAX_POLICY_RANGES ||
	    set->range_count > TUN3_MAX_POLICY_RANGES - set->range_offset ||
	    !ranges || !states)
		return 0;

	block = (address >> 16U) & (TUN3_POLICY_CLASS_BLOCKS - 1U);
	shift = (block & 15U) * 2U;
	state = (states[block >> 4U] >> shift) & 3U;
	if (state == TUN3_POLICY_CLASS_ALL)
		return 1;
	if (state != TUN3_POLICY_CLASS_MIXED)
		return 0;

	bucket = address >> 24U;
	lo = set->bucket_start[bucket];
	hi = set->bucket_end[bucket];
	if (lo >= hi || hi > set->range_count)
		return 0;

	while (lo < hi) {
		mid = lo + ((hi - lo) >> 1U);
		if (ranges[set->range_offset + mid].start <= address)
			lo = mid + 1U;
		else
			hi = mid;
	}
	if (lo == set->bucket_start[bucket])
		return 0;
	range = &ranges[set->range_offset + lo - 1U];
	return address >= range->start && address <= range->end;
}

static inline int tun3_policy_matches(const struct tun3_policy_rule *rule,
				      const volatile struct tun3_policy_range_set *src_set,
				      const volatile struct tun3_policy_range *src_ranges,
				      const volatile tun_u32 *src_states,
				      const volatile struct tun3_policy_range_set *dst_set,
				      const volatile struct tun3_policy_range *dst_ranges,
				      const volatile tun_u32 *dst_states,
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
		if (!src_set || !src_ranges || !src_states ||
		    src_set->range_count != rule->src_range_count)
			return 0;
		int inside = tun3_policy_range_set_contains(src_set, src_ranges,
							 src_states, src_ip);

		if (inside == !!(rule->flags & TUN3_POLICY_SRC_INVERT))
			return 0;
	}

	if (rule->flags & TUN3_POLICY_MATCH_DST) {
		if (!dst_set || !dst_ranges || !dst_states ||
		    dst_set->range_count != rule->dst_range_count)
			return 0;
		int inside = tun3_policy_range_set_contains(dst_set, dst_ranges,
							 dst_states, dst_ip);

		if (inside == !!(rule->flags & TUN3_POLICY_DST_INVERT))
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
