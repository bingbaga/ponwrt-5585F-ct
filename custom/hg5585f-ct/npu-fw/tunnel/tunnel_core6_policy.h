/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef TUNNEL_CORE6_POLICY_H
#define TUNNEL_CORE6_POLICY_H

#include "tunnel_core6_abi.h"

#define TUN3_POLICY_FLOW_NO_RULE 255U

struct tun3_policy_flow_key {
	tun_u32 src_ip;
	tun_u32 dst_ip;
	tun_u16 dport;
	tun_u8 proto;
	tun_u8 ingress_port;
	tun_u8 dport_valid;
	tun_u8 reserved;
};

struct tun3_policy_flow_entry {
	struct tun3_policy_flow_key key;
	tun_u32 prefix_epoch;
	tun_u32 lru;
	tun_u8 valid;
	tun_u8 rule_idx;
	tun_u8 action_id;
	tun_u8 reserved;
};

static inline int tun3_policy_snapshot_valid(tun_u32 observed_seq,
					     tun_u32 local_seq)
{
	return !(observed_seq & 1U) && observed_seq == local_seq;
}

static inline tun_u32 tun3_policy_prefix_epoch(tun_u32 previous,
					       tun_u32 current)
{
	return previous > current ? previous : current;
}

static inline tun_u32 tun3_policy_effective_direct_flags(tun_u32 direct_mode,
							 tun_u32 ctrl_flags)
{
	if (direct_mode != TUN3_POLICY_DIRECT_AUTO_PPE)
		return 0;
	if ((ctrl_flags & (TUN3_F_PPE_RUNTIME_READY |
			   TUN3_F_PPE_INJECT_VERIFIED)) !=
	    (TUN3_F_PPE_RUNTIME_READY | TUN3_F_PPE_INJECT_VERIFIED))
		return 0;
	return TUN3_POLICY_ACTION_PPE_LOOKUP;
}

static inline int tun3_policy_ipv4_header_valid(tun_u32 ihl,
						tun_u32 total_len,
						tun_u32 frame_len)
{
	return frame_len >= 14U && ihl >= 20U && total_len >= ihl &&
	       total_len <= frame_len - 14U;
}

static inline int tun3_policy_list_contains(
	const volatile struct tun3_policy_list *list,
	const volatile struct tun3_policy_range *ranges,
	const volatile tun_u32 *states, tun_u32 address)
{
	tun_u32 block, shift, state, bucket, lo, hi, mid;
	const volatile struct tun3_policy_range *range;

	if (!list || list->range_count > TUN3_MAX_POLICY_RANGES_PER_SET ||
	    list->range_offset > TUN3_MAX_POLICY_RANGES ||
	    list->range_count > TUN3_MAX_POLICY_RANGES - list->range_offset ||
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
	lo = list->bucket_start[bucket];
	hi = list->bucket_end[bucket];
	if (lo >= hi || hi > list->range_count)
		return 0;

	while (lo < hi) {
		mid = lo + ((hi - lo) >> 1U);
		if (ranges[list->range_offset + mid].start <= address)
			lo = mid + 1U;
		else
			hi = mid;
	}
	if (lo == list->bucket_start[bucket])
		return 0;
	range = &ranges[list->range_offset + lo - 1U];
	return address >= range->start && address <= range->end;
}

static inline int tun3_policy_rule_matches(
	const struct tun3_policy_rule *rule,
	const volatile struct tun3_policy_list *lists,
	const volatile struct tun3_policy_range *ranges,
	const volatile tun_u32 *states, tun_u32 src_ip, tun_u32 dst_ip,
	tun_u32 proto, tun_u32 dport, int dport_valid, tun_u32 ingress_port)
{
	if (!(rule->flags & TUN3_POLICY_VALID))
		return 0;

	if ((rule->flags & TUN3_POLICY_MATCH_INGRESS_PORT) &&
	    (ingress_port > 31U ||
	     !(rule->ingress_port_mask & (1U << ingress_port))))
		return 0;

	if (rule->flags & TUN3_POLICY_MATCH_SRC) {
		int inside;
		if (rule->src_list_idx >= TUN3_MAX_POLICY_LISTS || !lists ||
		    !states ||
		    lists[rule->src_list_idx].range_count != rule->src_list_count)
			return 0;
		inside = tun3_policy_list_contains(&lists[rule->src_list_idx], ranges,
						   states + rule->src_list_idx *
						   TUN3_POLICY_CLASS_WORDS, src_ip);
		if (inside == !!(rule->flags & TUN3_POLICY_SRC_INVERT))
			return 0;
	}

	if (rule->flags & TUN3_POLICY_MATCH_DST) {
		int inside;
		if (rule->dst_list_idx >= TUN3_MAX_POLICY_LISTS || !lists ||
		    !states ||
		    lists[rule->dst_list_idx].range_count != rule->dst_list_count)
			return 0;
		inside = tun3_policy_list_contains(&lists[rule->dst_list_idx], ranges,
						   states + rule->dst_list_idx *
						   TUN3_POLICY_CLASS_WORDS, dst_ip);
		if (inside == !!(rule->flags & TUN3_POLICY_DST_INVERT))
			return 0;
	}

	if ((rule->flags & TUN3_POLICY_MATCH_PROTO) && rule->proto &&
	    rule->proto != proto)
		return 0;
	if ((rule->flags & TUN3_POLICY_MATCH_DPORT) &&
	    (!dport_valid || dport < rule->dport_min || dport > rule->dport_max))
		return 0;
	return 1;
}

static inline int tun3_policy_first_match(
	const struct tun3_policy_rule *rules, tun_u32 rule_count,
	const volatile struct tun3_policy_list *lists,
	const volatile struct tun3_policy_range *ranges,
	const volatile tun_u32 *states, tun_u32 src_ip, tun_u32 dst_ip,
	tun_u32 proto, tun_u32 dport, int dport_valid, tun_u32 ingress_port)
{
	tun_u32 i;

	if (!rules || rule_count > TUN3_MAX_POLICIES)
		return -1;
	for (i = 0; i < rule_count; i++) {
		if (tun3_policy_rule_matches(&rules[i], lists, ranges, states,
					      src_ip, dst_ip, proto, dport, dport_valid,
					      ingress_port))
			return (int)i;
	}
	return -1;
}

static inline tun_u32 tun3_policy_flow_hash(const struct tun3_policy_flow_key *key)
{
	tun_u32 hash = key->src_ip ^ (key->dst_ip * 0x9e3779b1U);
	hash ^= (tun_u32)key->dport << 16;
	hash ^= (tun_u32)key->proto << 8;
	hash ^= key->ingress_port | ((tun_u32)key->dport_valid << 7);
	hash ^= hash >> 16;
	hash *= 0x7feb352dU;
	hash ^= hash >> 15;
	return hash;
}

static inline int tun3_policy_flow_key_equal(
	const struct tun3_policy_flow_key *left,
	const struct tun3_policy_flow_key *right)
{
	return left->src_ip == right->src_ip && left->dst_ip == right->dst_ip &&
	       left->dport == right->dport && left->proto == right->proto &&
	       left->ingress_port == right->ingress_port &&
	       left->dport_valid == right->dport_valid;
}

static inline int tun3_policy_flow_lookup(
	const struct tun3_policy_flow_entry *table,
	const struct tun3_policy_flow_key *key,
	const struct tun3_policy_rule *rules, tun_u32 rule_count,
	tun_u32 fallback_epoch, struct tun3_policy_flow_entry **result)
{
	const struct tun3_policy_flow_entry *base =
		&table[(tun3_policy_flow_hash(key) % TUN3_POLICY_FLOW_CACHE_SETS) *
		       TUN3_POLICY_FLOW_CACHE_WAYS];
	tun_u32 way;
	int stale = 0;

	if (result)
		*result = 0;
	for (way = 0; way < TUN3_POLICY_FLOW_CACHE_WAYS; way++) {
		struct tun3_policy_flow_entry *entry =
			(struct tun3_policy_flow_entry *)&base[way];
		if (!entry->valid || !tun3_policy_flow_key_equal(&entry->key, key))
			continue;
		if (entry->rule_idx == TUN3_POLICY_FLOW_NO_RULE) {
			if (entry->prefix_epoch != fallback_epoch)
				stale = 1;
			else if (result) {
				*result = entry;
				return 1;
			}
		} else if (entry->rule_idx >= rule_count ||
			   entry->prefix_epoch != rules[entry->rule_idx].prefix_epoch) {
			stale = 1;
		} else if (result) {
			*result = entry;
			return 1;
		}
	}
	return stale ? 2 : 0;
}

static inline int tun3_policy_flow_store(
	struct tun3_policy_flow_entry *table,
	const struct tun3_policy_flow_key *key, tun_u8 action_id,
	tun_u8 rule_idx, tun_u32 prefix_epoch, tun_u32 *age)
{
	struct tun3_policy_flow_entry *base =
		&table[(tun3_policy_flow_hash(key) % TUN3_POLICY_FLOW_CACHE_SETS) *
		       TUN3_POLICY_FLOW_CACHE_WAYS];
	struct tun3_policy_flow_entry *victim = &base[0];
	tun_u32 way;
	int evicted;

	for (way = 0; way < TUN3_POLICY_FLOW_CACHE_WAYS; way++) {
		if (!base[way].valid) {
			victim = &base[way];
			break;
		}
		if (tun3_policy_flow_key_equal(&base[way].key, key)) {
			victim = &base[way];
			break;
		}
		if (base[way].lru < victim->lru)
			victim = &base[way];
	}
	evicted = victim->valid && !tun3_policy_flow_key_equal(&victim->key, key);
	victim->key = *key;
	victim->prefix_epoch = prefix_epoch;
	victim->rule_idx = rule_idx;
	victim->action_id = action_id;
	victim->valid = 1;
	(*age)++;
	if (!*age)
		*age = 1;
	victim->lru = *age;
	return evicted;
}

#endif
