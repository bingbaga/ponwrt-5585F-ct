#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "../../npu-fw/tunnel/tunnel_core6_policy.h"

static void check(int condition, const char *message)
{
	if (!condition) {
		fprintf(stderr, "FAIL: %s\n", message);
		exit(1);
	}
}

static void set_state(uint32_t *states, uint32_t block, uint32_t state)
{
	uint32_t shift = (block & 15U) * 2U;
	uint32_t mask = 3U << shift;

	states[block >> 4] = (states[block >> 4] & ~mask) |
			     ((state & 3U) << shift);
}

int main(void)
{
	static struct tun3_policy_range ranges[] = {
		{ .start = 0xc0a80000U, .end = 0xc0a8ffffU },
		{ .start = 0xc0a90000U, .end = 0xc0a900ffU },
	};
	static uint32_t list_states[2][TUN3_POLICY_CLASS_WORDS];
	static uint32_t cross_states[TUN3_POLICY_CLASS_WORDS];
	static struct tun3_policy_range cross_range[] = {
		{ .start = 0x0aff0001U, .end = 0x0b000001U },
	};
	static struct tun3_policy_list cross_list = {
		.list_id = 9,
		.range_offset = 0,
		.range_count = 1,
		.bucket_start = { [0x0a] = 0, [0x0b] = 0 },
		.bucket_end = { [0x0a] = 1, [0x0b] = 1 },
	};
	struct tun3_policy_list lists[2] = {
		{
			.list_id = 7,
			.range_offset = 0,
			.range_count = 1,
		},
		{
			.list_id = 8,
			.range_offset = 1,
			.range_count = 1,
		},
	};
	static struct tun3_policy_flow_entry flow_cache[TUN3_POLICY_FLOW_CACHE_ENTRIES];
	struct tun3_policy_flow_key flow_key = {
		.src_ip = 0x0a000001U,
		.dst_ip = 0x08080808U,
		.dport = 443U,
		.proto = 17U,
		.ingress_port = 24U,
		.dport_valid = 1U,
	};
	struct tun3_policy_flow_entry *flow_hit = NULL;
	struct tun3_policy_rule eight_rules[TUN3_MAX_POLICIES] = { 0 };
	tun_u32 flow_age = 1;
	tun_u32 second_dst, third_dst;
	struct tun3_policy_rule rules[3] = {
		{
			.flags = TUN3_POLICY_VALID | TUN3_POLICY_MATCH_DST |
				 TUN3_POLICY_MATCH_INGRESS_PORT,
			.priority = 0,
			.action_id = 1,
			.ingress_port_mask = 1U << 24,
			.dst_list_idx = 0,
			.dst_list_count = 1,
			.prefix_epoch = 10,
		},
		{
			.flags = TUN3_POLICY_VALID | TUN3_POLICY_MATCH_DST |
				 TUN3_POLICY_MATCH_PROTO |
				 TUN3_POLICY_MATCH_INGRESS_PORT,
			.priority = 1,
			.action_id = 2,
			.ingress_port_mask = 1U << 24,
			.dst_list_idx = 1,
			.dst_list_count = 1,
			.proto = 17,
			.prefix_epoch = 11,
		},
		{
			.flags = TUN3_POLICY_VALID | TUN3_POLICY_MATCH_INGRESS_PORT,
			.priority = 2,
			.action_id = TUN3_POLICY_ACTION_DIRECT,
			.ingress_port_mask = 1U << 24,
			.prefix_epoch = 12,
		},
	};
	uint32_t block;
	uint32_t rule_index;

	for (block = 0xc0a8U; block <= 0xc0a8U; block++)
		set_state(list_states[0], block, TUN3_POLICY_CLASS_ALL);
	set_state(list_states[1], 0xc0a9U, TUN3_POLICY_CLASS_MIXED);
	lists[0].bucket_start[0xc0] = 0;
	lists[0].bucket_end[0xc0] = 1;
	lists[1].bucket_start[0xc0] = 0;
	lists[1].bucket_end[0xc0] = 1;

	check(tun3_policy_ipv4_header_valid(20U, 40U, 54U),
	      "valid IPv4 header");
	check(!tun3_policy_ipv4_header_valid(24U, 20U, 54U),
	      "invalid IPv4 lengths");
	check(tun3_policy_list_contains(&lists[0], ranges, list_states[0],
					0xc0a80001U),
	      "all /16 list block matches");
	check(!tun3_policy_list_contains(&lists[0], ranges, list_states[0],
					 0xc0a90001U),
	      "none /16 list block does not match");
	check(tun3_policy_list_contains(&lists[1], ranges, list_states[1],
					0xc0a90001U),
	      "mixed interval matches exact address");
	check(!tun3_policy_list_contains(&lists[1], ranges, list_states[1],
					 0xc0a90101U),
	      "mixed interval rejects adjacent address");
	set_state(cross_states, 0x0affU, TUN3_POLICY_CLASS_MIXED);
	set_state(cross_states, 0x0b00U, TUN3_POLICY_CLASS_MIXED);
	check(tun3_policy_list_contains(&cross_list, cross_range, cross_states,
					0x0aff0001U) &&
	      tun3_policy_list_contains(&cross_list, cross_range, cross_states,
					0x0b000001U) &&
	      !tun3_policy_list_contains(&cross_list, cross_range, cross_states,
					 0x0b000002U),
	      "bucket index supports an interval spanning a /8 boundary");

	check(tun3_policy_first_match(rules, 3, lists, ranges, list_states[0],
				      0x0a000001U, 0xc0a80001U, 17, 443, 1, 24) == 0,
	      "first matching destination rule wins");
	check(tun3_policy_first_match(rules, 3, lists, ranges, list_states[0],
				      0x0a000001U, 0xc0a90001U, 17, 443, 1, 24) == 1,
	      "second rule wins when first does not match");
	check(tun3_policy_first_match(rules, 3, lists, ranges, list_states[0],
				      0x0a000001U, 0xcb007101U, 6, 443, 1, 24) == 2,
	      "direct rule terminates rule evaluation");
	check(tun3_policy_first_match(rules, 3, lists, ranges, list_states[0],
				      0x0a000001U, 0xcb007101U, 6, 443, 1, 25) == -1,
	      "no rule returns fallback");
	rules[1].flags |= TUN3_POLICY_DST_INVERT;
	check(tun3_policy_first_match(rules, 3, lists, ranges, list_states[0],
				      0x0a000001U, 0xc0a90001U, 17, 443, 1, 24) == 2 &&
	      tun3_policy_first_match(rules, 3, lists, ranges, list_states[0],
				      0x0a000001U, 0xcb007101U, 17, 443, 1, 24) == 1,
	      "destination not-in inverts list membership before the next rule");
	rules[1].flags &= ~TUN3_POLICY_DST_INVERT;
	check(tun3_policy_prefix_epoch(10U, 5U) == 10U &&
	      tun3_policy_prefix_epoch(10U, 11U) == 11U,
	      "prefix epoch is monotonic within its dependency chain");
	check(tun3_policy_effective_direct_flags(
		TUN3_POLICY_DIRECT_AUTO_PPE,
		TUN3_F_PPE_RUNTIME_READY | TUN3_F_PPE_INJECT_VERIFIED) ==
	      TUN3_POLICY_ACTION_PPE_LOOKUP,
	      "auto direct uses PPe only with runtime and injection capability");
	check(tun3_policy_effective_direct_flags(
		TUN3_POLICY_DIRECT_AUTO_PPE,
		TUN3_F_PPE_RUNTIME_READY) == 0 &&
	      tun3_policy_effective_direct_flags(
		TUN3_POLICY_DIRECT_AUTO_PPE,
		TUN3_F_PPE_INJECT_VERIFIED) == 0,
	      "auto direct falls back to Linux when either capability is absent");
	check(tun3_policy_effective_direct_flags(
		TUN3_POLICY_DIRECT_LINUX,
		TUN3_F_PPE_RUNTIME_READY | TUN3_F_PPE_INJECT_VERIFIED) == 0,
	      "explicit Linux direct ignores PPe capability");
	for (rule_index = 0; rule_index < TUN3_MAX_POLICIES; rule_index++) {
		eight_rules[rule_index].flags =
			TUN3_POLICY_VALID | TUN3_POLICY_MATCH_INGRESS_PORT;
		eight_rules[rule_index].ingress_port_mask = 1U << rule_index;
		eight_rules[rule_index].action_id = (tun_u8)rule_index;
	}
	check(tun3_policy_first_match(eight_rules, TUN3_MAX_POLICIES,
				      lists, ranges, list_states[0],
				      0x0a000001U, 0xcb007101U, 6, 443, 1, 7U) == 7,
	      "all eight ordered rules participate in first-match evaluation");
	check(tun3_policy_snapshot_valid(42U, 42U) &&
	      !tun3_policy_snapshot_valid(43U, 43U) &&
	      !tun3_policy_snapshot_valid(44U, 42U),
	      "cfg sequence rejects odd or stale local snapshots");
	check(!tun3_policy_flow_store(flow_cache, &flow_key, 1U, 0U, 10U,
				      &flow_age),
	      "first flow insert does not evict");
	check(tun3_policy_flow_lookup(flow_cache, &flow_key, rules, 3, 12U,
				      &flow_hit) == 1 && flow_hit->action_id == 1U,
	      "exact flow key hits cached action");
	rules[0].prefix_epoch = 11U;
	check(tun3_policy_flow_lookup(flow_cache, &flow_key, rules, 3, 12U,
				      &flow_hit) == 2,
	      "changed rule prefix epoch invalidates matching cache entry");
	check(!tun3_policy_flow_store(flow_cache, &flow_key, 0U,
				      TUN3_POLICY_FLOW_NO_RULE, 12U, &flow_age),
	      "fallback replaces the same flow without eviction");
	check(tun3_policy_flow_lookup(flow_cache, &flow_key, rules, 3, 12U,
				      &flow_hit) == 1 && flow_hit->action_id == 0U,
	      "cached fallback decision uses action zero");
	for (second_dst = 0x08080809U;
	     second_dst < 0x08090900U &&
	     (tun3_policy_flow_hash(&(struct tun3_policy_flow_key) {
		.src_ip = flow_key.src_ip, .dst_ip = second_dst,
		.dport = flow_key.dport, .proto = flow_key.proto,
		.ingress_port = flow_key.ingress_port,
		.dport_valid = flow_key.dport_valid
	     }) % TUN3_POLICY_FLOW_CACHE_SETS) !=
	     (tun3_policy_flow_hash(&flow_key) % TUN3_POLICY_FLOW_CACHE_SETS);
	     second_dst++)
		;
	check(second_dst < 0x08090900U,
	      "test finds a key in the same cache set");
	flow_key.dst_ip = second_dst;
	check(!tun3_policy_flow_store(flow_cache, &flow_key, 1U, 1U, 11U,
				      &flow_age),
	      "second flow fills the other way without eviction");
	for (third_dst = second_dst + 1U;
	     third_dst < 0x08090900U &&
	     (tun3_policy_flow_hash(&(struct tun3_policy_flow_key) {
		.src_ip = flow_key.src_ip, .dst_ip = third_dst,
		.dport = flow_key.dport, .proto = flow_key.proto,
		.ingress_port = flow_key.ingress_port,
		.dport_valid = flow_key.dport_valid
	     }) % TUN3_POLICY_FLOW_CACHE_SETS) !=
	     (tun3_policy_flow_hash(&flow_key) % TUN3_POLICY_FLOW_CACHE_SETS);
	     third_dst++)
		;
	check(third_dst < 0x08090900U,
	      "test finds a third key in the same cache set");
	flow_key.dst_ip = third_dst;
	check(tun3_policy_flow_store(flow_cache, &flow_key, 1U, 2U, 12U,
				      &flow_age),
	      "two-way set evicts one flow when both ways are full");
	check(sizeof(struct tun3_policy_flow_entry) == 28U,
	      "32-bit LRU age keeps the cache entry compact");
	return 0;
}
