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
	static struct tun3_policy_range src_ranges[] = {
		{ .start = 0x0a000000U, .end = 0x0affffffU },
	};
	static struct tun3_policy_range dst_ranges[] = {
		{ .start = 0xc0a80000U, .end = 0xc0a8ffffU },
		{ .start = 0xc0a90000U, .end = 0xc0a900ffU },
	};
	static uint32_t src_states[TUN3_POLICY_CLASS_WORDS];
	static uint32_t dst_states[TUN3_POLICY_CLASS_WORDS];
	struct tun3_policy_range_set src_set = {
		.range_offset = 0,
		.range_count = 1,
	};
	struct tun3_policy_range_set dst_set = {
		.range_offset = 0,
		.range_count = 2,
	};
	struct tun3_policy_rule rule = {
		.flags = TUN3_POLICY_VALID | TUN3_POLICY_MATCH_SRC |
			 TUN3_POLICY_MATCH_DST | TUN3_POLICY_MATCH_PROTO |
			 TUN3_POLICY_MATCH_DPORT | TUN3_POLICY_MATCH_INGRESS_PORT,
		.ingress_port_mask = 1U << 24,
		.src_range_count = 1,
		.dst_range_count = 2,
		.proto = 17,
		.dport_min = 20000,
		.dport_max = 30000,
	};
	uint32_t block;

	for (block = 0x0a00U; block <= 0x0affU; block++)
		set_state(src_states, block, TUN3_POLICY_CLASS_ALL);
	set_state(dst_states, 0xc0a8U, TUN3_POLICY_CLASS_ALL);
	set_state(dst_states, 0xc0a9U, TUN3_POLICY_CLASS_MIXED);
	src_set.bucket_start[0x0a] = 0;
	src_set.bucket_end[0x0a] = 1;
	dst_set.bucket_start[0xc0] = 0;
	dst_set.bucket_end[0xc0] = 2;

	check(tun3_policy_range_set_contains(&src_set, src_ranges, src_states,
						0x0a010203U),
	      "all /16 source block matches");
	check(!tun3_policy_range_set_contains(&src_set, src_ranges, src_states,
						0x0b010203U),
	      "none /16 source block does not match");
	check(tun3_policy_range_set_contains(&dst_set, dst_ranges, dst_states,
						0xc0a80000U) &&
	      tun3_policy_range_set_contains(&dst_set, dst_ranges, dst_states,
						0xc0a8ffffU),
	      "all /16 lower and upper boundaries match");
	check(tun3_policy_range_set_contains(&dst_set, dst_ranges, dst_states,
						0xc0a90000U) &&
	      tun3_policy_range_set_contains(&dst_set, dst_ranges, dst_states,
						0xc0a900ffU),
	      "mixed /16 interval lower and upper boundaries match");
	check(!tun3_policy_range_set_contains(&dst_set, dst_ranges, dst_states,
						0xc0a90100U),
	      "address immediately above mixed interval does not match");

	check(tun3_policy_matches(&rule, &src_set, src_ranges, src_states,
				  &dst_set, dst_ranges, dst_states,
				  0x0a010203U, 0xc0a80001U, 17, 20000, 1, 24),
	      "source and destination lists match");
	check(!tun3_policy_matches(&rule, &src_set, src_ranges, src_states,
				   &dst_set, dst_ranges, dst_states,
				   0x0b010203U, 0xc0a80001U, 17, 20000, 1, 24),
	      "source outside list does not match");
	check(!tun3_policy_matches(&rule, &src_set, src_ranges, src_states,
				   &dst_set, dst_ranges, dst_states,
				   0x0a010203U, 0xc0a90100U, 17, 20000, 1, 24),
	      "destination outside interval does not match");
	check(!tun3_policy_matches(&rule, &src_set, src_ranges, src_states,
				   &dst_set, dst_ranges, dst_states,
				   0x0a010203U, 0xc0a80001U, 17, 0, 0, 24),
	      "unreadable destination port cannot match");

	rule.flags |= TUN3_POLICY_SRC_INVERT | TUN3_POLICY_DST_INVERT;
	check(tun3_policy_matches(&rule, &src_set, src_ranges, src_states,
				  &dst_set, dst_ranges, dst_states,
				  0x0b010203U, 0xc0a90100U, 17, 25000, 1, 24),
	      "not-in source and destination match outside ranges");
	check(!tun3_policy_matches(&rule, &src_set, src_ranges, src_states,
				   &dst_set, dst_ranges, dst_states,
				   0x0a010203U, 0xc0a90100U, 17, 25000, 1, 24),
	      "not-in rejects a source range member");
	check(tun3_policy_snapshot_valid(42U, 42U),
	      "even matching config sequence accepts local snapshot");
	check(!tun3_policy_snapshot_valid(43U, 43U),
	      "odd config sequence rejects local snapshot");
	check(!tun3_policy_snapshot_valid(44U, 42U),
	      "new config sequence rejects stale local snapshot");

	dst_set.range_count = TUN3_MAX_POLICY_RANGES_PER_SET + 1U;
	check(!tun3_policy_range_set_contains(&dst_set, dst_ranges, dst_states,
						0xc0a80000U),
	      "range count above fixed bound is rejected");
	return 0;
}
