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

int main(void)
{
	struct tun3_policy_rule rule = {
		.flags = TUN3_POLICY_VALID | TUN3_POLICY_DST_PREFIX |
			 TUN3_POLICY_MATCH_SRC | TUN3_POLICY_MATCH_PROTO |
			 TUN3_POLICY_MATCH_DPORT | TUN3_POLICY_MATCH_INGRESS_PORT,
		.ingress_port_mask = 1U << 24,
		.src_net = 0xc0a86300,
		.src_mask = 0xffffff00,
		.dst_net = 0xc0a8c700,
		.dst_mask = 0xffffff00,
		.proto = 17,
		.dport_min = 20000,
		.dport_max = 30000,
	};

	check(tun3_policy_matches(&rule, 0xc0a8637f, 0xc0a8c701,
				 17, 20000, 24), "inclusive lower bound");
	check(tun3_policy_matches(&rule, 0xc0a8637f, 0xc0a8c7ff,
				 17, 30000, 24), "inclusive upper bound");
	check(!tun3_policy_matches(&rule, 0xc0a8637f, 0xc0a8c801,
				  17, 25000, 24), "adjacent destination prefix");
	check(!tun3_policy_matches(&rule, 0xc0a86401, 0xc0a8c701,
				  17, 25000, 24), "adjacent source prefix");
	check(!tun3_policy_matches(&rule, 0xc0a8637f, 0xc0a8c701,
				  6, 25000, 24), "protocol mismatch");
	check(!tun3_policy_matches(&rule, 0xc0a8637f, 0xc0a8c701,
				  17, 30001, 24), "port above range");
	check(!tun3_policy_matches(&rule, 0xc0a8637f, 0xc0a8c701,
				  17, 25000, 23), "ingress port mismatch");

	rule.flags |= TUN3_POLICY_DST_INVERT;
	check(tun3_policy_matches(&rule, 0xc0a8637f, 0xc0a8c801,
				  17, 25000, 24), "inverted destination prefix");
	return 0;
}
