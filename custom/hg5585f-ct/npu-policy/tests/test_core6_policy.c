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
	struct tun3_policy_prefix many[64];
	static const struct tun3_policy_prefix src_prefixes[] = {
		{ .network = 0x0a000000, .mask = 0xff000000 },
		{ .network = 0xc0a86300, .mask = 0xffffff00 },
	};
	static const struct tun3_policy_prefix dst_prefixes[] = {
		{ .network = 0xc0a8c700, .mask = 0xffffff00 },
		{ .network = 0xc0a8c800, .mask = 0xffffff00 },
	};
	struct tun3_policy_rule rule = {
		.flags = TUN3_POLICY_VALID | TUN3_POLICY_DST_PREFIX |
			 TUN3_POLICY_MATCH_SRC | TUN3_POLICY_MATCH_PROTO |
			 TUN3_POLICY_MATCH_DPORT | TUN3_POLICY_MATCH_INGRESS_PORT,
		.ingress_port_mask = 1U << 24,
		.src_prefix_count = 2,
		.dst_prefix_count = 2,
		.proto = 17,
		.dport_min = 20000,
		.dport_max = 30000,
	};

	check(tun3_policy_ipv4_header_valid(20, 20, 34),
	      "valid minimum IPv4 header");
	check(!tun3_policy_ipv4_header_valid(19, 20, 34),
	      "IPv4 IHL below minimum rejected");
	check(!tun3_policy_ipv4_header_valid(20, 19, 34),
	      "IPv4 total length below IHL rejected");
	check(!tun3_policy_ipv4_header_valid(20, 35, 34),
	      "IPv4 total length beyond frame rejected");

	check(tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				 0x0a000001, 0xc0a8c701, 17, 20000, 1, 24),
				 "first source list entry");
	check(tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				 0xc0a8637f, 0xc0a8c8ff, 17, 30000, 1, 24),
				 "second source and destination entries");
	check(!tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				  0xc0a86401, 0xc0a8c701, 17, 25000, 1, 24),
				 "source outside list");
	check(!tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				  0xc0a8637f, 0xc0a8c901, 17, 25000, 1, 24),
				 "destination outside list");
	check(!tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				  0xc0a8637f, 0xc0a8c701, 6, 25000, 1, 24),
				 "protocol mismatch");
	check(!tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				  0xc0a8637f, 0xc0a8c701, 17, 30001, 1, 24),
				 "port above range");
	check(!tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				  0xc0a8637f, 0xc0a8c701, 17, 25000, 1, 23),
				 "ingress port mismatch");

	rule.dport_min = 0;
	rule.dport_max = 100;
	check(!tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				  0xc0a8637f, 0xc0a8c701, 17, 0, 0, 24),
				 "unreadable destination port cannot match");
	check(tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				 0xc0a8637f, 0xc0a8c701, 17, 0, 1, 24),
				 "valid zero destination port can match");
	rule.dport_min = 20000;
	rule.dport_max = 30000;

	rule.flags |= TUN3_POLICY_DST_INVERT;
	check(tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				  0xc0a8637f, 0xc0a8c901, 17, 25000, 1, 24),
				 "not-in destination");
	check(!tun3_policy_matches(&rule, src_prefixes, dst_prefixes,
				  0xc0a8637f, 0xc0a8c701, 17, 25000, 1, 24),
				 "not-in rejects list member");

	for (unsigned int i = 0; i < 64; i++) {
		many[i].network = i;
		many[i].mask = 0xffffffffU;
	}
	rule.flags = TUN3_POLICY_VALID | TUN3_POLICY_MATCH_SRC;
	rule.src_prefix_count = 64;
	check(tun3_policy_matches(&rule, many, NULL, 63, 0, 0, 0, 1, 0),
	      "64th source prefix");
	rule.src_prefix_count = 65;
	check(!tun3_policy_matches(&rule, many, NULL, 63, 0, 0, 0, 1, 0),
	      "prefix count above fixed bound");
	return 0;
}
