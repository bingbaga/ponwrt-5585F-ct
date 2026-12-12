/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AIROHA_POLICY_DSA_H
#define AIROHA_POLICY_DSA_H

/* MTK DSA stores a six-bit destination-port bitmap in the tag's low byte. */
#define AIROHA_POLICY_DSA_PORT_MASK 0x3fU

static inline int airoha_policy_dsa_tag_parse(unsigned int tag,
					      unsigned int *port)
{
	unsigned int mask = tag & AIROHA_POLICY_DSA_PORT_MASK;

	if (!port || !mask || (mask & (mask - 1U)))
		return 0;

	*port = __builtin_ctz(mask);
	return 1;
}

#endif /* AIROHA_POLICY_DSA_H */
