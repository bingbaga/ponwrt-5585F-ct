"""Run the driver's policy-pair lookup against a deliberately colliding bucket."""
import pathlib
import subprocess
import tempfile
import unittest

CUSTOM = pathlib.Path(__file__).resolve().parents[2]
PATCH = CUSTOM / "patches/airoha/999-08-net-airoha-ppe-policy-pair-lookup.patch"

FIXTURE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>
typedef uint8_t u8;
typedef uint32_t u32, __be32;
enum { FLOW_TYPE_L4_POLICY = 5, AIROHA_PPE_POLICY_PENDING = 1,
       AIROHA_PPE_POLICY_BOUND = 2, IPPROTO_UDP = 17 };
#define AIROHA_FOE_IB1_BIND_TTL 1
#define AIROHA_FOE_IB1_BIND_UDP 2
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE 12
#define PPE_PKT_TYPE_IPV4_HNAPT 0
#define FIELD_PREP(mask, v) ((v) ? (mask) : 0)
#define IS_ENABLED(option) 1
#define READ_ONCE(x) (x)
#define atomic_read(p) (*(p))
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define hlist_for_each_entry(e, head, node) for (e = *(head); e; e = e->next)
#define swap(a, b) do { __typeof__(a) tmp = (a); (a) = (b); (b) = tmp; } while (0)
#define ether_addr_equal(a, b) (!memcmp(a, b, 6))
#define get_unaligned_be32(p) ((u32)(p)[0])
#define get_unaligned_be16(p) ((u32)(p)[0])
static int depth;
#define spin_lock_bh(p) assert(depth++ == 0)
#define spin_lock(p) assert(depth++ == 1)
#define spin_unlock(p) assert(--depth == 1)
#define spin_unlock_bh(p) assert(--depth == 0)
#define lockdep_assert_held(p) assert(depth == 2)
static unsigned long jiffies = 123;
struct airoha_flow_data {
	struct { u8 h_source[6], h_dest[6]; } eth;
	struct { u32 src_addr, dst_addr; } v4;
	unsigned short src_port, dst_port;
};
struct airoha_foe_ipv4_tuple {
	u32 src_ip, dest_ip;
	unsigned short src_port, dest_port;
};
struct airoha_foe_entry {
	u32 ib1;
	struct {
		struct airoha_foe_ipv4_tuple orig_tuple;
		struct { struct { u32 src_mac_hi; } common; u32 src_mac_lo; } l2;
	} ipv4;
};
struct airoha_flow_table_entry {
	int type;
	struct airoha_foe_entry data;
	struct airoha_flow_table_entry *next;
};
struct airoha_ppe_policy_slot {
	u32 generation, mark, gw_ip, state;
	int egress_ifindex, conduit_ifindex;
	u8 gw_mac[6];
	unsigned long last_seen;
	struct airoha_flow_table_entry entry;
};
struct airoha_ppe {
	struct { u32 generation, active_count, allowed;
		bool netdev_nb_registered, netevent_nb_registered, switchdev_nb_registered;
	} policy_flow;
	struct airoha_flow_table_entry *foe_flow[1];
};
#define airoha_ppe_foe_get_entry_hash(ppe, key) 0
#define airoha_ppe_policy_mark_lookup_locked(ppe, mark, gw) ((ppe)->policy_flow.allowed == (mark))
static int airoha_ppe_foe_entry_set_ipv4_tuple(struct airoha_foe_entry *e,
					       struct airoha_flow_data *d, bool egress)
{
	assert(!egress);
	e->ipv4.orig_tuple = (struct airoha_foe_ipv4_tuple){
		d->v4.src_addr, d->v4.dst_addr, d->src_port, d->dst_port };
	return 0;
}
static bool airoha_ppe_foe_compare_entry(struct airoha_flow_table_entry *e,
					struct airoha_foe_entry *key)
{
	return !((e->data.ib1 ^ key->ib1) & AIROHA_FOE_IB1_BIND_UDP) &&
	       !memcmp(&e->data.ipv4.orig_tuple, &key->ipv4.orig_tuple,
		       sizeof(key->ipv4.orig_tuple));
}
"""

CASES = r"""
int main(void)
{
	struct airoha_ppe ppe = { .policy_flow = {7, 2, 0x100, true, true, true} };
	struct airoha_flow_data data = { .eth = {{2}, {4}}, .v4 = {11, 22},
					  .src_port = 40000, .dst_port = 443 };
	struct airoha_ppe_policy_slot f = {
		.generation = 7, .mark = 0x100, .gw_ip = 99, .gw_mac = {4},
		.egress_ifindex = 3, .conduit_ifindex = 8, .state = AIROHA_PPE_POLICY_PENDING,
		.entry = {.type = FLOW_TYPE_L4_POLICY, .data.ib1 = AIROHA_FOE_IB1_BIND_TTL,
			  .data.ipv4.orig_tuple = {11, 22, 40000, 443}, .data.ipv4.l2.common.src_mac_hi = 2}
	};
	struct airoha_ppe_policy_slot r = {
		.generation = 7, .mark = 0x100, .gw_ip = 11, .gw_mac = {6},
		.egress_ifindex = 5, .conduit_ifindex = 10, .state = AIROHA_PPE_POLICY_BOUND,
		.entry = {.type = FLOW_TYPE_L4_POLICY, .data.ipv4.orig_tuple = {22, 11, 443, 40000},
			  .data.ipv4.l2.common.src_mac_hi = 4}
	};
	struct airoha_flow_table_entry other = { .next = &f.entry };
	ppe.foe_flow[0] = &other;
#define HIT() airoha_ppe_policy_pair_seen(&ppe, &data, 6, 0x100, 99, 3, 8, 7)
	assert(!HIT()); /* Missing reverse must be retried. */
	f.entry.next = &r.entry;
	assert(HIT() && f.last_seen == 123 && r.last_seen == 123);
	jiffies++;
#define MISS(field, value) do { __typeof__(field) old = field; field = value; \
	assert(!HIT()); field = old; } while (0)
	MISS(ppe.policy_flow.generation, 8);
	MISS(ppe.policy_flow.allowed, 0);
	MISS(ppe.policy_flow.switchdev_nb_registered, false);
	MISS(f.mark, 0x200);
	MISS(f.gw_ip, 98);
	MISS(f.gw_mac[0], 8);
	MISS(f.egress_ifindex, 2);
	MISS(f.conduit_ifindex, 9);
	MISS(f.entry.data.ib1, AIROHA_FOE_IB1_BIND_TTL | AIROHA_FOE_IB1_BIND_UDP);
	MISS(data.src_port, 40001);
	MISS(data.eth.h_source[0], 7);
	MISS(r.entry.type, 0);
	MISS(r.generation, 6);
	MISS(r.mark, 0x200);
	MISS(r.state, 0);
	MISS(r.gw_ip, 12);
	MISS(r.entry.data.ib1, AIROHA_FOE_IB1_BIND_TTL);
	MISS(r.entry.data.ipv4.l2.common.src_mac_hi, 8);
	MISS(r.entry.data.ipv4.orig_tuple.dest_port, 40001);
	assert(f.last_seen == 123 && r.last_seen == 123 && depth == 0);
	f.entry.data.ib1 |= AIROHA_FOE_IB1_BIND_UDP;
	r.entry.data.ib1 |= AIROHA_FOE_IB1_BIND_UDP;
	assert(airoha_ppe_policy_pair_seen(&ppe, &data, 17, 0x100, 99, 3, 8, 7));
}
"""


class PolicyPairTest(unittest.TestCase):
    def test_lookup(self):
        self.assertTrue(PATCH.is_file())
        patch = PATCH.read_text()
        self.assertIn(PATCH.name, (CUSTOM / "apply-customizations.sh").read_text())
        additions = "\n".join(line[1:] for line in patch.splitlines()
                              if line.startswith("+") and not line.startswith("+++"))
        helpers, call = additions.split("\n\tif (airoha_ppe_policy_pair_seen(", 1)
        self.assertIn("skb->mark", call)
        self.assertIn("return 0;", call)
        self.assertNotIn("commit_entry", helpers)
        with tempfile.TemporaryDirectory() as tmp:
            src = pathlib.Path(tmp) / "lookup.c"
            src.write_text(FIXTURE + helpers + CASES)
            binary = src.with_suffix("")
            subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                            str(src), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)
