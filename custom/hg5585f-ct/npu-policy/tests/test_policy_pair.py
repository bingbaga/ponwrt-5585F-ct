"""Run the patched TX decision with one colliding bucket and counted setup calls."""
import pathlib
import subprocess
import tempfile
import unittest

CUSTOM = pathlib.Path(__file__).resolve().parents[2]
PATCH = CUSTOM / "patches/airoha/999-08-net-airoha-ppe-policy-pair-lookup.patch"

BASE = CUSTOM / "patches/airoha/999-02-net-airoha-ppe-policy-flow.patch"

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
#define IS_ENABLED(option) (option)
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
		struct airoha_foe_ipv4_tuple orig_tuple, new_tuple;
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
	struct airoha_foe_ipv4_tuple *tuple = egress ? &e->ipv4.new_tuple : &e->ipv4.orig_tuple;
	*tuple = (struct airoha_foe_ipv4_tuple){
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

struct net_device { int ifindex; };
struct airoha_gdm_dev { int unused; };
struct airoha_eth { struct airoha_ppe *ppe; };
struct sk_buff { u32 mark; };
struct iphdr { u8 protocol, tos; };
static unsigned int prepared, registered, returns;
static bool register_ok = true;
static struct airoha_gdm_dev gdm;
#define airoha_ppe_foe_entry_prepare(eth, foe, dev, type, data, proto, tos, out, bridge) \
	(assert(!depth), prepared++, *(out) = &gdm, 0)
#define airoha_ppe_policy_register_slot(ppe, foe, dev, mark, gw, mac, port, master, gen) \
	(assert(!depth), registered++, register_ok && (ppe)->policy_flow.generation == (gen) && \
	 airoha_ppe_policy_mark_lookup_locked(ppe, mark, NULL))
static void airoha_ppe_policy_register_bridge_return(struct airoha_eth *eth,
		struct net_device *egress, struct net_device *conduit,
		const struct airoha_flow_data *data, const u8 *gw_mac,
		u8 proto, u8 tos, u32 mark, u32 gen)
{
	assert(!depth && eth->ppe && egress->ifindex == 3 && conduit->ifindex == 8);
	assert(ether_addr_equal(gw_mac, data->eth.h_dest));
	assert((proto == 6 || proto == 17) && tos == 16 && mark == 0x100 && gen == 7);
	returns++;
}
"""

TX = r"""
static int transmit(struct airoha_ppe *ppe, struct airoha_flow_data data, u8 protocol)
{
	struct airoha_eth device = {ppe}, *eth = &device;
	struct net_device port = {3}, master = {8}, *egress = &port, *conduit = &master;
	struct sk_buff packet = {0x100}, *skb = &packet;
	struct iphdr ip = {protocol, 16}, *iph = &ip;
	struct airoha_foe_ipv4_tuple *new_tuple, *orig_tuple;
	struct airoha_gdm_dev *egress_dev = NULL;
	struct airoha_foe_entry foe_data;
	__typeof__(data.eth) *eth_hdr = &data.eth;
	u32 gw_ip = 99, gen = 7;
	int err;

	prepared = registered = returns = 0;
"""

CASES = r"""
fallback:
	assert(!"unexpected fallback");
	return 0;
}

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
#define SEND(proto, setup, retry) do { \
	assert(!transmit(&ppe, data, proto)); \
	assert(prepared == (setup) && registered == (setup)); \
	assert(returns == (retry) && depth == 0); \
} while (0)
	/* A miss sets up the forward first. A failed registration cannot
	 * seed a return candidate. */
	ppe.policy_flow.active_count = 0;
	other.next = NULL;
	register_ok = false;
	SEND(6, 1, 0);
	register_ok = true;
	SEND(6, 1, 1);

	/* With just one pending or bound forward, retry an unresolved Wi-Fi
	 * neighbour on subsequent packets without preparing the forward. */
	other.next = &f.entry;
	ppe.policy_flow.active_count = 1;
	SEND(6, 0, 1);
	assert(f.last_seen == jiffies);
	f.state = AIROHA_PPE_POLICY_BOUND;
	jiffies++;
	SEND(6, 0, 1);
	assert(f.last_seen == jiffies);
	ppe.policy_flow.active_count = 2;
	SEND(6, 0, 1); /* An unrelated second slot does not imply a return. */
	f.entry.next = &r.entry;
	r.state = AIROHA_PPE_POLICY_PENDING;
	SEND(6, 0, !CONFIG_NET_SWITCHDEV);
	r.state = AIROHA_PPE_POLICY_BOUND;
	SEND(6, 0, !CONFIG_NET_SWITCHDEV);
	assert(f.last_seen == jiffies);
	assert(r.last_seen == (CONFIG_NET_SWITCHDEV ? jiffies : 0));
	unsigned long previous_return = r.last_seen;
	jiffies++;
#define MISS(field, value) do { __typeof__(field) old = field; field = value; \
	SEND(6, 1, 1); field = old; } while (0)
	ppe.policy_flow.generation++;
	SEND(6, 1, 0);
	ppe.policy_flow.generation--;
	ppe.policy_flow.allowed = 0;
	SEND(6, 1, 0);
	ppe.policy_flow.allowed = 0x100;
	MISS(f.mark, 0x200);
	MISS(f.gw_ip, 98);
	MISS(f.gw_mac[0], 8);
	MISS(f.egress_ifindex, 2);
	MISS(f.conduit_ifindex, 9);
	MISS(f.entry.data.ib1, AIROHA_FOE_IB1_BIND_TTL | AIROHA_FOE_IB1_BIND_UDP);
	MISS(data.src_port, 40001);
	MISS(data.eth.h_source[0], 7);
	assert(f.last_seen < jiffies && r.last_seen == previous_return);

	/* A stale or missing return only triggers the bridge resolver. */
#define RETRY(field, value) do { __typeof__(field) old = field; field = value; \
	SEND(6, 0, 1); field = old; } while (0)
	RETRY(ppe.policy_flow.switchdev_nb_registered, false);
	RETRY(ppe.policy_flow.netdev_nb_registered, false);
	RETRY(ppe.policy_flow.netevent_nb_registered, false);
	RETRY(f.entry.next, NULL);
	RETRY(r.entry.type, 0);
	RETRY(r.generation, 6);
	RETRY(r.mark, 0x200);
	RETRY(r.state, 0);
	RETRY(r.gw_ip, 12);
	RETRY(r.entry.data.ib1, AIROHA_FOE_IB1_BIND_TTL);
	RETRY(r.entry.data.ipv4.l2.common.src_mac_hi, 8);
	RETRY(r.entry.data.ipv4.orig_tuple.dest_port, 40001);
	assert(f.last_seen == jiffies && r.last_seen == previous_return);
	f.entry.data.ib1 |= AIROHA_FOE_IB1_BIND_UDP;
	SEND(17, 0, 1);
	r.entry.data.ib1 |= AIROHA_FOE_IB1_BIND_UDP;
	SEND(17, 0, !CONFIG_NET_SWITCHDEV);
}
"""


class PolicyPairTest(unittest.TestCase):
    def test_lookup(self):
        self.assertIn(PATCH.name, (CUSTOM / "apply-customizations.sh").read_text())
        # Apply the incremental patch to the production policy code so the
        # test exercises the TX branch as well as the lookup under its locks.
        policy = BASE.read_text().split("+++ b/drivers/net/ethernet/airoha/airoha_ppe.c\n")[1]
        full = "\n".join(line[1:] for line in policy.splitlines() if line.startswith("+"))
        with tempfile.TemporaryDirectory() as tmp:
            driver = pathlib.Path(tmp) / "airoha_ppe.c"
            driver.write_text(full)
            subprocess.run(["patch", "--batch", "--fuzz=0", "-s", str(driver), "-i", str(PATCH)],
                           check=True)
            patched = driver.read_text()
            helpers, xmit = patched.split("\nint airoha_ppe_policy_candidate_xmit(", 1)
            helpers = helpers.split("\n\tdev_put(br_dev);\n}\n", 1)[1]
            tail = xmit.split("gw_ip = mark_gw_ip ?", 1)[1].split(";\n", 1)[1]
            tail = tail.split("\nfallback:", 1)[0]
            src = pathlib.Path(tmp) / "lookup.c"
            src.write_text(FIXTURE + helpers + TX + tail + CASES)
            binary = src.with_suffix("")
            for switchdev in (1, 0):
                with self.subTest(switchdev=switchdev):
                    subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                                    f"-DCONFIG_NET_SWITCHDEV={switchdev}",
                                    str(src), "-o", str(binary)], check=True)
                    subprocess.run([str(binary)], check=True)
