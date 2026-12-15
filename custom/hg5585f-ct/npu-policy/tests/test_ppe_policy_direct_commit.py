"""Bind a fresh policy candidate on its first packet while the table has room."""
import pathlib
import subprocess
import tempfile
import unittest

CUSTOM = pathlib.Path(__file__).resolve().parents[2]
PATCH = CUSTOM / "patches/airoha/999-02-net-airoha-ppe-policy-flow.patch"

FIXTURE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint32_t __be32;
typedef uint64_t u64;
typedef unsigned long gfp_t;
#define ENOMEM 12
#define ETH_ALEN 6
#define EIO 5
#define HZ 100
#define jiffies 1000UL
struct airoha_flow_table_entry;
struct hlist_node { struct airoha_flow_table_entry *next; };
struct list_head { struct list_head *prev, *next; };
struct hlist_head { struct airoha_flow_table_entry *first; };
#define hlist_add_head(node, head) do { \
	struct airoha_flow_table_entry *__e = container_of(node, struct airoha_flow_table_entry, list); \
	__e->list.next = (head)->first; (head)->first = __e; } while (0)
#define hlist_for_each_entry(e, head, member) \
	for (e = (head)->first; e; e = (e)->member.next)
#define INIT_LIST_HEAD(h) do { (h)->next = (h); (h)->prev = (h); } while (0)
#define list_empty(h) ((h)->next == (h))
#define list_move_tail(node, head) do { \
	(node)->prev->next = (node)->next; (node)->next->prev = (node)->prev; \
	(node)->prev = (head)->prev; (node)->next = (head); \
	(head)->prev->next = (node); (head)->prev = (node); } while (0)
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#define list_first_entry(h, t, m) container_of((h)->next, t, m)
enum { FLOW_TYPE_L2_SUBFLOW = 3, FLOW_TYPE_L4_POLICY = 7, AIROHA_PPE_POLICY_PENDING = 1, AIROHA_PPE_POLICY_BOUND = 2,
       AIROHA_PPE_POLICY_FREE = 0 };
struct airoha_foe_entry { u32 ib1; u32 tuple[4]; };
struct airoha_flow_table_entry {
	int type; u32 hash; u32 cookie; void *egress_dev; struct hlist_node list;
	struct airoha_foe_entry data;
};
struct airoha_ppe_policy_slot {
	struct list_head pool_node; u32 generation, mark; __be32 gw_ip; int egress_ifindex, conduit_ifindex;
	unsigned long created, last_seen; u8 gw_mac[6]; u8 state;
	struct airoha_flow_table_entry entry;
};
struct airoha_gdm_dev { int dummy; };
struct airoha_ppe {
	struct {
		struct airoha_ppe_policy_slot *slots;
		struct list_head free_list, active_list;
		unsigned int active_count, candidates, bound, pending, direct, stale, fallback, commit_errors;
		int generation;
	} policy_flow;
	struct hlist_head foe_flow[8192];
};
static int ppe_lock, depth;
#define spin_lock_bh(p) assert(depth++ == 0)
#define spin_unlock_bh(p) assert(depth-- == 1)
#define spin_lock(p) assert(depth == 1)
#define spin_unlock(p) assert(depth == 1)
#define READ_ONCE(x) (x)
#define atomic_read(p) (*(p))
#define AIROHA_PPE_POLICY_GC_INTERVAL (5 * HZ)
#define schedule_delayed_work(w, d) ((void)0)
static struct { int dummy; } gc_work;
static unsigned int commits, commit_rc;
static u32 commit_hash;
static struct airoha_foe_entry commit_data;
static int airoha_ppe_foe_commit_entry(struct airoha_ppe *ppe, struct airoha_foe_entry *e, u16 hash, bool rx_wlan)
{
	assert(depth == 1);
	commits++; commit_hash = hash; commit_data = *e; return commit_rc;
}
static u32 airoha_ppe_foe_get_entry_hash(struct airoha_ppe *ppe, struct airoha_foe_entry *e) { return 0x1234; }
static bool airoha_ppe_foe_compare_entry(struct airoha_flow_table_entry *e, struct airoha_foe_entry *key)
{
	return !memcmp(&e->data, key, sizeof(*key));
}
static bool airoha_ppe_policy_mark_lookup_locked(struct airoha_ppe *ppe, u32 mark, void *gw) { return true; }
__attribute__((unused)) static void airoha_ppe_policy_slot_release_locked(struct airoha_ppe *ppe, struct airoha_ppe_policy_slot *s, bool stale) {}
"""

CASES = r"""
static struct airoha_ppe ppe;
static struct airoha_ppe_policy_slot slots[2];
static struct airoha_foe_entry key;

static void reset(unsigned int active)
{
	memset(&ppe, 0, sizeof(ppe));
	memset(slots, 0, sizeof(slots));
	commits = commit_rc = 0;
	key = (struct airoha_foe_entry){ .ib1 = 1, .tuple = {1, 2, 3, 4} };
	ppe.policy_flow.slots = slots;
	INIT_LIST_HEAD(&ppe.policy_flow.free_list);
	INIT_LIST_HEAD(&ppe.policy_flow.active_list);
	for (int i = 0; i < 2; i++) {
		INIT_LIST_HEAD(&slots[i].pool_node);
		list_move_tail(&slots[i].pool_node, &ppe.policy_flow.free_list);
	}
	ppe.policy_flow.active_count = active;
	ppe.policy_flow.generation = 7;
	/* Active slots above the two fixtures stand for other flows. */
	for (unsigned int i = 2; i < active; i++) {
		static struct airoha_ppe_policy_slot others[4096];
		INIT_LIST_HEAD(&others[i].pool_node);
		list_move_tail(&others[i].pool_node, &ppe.policy_flow.active_list);
	}
}

int main(void)
{
	struct airoha_gdm_dev gdm;

	/* Below the watermark the first packet binds the entry. */
	reset(0);
	assert(airoha_ppe_policy_register_slot(&ppe, &key, &gdm, 0x100, 0, (u8[]){1, 2, 3, 4, 5, 6}, 3, 8, 7));
	assert(commits == 1 && commit_hash == 0x1234 && !memcmp(&commit_data, &key, sizeof(key)));
	assert(slots[0].state == AIROHA_PPE_POLICY_BOUND && slots[0].entry.hash == 0x1234);
	assert(ppe.policy_flow.bound == 1 && ppe.policy_flow.pending == 0 && ppe.policy_flow.direct == 1);
	/* The same flow registers again without a second commit. */
	assert(airoha_ppe_policy_register_slot(&ppe, &key, &gdm, 0x100, 0, (u8[]){1, 2, 3, 4, 5, 6}, 3, 8, 7));
	assert(commits == 1 && ppe.policy_flow.bound == 1);

	/* At the watermark the candidate waits for the next miss. */
	reset(AIROHA_PPE_POLICY_DIRECT_WATERMARK);
	assert(airoha_ppe_policy_register_slot(&ppe, &key, &gdm, 0x100, 0, (u8[]){1, 2, 3, 4, 5, 6}, 3, 8, 7));
	assert(commits == 0);
	assert(slots[0].state == AIROHA_PPE_POLICY_PENDING && slots[0].entry.hash == 0xffff);
	assert(ppe.policy_flow.pending == 1 && ppe.policy_flow.bound == 0 && ppe.policy_flow.direct == 0);
	airoha_ppe_policy_commit_fresh(&ppe, &slots[0]);
	assert(commits == 0 && slots[0].state == AIROHA_PPE_POLICY_PENDING);

	/* A failed commit keeps the two packet mode. */
	reset(0);
	commit_rc = -EIO;
	assert(airoha_ppe_policy_register_slot(&ppe, &key, &gdm, 0x100, 0, (u8[]){1, 2, 3, 4, 5, 6}, 3, 8, 7));
	assert(commits == 1 && slots[0].state == AIROHA_PPE_POLICY_PENDING && slots[0].entry.hash == 0xffff);
	assert(ppe.policy_flow.pending == 1 && ppe.policy_flow.bound == 0 && ppe.policy_flow.direct == 0);

	/* A stale generation never binds. */
	reset(0);
	commit_rc = 0;
	assert(airoha_ppe_policy_register_slot(&ppe, &key, &gdm, 0x100, 0, (u8[]){1, 2, 3, 4, 5, 6}, 3, 8, 7));
	commits = 0;
	slots[0].generation--;
	airoha_ppe_policy_commit_fresh(&ppe, &slots[0]);
	assert(commits == 0 && slots[0].state == AIROHA_PPE_POLICY_BOUND);
	assert(depth == 0);
	return 0;
}
"""


class DirectCommitTest(unittest.TestCase):
    def test_first_packet_binds_below_watermark(self):
        text = PATCH.read_text()
        driver = text.split("+++ b/drivers/net/ethernet/airoha/airoha_ppe.c")[1]
        full = "\n".join(line[1:] for line in driver.splitlines() if line.startswith("+"))
        register = "static bool airoha_ppe_policy_register_slot(" + full.split("static bool airoha_ppe_policy_register_slot(")[1].split("static void airoha_ppe_policy_register_bridge_return(")[0]
        fresh = "static void airoha_ppe_policy_commit_fresh(" + full.split("static void airoha_ppe_policy_commit_fresh(")[1].split("static bool airoha_ppe_policy_register_slot(")[0]
        defines = "\n".join(line[1:] for line in text.splitlines() if line.startswith("+#define AIROHA_PPE_POLICY_MAX_FLOWS") or line.startswith("+#define AIROHA_PPE_POLICY_DIRECT_WATERMARK"))
        with tempfile.TemporaryDirectory() as tmp:
            program = pathlib.Path(tmp) / "direct.c"
            program.write_text(FIXTURE + defines + "\n" + fresh + register + CASES)
            binary = program.with_suffix("")
            subprocess.run(["cc", "-std=gnu11", "-O2", "-Wall", "-Werror", "-Wno-unused-variable", str(program), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
