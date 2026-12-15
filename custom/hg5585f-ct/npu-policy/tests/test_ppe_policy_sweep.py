"""The sweep invalidates bound entries that no software entry owns."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

CUSTOM = Path(__file__).resolve().parents[2]
PATCH = CUSTOM / "patches/airoha/999-02-net-airoha-ppe-policy-flow.patch"

FIXTURE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uint32_t u32;
typedef uint16_t u16;
#define HZ 100
#define msecs_to_jiffies(ms) ((ms) / 10)
#define min_t(t, a, b) ((a) < (b) ? (a) : (b))
#define AIROHA_FOE_IB1_BIND_STATE GENMASK(1, 0)
#define GENMASK(h, l) ((0xffffffff << (l)) & (0xffffffff >> (31 - (h))))
#define FIELD_GET(m, v) ((v) & (m))
#define FIELD_PREP(m, v) ((v) & (m))
#define AIROHA_FOE_STATE_BIND 2
#define AIROHA_FOE_STATE_INVALID 0
#define AIROHA_FOE_STATE_UNBIND 1
struct airoha_foe_entry { u32 ib1; u32 tuple[4]; };
struct airoha_flow_table_entry { int type; u32 hash; struct airoha_flow_table_entry *list; struct airoha_foe_entry data; };
#define hlist_for_each_entry(e, head, member) for (e = *(head); e; e = (e)->member)
struct list_head { struct list_head *prev, *next; };
struct work_struct { int dummy; };
struct delayed_work { struct work_struct work; };
struct airoha_ppe {
	struct {
		unsigned int release_verify_fail, sweep_orphans, sweep_verify_fail;
		u32 sweep_next;
		struct delayed_work sweep_work;
	} policy_flow;
	void *foe;
	struct airoha_flow_table_entry *foe_flow[10000];
};
static int ppe_lock, depth;
#define spin_lock_bh(p) assert(depth++ == 0)
#define spin_unlock_bh(p) assert(depth-- == 1)
#define container_of(p, t, m) ((t *)((char *)(p) - offsetof(t, m)))
#include <stddef.h>
static u32 total_entries = 10000;
static u32 airoha_ppe_get_total_num_entries(struct airoha_ppe *ppe) { return total_entries; }
static bool compare_result = true;
static bool airoha_ppe_foe_compare_entry(struct airoha_flow_table_entry *e, struct airoha_foe_entry *hwe) { return compare_result && !memcmp(&e->data, hwe, sizeof(*hwe)); }
static int stuck_hash = -1, commits;
static int airoha_ppe_foe_commit_entry(struct airoha_ppe *ppe, struct airoha_foe_entry *e, u32 hash, bool rx_wlan) {
	assert(depth == 1); commits++;
	if ((int)hash == stuck_hash) return 0;
	*(struct airoha_foe_entry *)(ppe->foe + hash * sizeof(*e)) = *e; return 0;
}
static struct airoha_foe_entry *airoha_ppe_foe_get_entry_locked(struct airoha_ppe *ppe, u32 hash) { assert(depth == 1); return ppe->foe + hash * sizeof(struct airoha_foe_entry); }
static unsigned int delays[4];
static unsigned int delay_count;
static void schedule_delayed_work(struct delayed_work *w, unsigned int d) { delays[delay_count++] = d; }
"""

CASES = r"""
static struct airoha_ppe ppe;
static struct airoha_foe_entry table[10000];
static struct airoha_flow_table_entry owner, other;

int main(void)
{
	struct airoha_foe_entry bound = { .ib1 = AIROHA_FOE_STATE_BIND, .tuple = {1, 2, 3, 4} };
	ppe.foe = table;
	/* 0: orphan, 1: owned, 2: unbind, 3: listed under another tuple. */
	table[0] = bound; table[1] = bound; table[2] = bound; table[3] = bound;
	table[2].ib1 = AIROHA_FOE_STATE_UNBIND;
	owner.hash = 1; owner.data = bound;
	table[1] = bound;
	other.hash = 3; other.data = bound; other.data.tuple[0] = 9;
	table[3] = bound;
	ppe.foe_flow[1] = &owner;
	ppe.foe_flow[3] = &other;
	airoha_ppe_policy_sweep_work(&ppe.policy_flow.sweep_work.work);
	assert(commits == 2);
	assert(table[0].ib1 == AIROHA_FOE_STATE_INVALID);
	assert(table[1].ib1 == AIROHA_FOE_STATE_BIND);
	assert(table[2].ib1 == AIROHA_FOE_STATE_UNBIND);
	assert(table[3].ib1 == AIROHA_FOE_STATE_INVALID);
	assert(ppe.policy_flow.sweep_orphans == 2 && ppe.policy_flow.sweep_verify_fail == 0);
	/* 10000 entries in 8192 chunks: the second pass finishes the table. */
	assert(ppe.policy_flow.sweep_next == 8192 && delays[0] == 2);
	commits = 0;
	airoha_ppe_policy_sweep_work(&ppe.policy_flow.sweep_work.work);
	assert(commits == 0 && ppe.policy_flow.sweep_next == 0 && delays[1] == 30 * HZ);
	/* An entry that stays bound after the write is counted, not lost. */
	table[9000] = bound; stuck_hash = 9000;
	airoha_ppe_policy_sweep_work(&ppe.policy_flow.sweep_work.work);
	/* 9000 lies in the second chunk of the next round. */
	airoha_ppe_policy_sweep_work(&ppe.policy_flow.sweep_work.work);
	airoha_ppe_policy_sweep_work(&ppe.policy_flow.sweep_work.work);
	assert(ppe.policy_flow.sweep_verify_fail == 1 && ppe.policy_flow.sweep_orphans == 3);
	assert(depth == 0);
	return 0;
}
"""


class SweepTest(unittest.TestCase):
    def test_sweep_invalidates_only_ownerless_bound_entries(self):
        text = PATCH.read_text()
        driver = text.split("+++ b/drivers/net/ethernet/airoha/airoha_ppe.c")[1]
        full = "\n".join(line[1:] for line in driver.splitlines() if line.startswith("+"))
        start = full.index("/* AN7581 only looks up a bound entry at the index")
        sweep = full[start:].split("static void airoha_ppe_policy_flow_init(")[0]
        defines = "\n".join(line[1:] for line in text.splitlines() if line.startswith("+#define AIROHA_PPE_POLICY_SWEEP_"))
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "sweep.c"
            program.write_text(FIXTURE + defines + "\n" + sweep + CASES)
            binary = program.with_suffix("")
            subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-O2", "-Wall", "-Werror",
                            "-Wno-unused-variable", str(program), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
