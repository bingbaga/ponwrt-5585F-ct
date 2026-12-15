"""The sweep invalidates stale bound entries that no software entry owns."""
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
#define HZ 100
#define GFP_KERNEL 0
#define msecs_to_jiffies(ms) ((ms) / 10)
#define min_t(t, a, b) ((a) < (b) ? (a) : (b))
#define GENMASK(h, l) ((0xffffffff << (l)) & (0xffffffff >> (31 - (h))))
#define FIELD_GET(m, v) (((v) & (m)) >> __builtin_ctzl(m))
#define FIELD_PREP(m, v) (((v) << __builtin_ctzl(m)) & (m))
#define AIROHA_FOE_IB1_BIND_STATE GENMASK(29, 28)
#define AIROHA_FOE_IB1_BIND_TIMESTAMP GENMASK(14, 0)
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
		u32 sweep_next, sweep_now;
		unsigned long *sweep_owned;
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
static u32 total_entries = 10000, now = 1000;
static u32 airoha_ppe_get_total_num_entries(struct airoha_ppe *ppe) { return total_entries; }
static u32 airoha_ppe_get_timestamp(struct airoha_ppe *ppe) { return now; }
static unsigned long owned_bits[(10000 + 63) / 64];
static unsigned int bitmap_allocs;
static unsigned long *bitmap_zalloc(u32 n, int gfp) { bitmap_allocs++; return owned_bits; }
static void bitmap_free(unsigned long *b) { assert(b == owned_bits); }
#define set_bit(h, b) ((b)[(h) / 64] |= 1UL << ((h) % 64))
#define test_bit(h, b) (!!((b)[(h) / 64] & (1UL << ((h) % 64))))
static bool airoha_ppe_foe_compare_entry(struct airoha_flow_table_entry *e, struct airoha_foe_entry *hwe) { return true; }
static int stuck_hash = -1, commits;
static int airoha_ppe_foe_commit_entry(struct airoha_ppe *ppe, struct airoha_foe_entry *e, u32 hash, bool rx_wlan) {
	assert(depth == 1); commits++;
	if ((int)hash == stuck_hash) return 0;
	*(struct airoha_foe_entry *)(ppe->foe + hash * sizeof(*e)) = *e; return 0;
}
static struct airoha_foe_entry *airoha_ppe_foe_get_entry_locked(struct airoha_ppe *ppe, u32 hash) { assert(depth == 1); return ppe->foe + hash * sizeof(struct airoha_foe_entry); }
static unsigned int delays[8];
static unsigned int delay_count;
static void schedule_delayed_work(struct delayed_work *w, unsigned int d) { assert(delay_count < 8); delays[delay_count++] = d; }
"""

CASES = r"""
static struct airoha_ppe ppe;
static struct airoha_foe_entry table[10000];
/* Hardware index 0x100 is owned by a slot that hangs off software bucket 0x2000. */
static struct airoha_flow_table_entry owner;
static struct airoha_foe_entry *at(u32 h) { return table + h; }
static u32 state(u32 h) { return FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, at(h)->ib1); }
static void bind(u32 h, u32 age) { at(h)->ib1 = FIELD_PREP(AIROHA_FOE_IB1_BIND_STATE, AIROHA_FOE_STATE_BIND) | ((now - age) & AIROHA_FOE_IB1_BIND_TIMESTAMP); }

int main(void)
{
	memset(owned_bits, 0, sizeof(owned_bits));
	ppe.foe = table;
	owner.hash = 0x100; owner.data.ib1 = FIELD_PREP(AIROHA_FOE_IB1_BIND_STATE, AIROHA_FOE_STATE_BIND);
	ppe.foe_flow[0x2000] = &owner;
	bind(0x100, 300);	/* owned, never touched */
	bind(0x200, 300);	/* stale orphan */
	bind(0x300, 5);		/* fresh orphan, left alone this round */
	bind(0x400, 300); at(0x400)->ib1 = FIELD_PREP(AIROHA_FOE_IB1_BIND_STATE, AIROHA_FOE_STATE_UNBIND);
	/* first chunk 0..8192 */
	airoha_ppe_policy_sweep_work(&ppe.policy_flow.sweep_work.work);
	assert(bitmap_allocs == 1 && ppe.policy_flow.sweep_owned == owned_bits);
	assert(test_bit(0x100, owned_bits) && !test_bit(0x200, owned_bits));
	assert(commits == 1);
	assert(state(0x100) == AIROHA_FOE_STATE_BIND);
	assert(state(0x200) == AIROHA_FOE_STATE_INVALID);
	assert(state(0x300) == AIROHA_FOE_STATE_BIND);
	assert(state(0x400) == AIROHA_FOE_STATE_UNBIND);
	assert(ppe.policy_flow.sweep_orphans == 1 && ppe.policy_flow.sweep_verify_fail == 0);
	assert(ppe.policy_flow.sweep_next == 8192 && delays[0] == 2);
	/* second chunk: a stale entry in DRAM whose write does not stick */
	bind(9000, 300); stuck_hash = 9000;
	airoha_ppe_policy_sweep_work(&ppe.policy_flow.sweep_work.work);
	assert(ppe.policy_flow.sweep_verify_fail == 1 && ppe.policy_flow.sweep_orphans == 2);
	assert(ppe.policy_flow.sweep_owned == NULL && delays[1] == 30 * HZ);
	/* next round the fresh orphan has aged and is removed */
	now += 100; stuck_hash = -1;
	airoha_ppe_policy_sweep_work(&ppe.policy_flow.sweep_work.work);
	assert(state(0x300) == AIROHA_FOE_STATE_INVALID);
	assert(depth == 0);
	return 0;
}
"""


class SweepTest(unittest.TestCase):
    def test_sweep_invalidates_only_stale_ownerless_bound_entries(self):
        text = PATCH.read_text()
        driver = text.split("+++ b/drivers/net/ethernet/airoha/airoha_ppe.c")[1]
        full = "\n".join(line[1:] for line in driver.splitlines() if line.startswith("+"))
        start = full.index("/* Slots and flow table entries hang off the software hash bucket")
        sweep = full[start:].split("static void airoha_ppe_policy_flow_init(")[0]
        defines = "\n".join(line[1:] for line in text.splitlines() if line.startswith("+#define AIROHA_PPE_POLICY_SWEEP_"))
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory) / "sweep.c"
            program.write_text(FIXTURE + defines + "\n" + sweep + CASES)
            binary = program.with_suffix("")
            subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-O2", "-Wall", "-Werror",
                            "-Wno-unused-variable", "-Wno-unused-but-set-variable", "-Wno-unused-function", str(program), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
