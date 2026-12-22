// SPDX-License-Identifier: GPL-2.0-only
/*
 * airoha-npu-audit-acct: publish per-flow conntrack byte deltas for the
 * Airoha NPU audit firmware (Core 4), which aggregates real LAN-host traffic
 * without any per-packet CPU work. Records are written into a fixed reserved
 * NPU DRAM window shared with the firmware (npu_audit_abi.h, ABI v4).
 *
 * Only flows whose accounting counters changed since the previous walk are
 * reported, at most AIROHA_ACCT_REC_CAP records per walk.
 */
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/jhash.h>
#include <linux/jiffies.h>
#include <linux/ktime.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/workqueue.h>
#include <linux/in.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/netfilter/nf_conntrack_acct.h>
#include <net/netfilter/nf_conntrack_core.h>
#include <net/netfilter/nf_conntrack_tuple.h>

#define DRV_NAME "airoha_npu_audit_acct"

#define ACCT_REGION_PHYS	0x84980000UL
#define ACCT_REC_CAP		4096U
#define ACCT_HDR_WORDS		4U
#define ACCT_MAGIC		0x4e504652U /* "NPFR" */
#define ACCT_WALK_MS		200U
/* Open-addressing table sized for twice the record cap. */
#define ACCT_SLOT_CAP		8192U
#define ACCT_SLOT_MASK		(ACCT_SLOT_CAP - 1U)

struct acct_flow {
	u32 src, dst, sport, dport, proto;
	u64 tx, rx;
	u32 walk;
};

struct acct_state {
	void __iomem *region;
	struct delayed_work work;
	struct acct_flow *slots;
	u64 walks, flows, records, drops;
	u32 walk_id, seq;
	bool enabled;
};

static struct dentry *acct_dir;
static struct acct_state *acct;

static u32 acct_key(const struct acct_flow *f)
{
	u32 words[5] = { f->src, f->dst, f->sport, f->dport, f->proto };
	return jhash2(words, 5, 0);
}

static struct acct_flow *acct_slot(const struct acct_flow *key)
{
	u32 index = acct_key(key) & ACCT_SLOT_MASK;

	for (u32 probe = 0; probe < ACCT_SLOT_CAP; probe++) {
		struct acct_flow *slot = &acct->slots[index];

		if (!slot->proto)
			return slot;
		if (slot->src == key->src && slot->dst == key->dst &&
		    slot->sport == key->sport && slot->dport == key->dport &&
		    slot->proto == key->proto)
			return slot;
		index = (index + 1U) & ACCT_SLOT_MASK;
	}
	return NULL;
}

static void acct_evict_stale(void)
{
	for (u32 index = 0; index < ACCT_SLOT_CAP; index++) {
		struct acct_flow *slot = &acct->slots[index];

		/* Keep the current and the previous walk; forget flows the
		 * conntrack table no longer contains. */
		if (slot->proto && slot->walk + 1U < acct->walk_id)
			memset(slot, 0, sizeof(*slot));
	}
}

static bool acct_lan_address(__be32 address)
{
	return ipv4_is_private_10(address) || ipv4_is_private_172(address) ||
	       ipv4_is_private_192(address);
}

static int acct_collect(struct nf_conn *ct, u32 *count)
{
	const struct nf_conntrack_tuple *tuple;
	const struct nf_conn_acct *acct_ext;
	struct acct_flow key = { 0 }, *slot;
	u32 orig, reply, tx = 0, rx = 0, port, ip;
	u64 tx_total, rx_total;
	void *record;

	if (!nf_ct_is_confirmed(ct) || nf_ct_is_dying(ct) ||
	    nf_ct_net(ct) != &init_net)
		return 0;
	tuple = nf_ct_tuple(ct, IP_CT_DIR_ORIGINAL);
	if (!tuple || tuple->src.l3num != NFPROTO_IPV4)
		return 0;
	acct_ext = nf_conn_acct_find(ct);
	if (!acct_ext)
		return 0;

	/* Attribute the flow to its private (LAN) endpoint: upload is what the
	 * LAN host sent, download is what it received. */
	if (acct_lan_address(tuple->src.u3.ip)) {
		ip = ntohl(tuple->src.u3.ip);
		port = ntohs(tuple->dst.u.all);
		orig = IP_CT_DIR_ORIGINAL;
		reply = IP_CT_DIR_REPLY;
	} else if (acct_lan_address(tuple->dst.u3.ip)) {
		ip = ntohl(tuple->dst.u3.ip);
		port = ntohs(tuple->src.u.all);
		orig = IP_CT_DIR_REPLY;
		reply = IP_CT_DIR_ORIGINAL;
	} else {
		return 0;
	}
	tx_total = atomic64_read(&acct_ext->counter[orig].bytes);
	rx_total = atomic64_read(&acct_ext->counter[reply].bytes);

	/* The ABI publishes host-order addresses and ports. */
	key.src = ntohl(tuple->src.u3.ip);
	key.dst = ntohl(tuple->dst.u3.ip);
	key.sport = ntohs(tuple->src.u.all);
	key.dport = ntohs(tuple->dst.u.all);
	key.proto = tuple->dst.protonum;
	slot = acct_slot(&key);
	if (!slot) {
		acct->drops++;
		return 0;
	}
	if (!slot->proto) {
		slot->src = key.src; slot->dst = key.dst;
		slot->sport = key.sport; slot->dport = key.dport;
		slot->proto = key.proto;
		acct->flows++;
	}
	slot->walk = acct->walk_id;
	if (tx_total > slot->tx)
		tx = min_t(u64, tx_total - slot->tx, 0xffffffffU);
	if (rx_total > slot->rx)
		rx = min_t(u64, rx_total - slot->rx, 0xffffffffU);
	slot->tx = tx_total;
	slot->rx = rx_total;
	if (!tx && !rx)
		return 0;
	if (*count >= ACCT_REC_CAP) {
		acct->drops++;
		return 0;
	}

	record = acct->region + ACCT_HDR_WORDS * 4U + (*count) * 16U;
	writel(ip, record);
	writel(tx, record + 4U);
	writel(rx, record + 8U);
	writel((key.proto << 24) | (port << 8), record + 12U);
	(*count)++;
	acct->records++;
	return 0;
}

static void acct_walk(struct work_struct *work)
{
	struct hlist_nulls_head *hash;
	unsigned int size, bucket;
	u32 count = 0, walk_ms = (u32)ktime_to_ms(ktime_get());

	if (!acct || !acct->enabled)
		return;
	rcu_read_lock();
	/* nf_conntrack_generation is not exported to modules; the nulls
	 * marker check below restarts a bucket if the table is resized. */
	size = nf_conntrack_htable_size;
	hash = nf_conntrack_hash;
	acct->walk_id++;
	acct->seq |= 1U;
	writel(acct->seq, acct->region + 12U);
	wmb();

	for (bucket = 0; bucket < size; bucket++) {
		struct nf_conntrack_tuple_hash *h;
		struct hlist_nulls_node *n;

restart:
		hlist_nulls_for_each_entry_rcu(h, n, &hash[bucket], hnnode) {
			struct nf_conn *ct = nf_ct_tuplehash_to_ctrack(h);
			struct hlist_nulls_node *tmp = n;

			/* Restart if the table was resized under us. */
			while (!is_a_nulls(tmp))
				tmp = rcu_dereference(hlist_nulls_next_rcu(tmp));
			if (get_nulls_value(tmp) != bucket) {
				bucket = 0;
				goto restart;
			}
			acct_collect(ct, &count);
		}
	}
	rcu_read_unlock();
	acct_evict_stale();
	wmb();
	writel(count, acct->region + 4U);
	writel(walk_ms, acct->region + 8U);
	acct->seq++;
	writel(acct->seq, acct->region + 12U);
	acct->walks++;
	schedule_delayed_work(&acct->work, msecs_to_jiffies(ACCT_WALK_MS));
}

static void acct_publish_magic(void)
{
	writel(ACCT_MAGIC, acct->region);
	writel(0, acct->region + 4U);
	writel(0, acct->region + 8U);
	writel(acct->seq, acct->region + 12U);
}

static int acct_enable(bool enable)
{
	if (enable == acct->enabled)
		return 0;
	if (enable) {
		if (!acct->slots) {
			acct->slots = kvcalloc(ACCT_SLOT_CAP, sizeof(*acct->slots),
					       GFP_KERNEL);
			if (!acct->slots)
				return -ENOMEM;
		}
		acct->enabled = true;
		acct_publish_magic();
		schedule_delayed_work(&acct->work, 0);
	} else {
		acct->enabled = false;
		cancel_delayed_work_sync(&acct->work);
		writel(0, acct->region + 4U);
		acct->seq += 2U;
		writel(acct->seq, acct->region + 12U);
		memset(acct->slots, 0, ACCT_SLOT_CAP * sizeof(*acct->slots));
	}
	return 0;
}

static ssize_t acct_enable_write(struct file *file, const char __user *buf,
				 size_t len, loff_t *pos)
{
	char text[8];
	bool value;
	int err;

	if (len >= sizeof(text))
		return -EINVAL;
	if (copy_from_user(text, buf, len))
		return -EFAULT;
	text[len] = '\0';
	err = kstrtobool(text, &value);
	if (err)
		return err;
	err = acct_enable(value);
	return err ? err : len;
}

static int acct_status_show(struct seq_file *s, void *v)
{
	seq_printf(s, "enabled=%u region_phys=0x%08lx record_cap=%u walk_ms=%u\n",
		   acct ? acct->enabled : 0, ACCT_REGION_PHYS, ACCT_REC_CAP, ACCT_WALK_MS);
	if (acct)
		seq_printf(s, "walks=%llu flows=%llu records=%llu drops=%llu seq=%u\n",
			   acct->walks, acct->flows, acct->records, acct->drops, acct->seq);
	return 0;
}

static const struct file_operations acct_enable_fops = {
	.owner = THIS_MODULE,
	.write = acct_enable_write,
	.llseek = noop_llseek,
};

DEFINE_SHOW_ATTRIBUTE(acct_status);

static int __init acct_init(void)
{
	int err;

	acct = kzalloc(sizeof(*acct), GFP_KERNEL);
	if (!acct)
		return -ENOMEM;
	INIT_DELAYED_WORK(&acct->work, acct_walk);
	acct->region = ioremap(ACCT_REGION_PHYS,
			       ACCT_HDR_WORDS * 4U + ACCT_REC_CAP * 16U);
	if (!acct->region) {
		err = -ENOMEM;
		goto free_state;
	}
	acct->seq = 2U;
	acct_publish_magic();
	acct_dir = debugfs_create_dir(DRV_NAME, NULL);
	if (!acct_dir) {
		err = -ENODEV;
		goto unmap;
	}
	debugfs_create_file("enable", 0600, acct_dir, NULL, &acct_enable_fops);
	debugfs_create_file("status", 0400, acct_dir, NULL, &acct_status_fops);
	pr_info(DRV_NAME ": region 0x%08lx ready (disabled)\n", ACCT_REGION_PHYS);
	return 0;

unmap:
	iounmap(acct->region);
free_state:
	kfree(acct);
	acct = NULL;
	return err;
}

static void __exit acct_exit(void)
{
	debugfs_remove_recursive(acct_dir);
	if (acct) {
		acct_enable(false);
		iounmap(acct->region);
		kvfree(acct->slots);
		kfree(acct);
		acct = NULL;
	}
}

module_init(acct_init);
module_exit(acct_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("ponwrt-5585F-ct");
MODULE_DESCRIPTION("Airoha NPU audit flow accounting via conntrack deltas");
