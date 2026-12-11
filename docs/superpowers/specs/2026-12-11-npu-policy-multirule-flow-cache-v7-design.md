# NPU Policy Multi-Rule and Flow Cache ABI v7

## Goal

Support an ordered IPv4 stateless policy prefix in Core 6, with explicit
`action_id`, list-scoped cache invalidation, and a fixed running flow cache.

## Fixed Bounds

- 8 first-match policy rules.
- 8 policy actions: `0=direct/fallback`, `1..7=policy route`.
- 10 shared address-list objects.
- 4,096 ranges per list and 6,144 ranges in the shared pool.
- 512 flow-cache entries, two ways per set.

The shared-list state-table memory is 10 * 16 KiB = 160 KiB. With rule,
action, range, tunnel, and TX-pool tables the SHM remains below 256 KiB.

## Data Model

- An address-list object owns one canonical range set, one `/8` index, and one
  `/16` state table. A normalized interval may cross `/8` boundaries; its
  bucket index covers every high-byte bucket it intersects. Rules reference
  lists by index.
- Rules are stored in evaluation order. First match selects the action.
- `action_id=0` means return to Linux/CDM. `1..7` resolve to a policy route and
  carry the resolved mark, egress, L2 rewrite, TX metadata, and TTL policy.
- Unsupported rules truncate the NPU prefix. Later rules remain Linux-only.
- One global FE IFC capture prefix covers all offloaded rules.

## Flow Cache

The Core-local two-way cache has 256 sets. The key is the exact IPv4 flow key:
ingress port, source IP, destination IP, protocol, and destination port. Each
entry records `action_id`, matched-rule index, and the rule-prefix epoch.

On miss, Core evaluates the ordered rules normally and inserts the result,
including direct/fallback. On hit, Core validates the rule-prefix epoch and
executes the cached action. A full set evicts the least-recently-used way; the
table never grows beyond 512 entries. The compact entry is 28 bytes and uses a
32-bit age counter, so the Core-local cache occupies 14 KiB.

## Selective Invalidation

No cache sweep is needed on address-list edits. List content generations feed
a deterministic rule-prefix epoch:

`prefix_epoch[i] = max(prefix_epoch[i-1], rule_change_epoch[i])`

A cache entry matched at rule `i` stores `prefix_epoch[i]`. Editing a list used
by rule `i` gives that rule and every later prefix a new epoch. Entries matched
before rule `i` remain valid; stale later entries miss once and are replaced.
Reordering rules changes every affected prefix. Gateway/MAC/action changes use
the same mechanism. The global `cfg_seq` still protects snapshot publication.
The policy epoch remains monotonic across `clear`, and each rule prefix is
advanced with `max(running, dependency_epoch)` so an unchanged later dependency
can never fold back to an older epoch. Flow misses are inserted only after the
final `cfg_seq` stability check.

Entries need no time-based expiry for semantic correctness: the policy is
stateless. LRU only controls capacity.

## User-Space Import

`npu-policyctl` compiles enabled rules in order until the first unsupported
rule, assigns stable action IDs, deduplicates identical address lists, and
uploads one atomic snapshot through generic netlink. It stops at 10 shared
lists as well as 8 rules; the complete nftables fallback remains active.

## Safety

- Odd or changed `cfg_seq` bypasses the cached snapshot and the flow cache.
- Hash collisions compare the full flow key and epoch.
- Non-first fragments never use a cache entry that requires a destination port.
- TTL, checksum, L2 rewrite, and CDM fallback occur per packet on both hits and
  misses.
- Cache memory is Core-local and initialized on Core restart.
- Fixed-width capture, gateway, egress, and ingress names are copied with a
  bounded length before parsing; an unterminated wire string is rejected.
- The roughly 240 KiB tunnel control object and each parser candidate state use
  the vmalloc-backed zero allocator because they are too large for a reliable
  contiguous `kzalloc()` order.
