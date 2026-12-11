# NPU Policy Large Address Lists ABI v6 Design

## Intent

Raise NPU address-list eligibility from 64 raw prefixes to geolocation-scale
IPv4 sets. The reference `Loyalsoldier/geoip` CN snapshot contains 4,137 IPv4
CIDRs and collapses to 2,807 disjoint `/8`-segment ranges. Its minimal explicit
IPv4 complement contains 9,412 prefixes, so the accelerated path must retain
the original set and invert the membership result.

## Goals

- Offload one source and one destination IPv4 list with up to 4,096 ranges per
  direction and 6,144 ranges total.
- Build one sorted, disjoint interval representation when a list is saved.
- Use a 2-bit `/16` state table for constant-time `none` and `all` decisions.
- Use a 256-entry `/8` index to bound binary search to the relevant bucket.
- Keep `not in CN` exact without materializing the CN complement.
- Support LuCI file import for large lists while retaining manual small lists.
- Keep the complete nftables policy as the correctness fallback.

## Non-goals

- IPv6, conntrack, NAT, arbitrary nft expressions, or multiple NPU actions.
- Trusting userspace state tables without rebuilding/validating them in kernel.
- Copying the large range tables into the Core 6 stack.
- Claiming live throughput before the router is recovered.

## Fixed ABI v6

```c
#define TUN3_MAX_POLICY_RANGES             6144U
#define TUN3_MAX_POLICY_RANGES_PER_SET     4096U
#define TUN3_POLICY_RANGE_BUCKETS           256U
#define TUN3_POLICY_CLASS_BLOCKS          65536U
#define TUN3_POLICY_CLASS_WORDS            4096U

struct tun3_policy_range { tun_u32 start; tun_u32 end; };

struct tun3_policy_range_set {
	tun_u32 range_offset;
	tun_u32 range_count;
	tun_u32 bucket_start[TUN3_POLICY_RANGE_BUCKETS];
	tun_u32 bucket_end[TUN3_POLICY_RANGE_BUCKETS]; /* exclusive */
};
```

The SHM carries source and destination range-set descriptors, one shared range
pool, and one 16 KiB 2-bit state table per direction. The linked struct must be
smaller than the reserved 256 KiB SHM region.

Each normalized interval is split at `/8` boundaries so a bucket is always a
contiguous slice. Overlapping and adjacent CIDRs are merged first. The two-bit
`/16` states are `none=0`, `all=1`, `mixed=2`, `reserved=3`.

## Membership Algorithm

1. Select the 2-bit state for `ip >> 16`.
2. Return false for `none` and true for `all` without a range search.
3. For `mixed`, select `bucket = ip >> 24` and binary-search only that bucket's
   sorted interval slice.
4. Apply rule inversion after exact membership: `invert ? !inside : inside`.

The generic-netlink SET message uploads canonical interval arrays. Kernel code
independently validates ordering, non-overlap, `/8` containment, limits, shared
sets, capture containment, and rebuilds the bucket indices and state tables.

## Correctness and Reloading

Core 6 reads the range tables from uncached SHM and performs each policy lookup
inside the existing `cfg_seq` seqlock. A per-packet sequence change falls back
to Linux instead of mixing old descriptors with new table data. The full
nftables policy remains installed after successful NPU publication.

For a complete IPv4 `not in CN` semantic, FE IFC capture must be
`0.0.0.0/0`. The logical exclusion list must also contain private, loopback,
link-local, multicast, and reserved destinations so LAN and local traffic keep
their normal Linux route.

## Large-list Import

LuCI offers a `FileUpload` field rooted at `/etc/npu-policy/lists`. The imported
file accepts one CIDR per line, ignores blank/comment/IPv6 lines, and rejects
malformed IPv4 entries. Manual list entries remain supported and are merged
with imported entries by the compiler. The runtime NPU never opens the file.

## Failure Behavior

- More than 4,096 ranges in one direction or 6,144 total rejects NPU install;
  nftables remains active.
- Invalid/cross-bucket intervals, non-canonical overlap, malformed capture, or
  an inverted condition without a list are rejected before publication.
- If the FE IFC capture does not contain every destination interval, NPU is not
  eligible.

## Verification

- Host matcher tests for none/all/mixed states, bucket boundaries, inversion,
  malformed metadata, and limits.
- Range compiler tests for CIDR normalization, overlap/adjacent merge, `/8`
  splitting, shared source/destination sets, and >4,096 rejection.
- Shell tests for imported files, IPv6 filtering, netlink file arguments, and
  nftables fallback generation.
- LuCI contract tests for upload root, ACL path, and large-list eligibility.
- RV32 `.text`-only build, kernel rebuild, manifest/rootfs checks, and final
  image hashes.
