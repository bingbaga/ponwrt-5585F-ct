# NPU Policy LuCI and Fixed Address-List Offload Design

## Intent

Provide an operator-friendly LuCI workflow modeled on RouterOS mangle: named IPv4 address lists, ordered first-match rules, direct or policy-route actions, and explicit policy-route definition. Preserve the existing one-rule Core 6 fast path as an opportunistic accelerator while keeping the complete rule set in nftables for correctness.

## User decisions

- Extend `luci-app-airoha-npu` instead of creating a second LuCI package.
- “Direct” means no mark and normal Linux main-table routing.
- NPU may only take actions that can be proven equivalent; all other cases use nftables fallback.
- Saved address lists are compiled into a fixed Core 6 structure. Packet-time membership checks run on NPU, not ARM64.

## Goals

- Three menu pages: Address Lists, Mangle Rules, Policy Routes.
- Every address list has a name and up to 64 IPv4 CIDR entries for NPU eligibility; Linux accepts larger lists.
- Rules support ingress interface, source list with `in`/`not in`, destination list with `in`/`not in`, protocol, destination-port range, first-match order, and action.
- Rule order is changed by native LuCI drag sorting.
- Policy-route records contain name, mark, table id, gateway, and optional device.
- Core 6 receives flattened source/destination prefix arrays plus an explicit capture prefix. Membership and inversion are evaluated in NPU code.
- If NPU cannot prove equivalence, the complete policy remains active in nftables and the UI reports Linux fallback.

## Non-goals

- IPv6, conntrack state, `ct mark`, NAT, MAC matching, arbitrary nft expressions, or multiple simultaneous NPU policy actions.
- Carrying a Linux `skb->mark` through the NPU direct path.
- Offloading “direct” rules; direct match is handed to Linux because one resolved hardware route cannot represent arbitrary destinations.
- Live hardware validation while `ponwrt` is in recovery.

## UCI Model

```uci
config settings 'settings'
	option enabled '1'
	option npu_capture '192.168.0.0/16'

config address_list 'lan_clients'
	option name 'LAN Clients'
	list entry '192.168.99.0/24'
	list entry '192.168.100.0/24'

config policy_route 'side_router'
	option name 'Side Router'
	option mark '0x100'
	option table '100'
	option gateway '192.168.99.254'
	option device 'br-lan'

config rule 'rule_1'
	option enabled '1'
	option name 'UDP to side router'
	option ingress 'br-lan'
	option src_list 'lan_clients'
	option src_invert '0'
	option dst_list 'remote_targets'
	option dst_invert '0'
	option protocol 'udp'
	option dport_min '20000'
	option dport_max '30000'
	option action 'route'
	option route 'side_router'
	option npu_capture '192.168.0.0/16'
	option dec_ttl '1'
```

The global `settings.npu_capture` is the FE IFC safety envelope. A rule may override it. An empty rule-level value inherits the global value. The Core 6 still evaluates the exact list, so packets caught by a broader envelope are reinjected when they do not match.

## Core 6 Fixed Structure

Add `TUN3_MAX_POLICY_PREFIXES=64` and two arrays to the shared tunnel SHM:

```c
struct tun3_policy_prefix { tun_u32 network; tun_u32 mask; };

struct tun3_policy_rule {
	...
	tun_u32 src_prefix_count;
	tun_u32 dst_prefix_count;
	...
};
```

The SHM contains flattened source and destination arrays for the one active NPU rule. Entries are sorted by descending prefix length. A membership test scans the fixed array and tests `(ip & mask) == network`; `not in` is the inverse of that result. A missing list means “match all”. The capped structure is 1 KiB, fits the 64 KiB SHM, and is copied into Core 6 stack-resident tables during the existing seqlock reload.

Worst-case list matching is bounded to 64 comparisons per side. Typical entries match in the first few positions. The NPU never calls nft, UCI, netlink, or userspace per packet. Linux consumes no per-packet CPU for an NPU-hit policy-route action.

The generic-netlink capture attribute contains the complete IPv4 CIDR, not just the network address. The kernel parses both halves, requires them to match the FE IFC address and prefix-length attributes, and checks every destination-list member against that capture prefix before publishing the policy. Core 6 rejects IHL/total-length-invalid packets and never evaluates a destination-port condition unless the transport header is actually readable.

## NPU Eligibility

Only the first enabled rule may run on NPU in this release because the current kernel control plane owns one active action and one FE IFC rule. It is NPU eligible only when:

- action is a policy route, not direct;
- source and destination lists have at most 64 valid IPv4 CIDRs;
- protocol is `any`, `tcp`, or `udp`; destination ports are empty/full-range or one contiguous range;
- ingress resolves to at least one AN7581 GDM port;
- policy route resolves gateway/device to one TX31 destination;
- a capture prefix is configured and contains every destination operand that can match.

An ineligible rule, or an `not in` destination without a deliberately chosen capture prefix, disables the NPU fast path for the whole rule set. The UI displays an eligibility badge and reason. This is deliberately conservative: skipping an earlier direct rule could change routing.

## Linux Compiler Semantics

- `nft` chain `raw` marks every matching candidate `notrack` before conntrack.
- Chain `mangle` preserves first-match order.
- `in` compiles to `ip saddr { ... }`; `not in` compiles to `ip saddr != { ... }`.
- `direct` executes `return` without setting a mark.
- `route` sets the selected route's mark and executes `return`.
- One `ip rule` per policy route uses the mark as an exact mask and points at its assigned routing table.
- Each table gets `default via GATEWAY [dev DEVICE]`.

## UI

- Add `Network -> NPU Policy` menu with Address Lists, Mangle Rules, Policy Routes.
- Address Lists uses `TypedSection` + `DynamicList` and validates CIDRs on the client and server.
- Policy Routes uses `TypedSection`; mark/table values are unique and generated when omitted.
- Mangle Rules uses sortable `TypedSection`, showing order, match summary, action, and an NPU/fallback badge.
- Each page uses standard LuCI form save and invokes `/etc/init.d/npu-policy reload` through the existing apply mechanism.
- `luci.npu_policy.getStatus` returns compile eligibility, NPU state, packet counters, and compile errors for badges.

## Failure behavior

- Invalid or unresolved policy routes reject the rule set before replacing the previous active nft table.
- `not in` without a safe capture envelope remains a valid Linux rule but is visibly unavailable to NPU.
- NPU install failure keeps the entire nftables set and returns a diagnostic to LuCI.
- Clearing or disabling removes only marks/rules/routes owned by this application.

## Verification

- Host model tests for list parsing, not-in, first-match output, route references, duplicate marks, mark masks, optional device, capture containment, and NPU eligibility.
- Shell contract tests for generated nft/ip commands and fallback-on-NPU-failure.
- C matcher tests for membership, inversion, upper/lower prefix boundaries, and contract.
- RV32 build must remain `.text`-only with no undefined symbols.
- Kernel/full-image compile and LuCI JavaScript syntax checks must pass.
- Live testing remains blocked until the router is recovered.
