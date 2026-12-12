# AN7581 NPU Policy PPe Direct Handoff Design

## Intent

Keep the existing stateless NPU policy for side-route selection, while allowing
packets that should use normal routing to enter the existing FE/PPe forwarding
pipeline instead of being sent to Linux through CDM1. Linux remains the
fail-open path whenever PPe cannot process the packet.

The immediate goal is not to implement routing or NAT in Core 6. It is to add a
third policy result beside `SIDE_ROUTE` and `LINUX_DIRECT`: hand the unmodified
packet back to PPe for its normal FOE lookup. A PPe hit forwards in hardware; a
PPe miss falls through the existing default CPU port to Linux.

## Goals

- Preserve `SIDE_ROUTE` behavior and its resolved L2/TX metadata.
- Add `PPE_DIRECT` as the preferred result for ordinary direct traffic.
- Keep `LINUX_DIRECT` as an explicit and automatic fallback.
- Avoid Core 6 parsing WAN routes or implementing NAT/conntrack/firewall logic.
- Expose whether PPe handoff and PPe-before-IFC behavior are verified.
- Cache the policy decision, not PPe forwarding state.
- Ensure list, action, capability, neighbour, and cfg changes invalidate only
  dependent policy-cache entries.
- Leave traffic outside the NPU capture scope on the unmodified FE/PPe path.
- Apply mandatory private/reserved/WAN/side-router exclusions to every
  destination-inversion proxy rule.

## Non-goals

- Replacing PPe FOE, Linux conntrack, NAT, QoS, or routing.
- Claiming PPe acceleration before the two hardware probes pass.
- Making destination-based classification symmetric without connection state.
- Supporting IPv6, fragments, non-unicast, or non-offloadable PPe exceptions.

## Hardware Model and Terminology

- `PPE_DIRECT` means a pure handoff to PPe. Core 6 must not modify packet bytes,
  rewrite L2, decrement TTL, update NAT, or set a Linux mark before the handoff.
  TX-descriptor metadata needed to reproduce the original PPe lookup context is
  part of the probe result and is not a packet-byte mutation.
- `LINUX_DIRECT` is the current `action_id=0` CDM1 reinjection.
- `SIDE_ROUTE` is an action ID in `1..7` and uses the existing TX31/L2 rewrite.
- `PPE_FOE_FIRST` means an established PPe FOE lookup can precede the matching
  FE IFC redirect. If true, mature direct flows can bypass NPU entirely.
- `PPE_INJECT_VERIFIED` means QDMA1 TX31 can inject an unmodified packet into
  PPe and a PPe miss cleanly falls through to CDM1/Linux.

The two hardware properties are independent and must be measured. Code support
does not prove either property on silicon.

The verified handoff tuple is
`(ppe_id, handoff_fport, tx_msg0, tx_msg1, default_cpu_port, default_cpu_nbq)`.
AN7581 has multiple PPe engines and their CPU paths differ; production must not
assume PPE1, PPE2, CDM1, or CDM2 from the generic TX31 evidence.

## User-visible Semantics

The rule action choices become:

```text
Direct (PPe preferred)  UCI action=direct
Direct (Linux only)     UCI action=linux
Policy route            UCI action=route, route=<policy_route section>
```

`Direct (PPe preferred)` resolves at execution time:

1. PPe runtime ready and `PPE_INJECT_VERIFIED`: use `PPE_DIRECT`.
2. Otherwise: use `LINUX_DIRECT`.

The first match remains authoritative. A `SIDE_ROUTE` rule always selects the
side route, independent of PPe readiness. A later direct rule is not evaluated
after the side-route match.

## Capability States

The kernel publishes these capability bits in the ABI control header:

```text
PPE_RUNTIME_READY      kernel knows PPe is initialized and usable
PPE_INJECT_VERIFIED    probe 1 proved TX31 -> PPe and miss -> CDM1
PPE_FOE_FIRST_VERIFIED probe 2 proved established FOE precedes IFC redirect
```

For the initial board implementation, the two `VERIFIED` bits are board
capabilities enabled only after recorded probe evidence. They are not inferred
from a generic PPe-present bit. Runtime readiness may change after PPe
initialization or deinitialization; verified capabilities are static for the
board/firmware combination.

Capability changes increment the policy epoch and are included in dependency
equality. Cached direct decisions created under a different capability state
must become stale.

Capability or handoff-metadata changes also publish a new even `cfg_seq`.
Every direct execution, including a flow-cache hit, recomputes effective direct
mode from the current Core-local `ctrl_flags`; it never trusts a cached "PPE"
decision across a capability transition. The cache stores the matched rule and
its configured direct mode, while runtime readiness selects PPE versus Linux.

## ABI v8 Data Model

ABI `TUN3_SHM_ABI_VER` becomes `8U`. The existing limits stay unchanged:

- 8 ordered rules.
- 8 action objects, with action `0` reserved for direct and `1..7` for routes.
- 10 shared lists and 6,144 shared ranges.
- 512 flow entries, 256 sets, two ways.

New definitions:

```c
#define TUN3_POLICY_DIRECT_AUTO_PPE  0U
#define TUN3_POLICY_DIRECT_LINUX     1U

#define TUN3_F_PPE_RUNTIME_READY      (1U << 3)
#define TUN3_F_PPE_INJECT_VERIFIED    (1U << 4)
#define TUN3_F_PPE_FOE_FIRST_VERIFIED (1U << 5)

#define TUN3_POLICY_ACTION_PPE_LOOKUP (1U << 4)
```

`struct tun3_policy_rule` consumes one existing reserved word as
`tun_u32 direct_mode`. Direct mode is meaningful only when `action_id == 0`.
The existing rule size remains 88 bytes.

`struct tun3_policy_action.actions[0]` carries the PPe handoff metadata:

- `flags` includes `TUN3_POLICY_ACTION_PPE_LOOKUP` when the global fallback
  default is PPe preferred and injection is usable.
- `tx_msg0` and `tx_msg1` contain the validated PPe handoff metadata selected
  by the hardware probe.
- A rule-level `direct_mode=TUN3_POLICY_DIRECT_AUTO_PPE` uses action zero only when the published
  capability bits allow it; otherwise Core decodes it as Linux direct.

The userspace generic-netlink family version becomes `5`, and the snapshot
magic becomes `0x4e503750` (`NP8P`). The wire rule's existing reserved byte is
promoted to `direct_mode`; the snapshot size does not change.

## Core 6 State Machine

For an IPv4 policy packet:

```text
policy lookup result =
  SIDE_ROUTE(rule_i, action_id)
  PPE_DIRECT(rule_i)
  LINUX_DIRECT(rule_i)
  FALLBACK(default direct mode)
```

Execution rules:

- `SIDE_ROUTE`: require a valid route action, decrement TTL if configured,
  rewrite L2, and transmit via the action's TX31 metadata.
- `PPE_DIRECT`: require `PPE_RUNTIME_READY | PPE_INJECT_VERIFIED`; hand the
  original packet to PPe using the action-zero TX metadata. If the capability
  disappears or metadata is invalid, execute `LINUX_DIRECT` before any TX
  enqueue.
- `LINUX_DIRECT`: use `CDM1_TX_MSG1` and the existing refill path.
- PPe miss after a completed handoff uses PPe's verified default CPU port. The
  probe records whether that is CDM1 or CDM2 and proves it reaches Linux once.
  Core must not attempt a second software fallback for the same packet.

The handoff target must preserve the PPe lookup context. The probe records any
required ingress/sport/queue metadata. A packet-byte rewrite is still forbidden.
At policy publication and on every capability transition, the kernel verifies
that the configured PPe default CPU port still matches the probed tuple; a
mismatch disables PPe handoff and bumps `cfg_seq` before more traffic is sent.

The flow cache stores the matched decision (route, direct rule, or fallback).
For direct decisions it also retains the rule's configured direct mode. On every
direct hit, Core applies the current `ctrl_flags` through the effective-flags
helper before choosing a TX descriptor. A capability change advances the policy
epoch and publishes `cfg_seq`, so old local action-zero metadata is reloaded
before execution.

The pure helper is
`tun_u32 tun3_policy_effective_direct_flags(tun_u32 direct_mode, tun_u32 ctrl_flags)`.
It returns `TUN3_POLICY_ACTION_PPE_LOOKUP` only for `AUTO_PPE` with runtime and
injection capability, otherwise `0` for Linux direct.

## Majority-traffic Protection

Probe 2 determines which topology is valid:

### PPe FOE first

Established direct flows hit PPe before IFC and never enter RX17. PPe misses or
non-established flow candidates follow the existing FE/IFC path to NPU. Only
candidate/exception traffic consumes Core 6 cycles, satisfying the requirement
that a small proxy workload does not slow mature direct traffic.

The measured acceptance target is zero RX17 movement for 10,000 packets after
the direct flow's FOE entry is established. New flows may enter NPU once; they
are part of the classification path rather than the mature-flow steady state.

### IFC first

If IFC always precedes FOE, even `PPE_DIRECT` is `IFC -> RX17 -> Core -> PPe`.
That removes Linux CPU cost but does not fully protect majority traffic from the
extra NPU stage. In this outcome the implementation must not claim `PPE_FOE_FIRST_VERIFIED`.

The only accepted majority-protection fallback is to narrow the capture scope to
designated proxy clients, VLANs, SSIDs, or destination candidates after a
separate capture-scope probe. A generic all-client `not in CN` policy with IFC
first cannot have zero impact on the majority path. If source/ingress matching
cannot be proven, the compiler's only valid outcome for an all-client broad
capture is `scope_required` with Linux-only service; it must not publish NPU
direct or side-route policies that violate the isolation requirement.

## Capture and Loop Safety

- The existing capture envelope remains the outer safety gate.
- Every `not in CN` rule gets mandatory private, link-local, loopback, multicast,
  CGNAT, reserved, WAN, and side-router-local prefixes in its effective
  exclusion set. Missing runtime values are a publication error, not a warning.
- Recommended rule shape for proxy clients is `source in lan_clients` plus
  `destination not in effective_excluded`.
- Return traffic from a side router must not satisfy the side-route rule. A
  source-client list or explicit routing-scope condition is required.
- IPv6, fragments, malformed IPv4, non-unicast MACs, and packets with invalid
  transport lengths always use Linux fallback.

## Control Plane

`npu-policyctl`

- maps `action=direct` to `TUN3_POLICY_DIRECT_AUTO_PPE`;
- maps `action=linux` to `LINUX_ONLY`;
- serializes direct mode in the snapshot;
- aborts NPU publication when the effective direct mode requires unverified PPe
  metadata;
- keeps nftables active before NPU publication.

The kernel policy state stores the last validated PPe handoff metadata and
capability mask. `airoha_policy_get` reports:

- `ppe_ready`;
- `ppe_inject_verified`;
- `ppe_foe_first_verified`;
- `direct_ppe_rule_count`;
- `direct_linux_rule_count`;
- PPe handoff counters.

LuCI displays the effective mode and never presents PPe as active when the
probe evidence flags are absent.

## Observability

New SHM and status counters:

```text
ppe_direct_ok
ppe_direct_unavailable
ppe_direct_tx_timeout
linux_direct_fallback
policy_direct_ppe_rules
policy_direct_linux_rules
```

PPe's own FOE and packet counters remain authoritative for whether a handed-off
packet hit hardware. NPU counters prove classification and handoff only.

## Failure and Rollback

- Clear policy or disable the feature: restore IFC, stop PPe handoff, and leave
  nftables/Linux policy active.
- PPe runtime not ready: publish `LINUX_ONLY` direct behavior.
- Probe 1 fails: do not expose `PPE_DIRECT`; retain CDM1 fallback.
- Probe 2 fails: disable the `FOE_FIRST` capability and require scoped capture
  before claiming majority-path isolation.
- After a TX31 descriptor is accepted by hardware, never retransmit through
  CDM1 because that can duplicate packets. Only pre-enqueue failures may fall
  back.
- On PPe deinit or invasive driver reconfiguration, bump epoch, disable new PPe
  handoff, flush policy, and restore normal IFC behavior.

## Hardware Probe Gates

No runtime claim is allowed until both probes are recorded.

Live result on 2026-12-11: Probe 2 **FAILED**. An established TCP FOE continued
to pass replies through PPe, but every sampled LAN-side packet advanced RX17,
Core 6 `rx_pkts`, and `cdm_fallback`. With policy restored and IFC disabled,
RX17 stopped advancing while the same flow continued. Therefore
`PPE_FOE_FIRST_VERIFIED` is disabled and a broad `0.0.0.0/0` capture requires a
verified source/ingress scope before claiming majority-traffic isolation.

### Probe 1: PPe injection

Preconditions:

- Router recovered and reachable;
- an isolated test flow with known conntrack/PPe FOE state;
- QDMA1 TX31 completion and PPe/FOE counters available.
- Policy IFC is disabled or the fixture is outside its capture envelope while
  building the FOE so the baseline flow reaches Linux normally.

Checks:

1. Inject an established IPv4 flow to the PPe handoff port.
2. Require exactly one WAN egress packet and one PPe hit increment.
3. Confirm the Linux CPU port did not receive a duplicate and RX17 did not move
   again during the handoff.
4. Confirm NAT, TTL, and checksum remain correct.
5. Inject an unknown flow and confirm a PPe miss reaches the verified Linux CPU
   port exactly once with no RX17 re-entry.
6. Repeat 10,000 packets and require zero tx timeout, duplicate, or stale FOE.

Pass condition: the handoff tuple and PPe engine are deterministic, packet bytes
are unchanged, and hit/miss paths are loop-free and non-duplicative.

### Probe 2: FOE before IFC

Preconditions:

- Probe 1 evidence;
- one PPe-offloadable direct flow;
- an isolated IFC rule and RX17 counter.

Checks:

1. Establish the direct flow and FOE entry.
2. Enable an IFC capture rule that matches the same flow.
3. Send traffic and inspect PPe hit and RX17 counters.
4. Restore IFC and flow state.

Pass condition: established FOE hits without RX17 movement, while FOE misses
can still enter the policy path through IFC/NPU.

### Decision after probes

| Probe 1 | Probe 2 | Enabled mode |
| --- | --- | --- |
| pass | pass | `PPE_FOE_FIRST` plus `PPE_DIRECT` fallback |
| pass | fail | `PPE_DIRECT`; scoped capture required for majority isolation |
| fail | pass | PPe-first can keep direct traffic away from NPU, but direct misses use Linux |
| fail | fail | Keep current `LINUX_DIRECT`; do not enable PPe handoff |

## Acceptance Criteria

- `SIDE_ROUTE` packets remain byte-identical apart from the existing L2/TTL
  policy and are transmitted only once.
- `PPE_DIRECT` never rewrites L2, decrements TTL, or sets Linux mark.
- A verified handoff that misses in PPe reaches Linux through the probe-verified
  default CPU port exactly once.
- PPe unavailable or unverified always degrades to Linux before enqueue.
- Capability changes invalidate only affected cache prefixes.
- The complete nftables fallback stays active during all transitions.
- No build or status output claims PPe acceleration before both relevant probe
  evidence exists.
