# PPe-First One-Way FOE Policy Design

## Intent

Move the side-router policy data plane out of FE IFC and NPU Core 6 and into
the existing AN7581 PPe forwarding engine. Linux remains the control plane and
the fail-open slow path: it keeps the CN set and applies the policy mark, while
the Airoha Ethernet driver converts an explicitly marked, routed IPv4 flow into
a one-way PPe FOE. Mature packets in both directions then use hardware paths
without entering Core 6.

The design is accepted only if the single-flow hardware probe in this document
proves that a marked packet can establish a one-way FOE and that subsequent
packets neither re-enter Linux nor RX17.

## Decision

Use `FE_IFC_EN=0` and PPe-first lookup for the production policy path. Keep the
CN list in Linux nftables with zero bytes uploaded to Core 6. Keep the existing
nftables mark, `ip rule`, and policy-route table as the authoritative slow path
and fallback. The AN7581 driver adds only the hardware bind for flows that have
already completed Linux classification, routing, neighbor resolution, NAT, and
firewall processing.

The former `IFC -> RX17 -> Core 6 -> TX31 -> PPe` design remains available for
tunnel research, but is not part of this policy data plane. Its PPe injection,
CN range table, ABI v8 direct mode, and Core 6 flow cache are not prerequisites
for this design.

PPe-first policy and IFC-based NPU tunnel offload are mutually exclusive on any
overlapping ingress path. Once an IFC rule claims a packet, PPe cannot precede
that rule. PPe-first activation therefore disables policy IFC and must reject a
configuration that requires overlapping tunnel IFC capture. The user must
choose PPe policy mode or NPU tunnel mode for that traffic class.

## Goals

- Disable the policy FE IFC capture when the PPe-first policy engine is active.
- Keep the CN address set entirely in Linux nftables.
- Hardware-offload mature normal-routing flows through the existing Linux
  conntrack/flowtable and PPe path.
- Hardware-offload explicitly marked asymmetric side-router flows with a
  one-way PPe FOE that does not require a reverse flow.
- Leave the first packet and every unsupported packet on the Linux slow path.
- Preserve nftables and `ip rule` behavior if PPe binding is unavailable or
  fails.
- Make every configuration change and network metadata change invalidate
  affected FOEs deterministically.
- Remove Core 6's single-core throughput and 512-entry policy-cache ceilings
  from the production policy path.

## Non-Goals

- Fixing `NPU Core 6 -> PPe` injection.
- Offloading arbitrary nftables expressions, stateful ACLs, QoS, NAT, or
  firewall decisions into PPe.
- Bypassing Linux processing for the first packet of a flow.
- Offloading IPv6, IP fragments, multicast, malformed packets, or flows whose
  L2/L4 metadata cannot be represented by the selected PPe FOE type.
- Treating a PPe bind attempt as success before hardware evidence exists.
- Claiming 2.5G or line-rate performance before sustained hardware tests.

## Terminology

- `CN_DIRECT`: normal-routing traffic that remains connection-tracked and is
  eligible for the ordinary bidirectional PPe flowtable FOE.
- `POLICY_ROUTE`: a flow matched by the ordered UCI rules and marked for a
  policy-route table.
- `POLICY_CANDIDATE`: a software-only representation of a `POLICY_ROUTE` flow
  that may be claimed by a matching PPe miss.
- `POLICY_FOE`: a bound one-way PPe entry created from a `POLICY_CANDIDATE`.
- `policy mark`: an exact 32-bit `skb->mark` value assigned by the nftables
  mangle chain and selected by an `ip rule`.
- `FE_IFC_EN`: bit 0 of `REG_FE_CSR_IFC_CFG`; policy operation requires it to
  remain clear.

## Data Flow

The active policy engine uses this sequence:

```text
LAN/Wi-Fi ingress
    -> PPe lookup with FE IFC disabled
       -> existing CN or reverse FOE hit
          -> PPe forwards in hardware
       -> miss / first packets
          -> CDM1 -> Linux
             -> nftables evaluates ordered source/destination/protocol rules
                -> direct/unmatched
                   -> normal conntrack, route, NAT, firewall
                   -> Linux flowtable may install the normal bidirectional PPe FOE
                -> policy route
                   -> raw: notrack and return for the matching rule
                   -> mangle: set exact policy mark and return
                   -> ip rule selects the configured routing table
                   -> Linux routes to gateway/device
                   -> egress driver registers a POLICY_CANDIDATE
                   -> later matching PPe miss claims and binds one-way POLICY_FOE
                   -> subsequent packets forward on PPe until invalidated or aged
```

`CN_DIRECT` is not marked and must not be placed in the raw `notrack` chain.
Only the matching `POLICY_ROUTE` rule is untracked. This distinction is
required for normal CN traffic to establish the ordinary bidirectional PPe
flowtable FOE.

## Control Plane Semantics

The existing three ordered policy objects remain:

- address lists provide named IPv4 sets;
- mangle rules provide first-match source, destination, ingress, protocol, and
  destination-port conditions;
- policy routes provide `gateway`, optional `device`, exact `mark`, and routing
  `table`.

The direct action means normal routing. It performs neither nftables marking
nor `notrack`. A later policy-route rule is not evaluated after a direct rule
matches.

The policy-route action emits both the raw and mangle rule fragments. The raw
chain contains `notrack` only for policy-route matches. The mangle chain stores
the exact mark. Ordered direct rules emit only an early `return` in the mangle
chain. The implementation must not preserve the current behavior that applies
`notrack` to every rule, including direct rules.

At least one source list or ingress scope is required for a destination
`not in` rule. Return traffic from the side router must not match a forward
policy rule. The effective destination list used for deployment must exclude
CN, private/reserved prefixes, local WAN addresses, multicast, and the
side-router's own subnet unless the user deliberately selects another action.

## PPe FOE Model

The initial supported packet type is `PPE_PKT_TYPE_IPV4_HNAPT` with identical
original and new tuples, which preserves the packet while providing hardware
5-tuple matching. The candidate records:

```text
src IPv4, dst IPv4, L4 protocol, src port, dst port
ingress netdev and final egress netdev
destination MAC, source MAC, VLAN metadata, DSA/ePORT metadata
policy mark and routing table generation
```

TCP and UDP are supported first. Other protocols must remain on the Linux slow
path until their PPe tuple type and aging semantics are verified separately.

The xmit hook runs only after Linux has selected the final egress device and
constructed the outgoing L2 header. A candidate is ignored when any of these
conditions holds:

- `skb->mark` is not in the configured exact-mark registry;
- the packet is not IPv4 TCP/UDP;
- the packet is a fragment or malformed;
- PPe is not initialized;
- the final egress device or its DSA/bridge metadata cannot be resolved;
- the tuple resolves to an unsupported VLAN, PPPoE, or Wi-Fi path;
- the configuration generation changed between classification and xmit.

## Bind Arbitration

The driver must not blindly overwrite a PPe hardware slot from the xmit hook.
Two different flow tuples can hash to one SRAM entry. Production binding uses
the existing software candidate list and PPe miss notification path:

1. `airoha_dev_xmit_common()` passes the marked routed skb to the PPe policy
   candidate helper after the final egress metadata is available.
2. The helper prepares an HNAPT FOE with `orig_tuple == new_tuple`, links it as a
   `POLICY_CANDIDATE`, and continues transmitting the current packet through the
   Linux path.
3. A later PPe miss or bind-rate notification gives the hardware hash and tuple.
4. The existing `airoha_ppe_foe_insert_entry()` arbitration compares the
   hardware entry against candidates. It binds only an exact tuple match.
5. A hash collision leaves the candidate pending and the flow on Linux; it
   never replaces an unrelated bound flow.

This design accepts one or more Linux packets before bind. It does not use
`airoha_ppe_foe_commit_entry()` directly from xmit outside the arbitration
path.

The first hardware probe may use a debugfs-only arm command to register one
candidate and collect counters. Production mark registration is added only
after that probe passes.

## Invalidation

Every POLICY_FOE and POLICY_CANDIDATE belongs to a monotonically increasing
policy generation. The following events flush all policy entries or the
affected subset before new candidates are accepted:

- address-list, rule, mark, gateway, device, or table change;
- `npu-policyctl apply`, `clear`, service stop, or abnormal restart;
- neighbor update or deletion for the configured gateway;
- bridge FDB update affecting the client or egress device;
- interface down/unregister or DSA mapping change;
- VLAN or PON bearer change affecting the selected egress;
- PPe reset, unload, or hardware error;
- candidate timeout without hardware bind.

The conservative PoC may flush all POLICY entries on any relevant network
event. Selective invalidation is added only with evidence that the affected
key can be identified without races.

Removal must invalidate the hardware state before freeing the software entry.
A configuration reload must never expose an old MAC, mark, table, egress port,
or VLAN through a stale FOE.

## Slow Path and Fail-Open

Linux remains authoritative. A missing PPe, unsupported packet, candidate
error, collision, bind failure, or timed-out candidate must continue through
the existing nftables and policy-route path without dropping the current
packet. The driver returns success after making a best-effort bind attempt.

When the policy service cannot prove that `FE_IFC_EN=0`, it must not activate
the PPe-first engine. It must either restore the safe Linux-only path or stop
with an explicit error. It must never enable RX17 while leaving FE IFC enabled
and Core 6 stopped.

## Observability

Debugfs must expose at least:

```text
policy_engine=ppe
ife_enabled=0
policy_marks=N
policy_candidates=N
policy_bound=N
policy_pending=N
policy_commit_errors=N
policy_removed=N
policy_collisions=N
policy_stale=N
```

The existing `/sys/kernel/debug/ppe/entries` tuple, state, MAC, egress, packet,
and byte statistics remain authoritative for a bound FOE. Status must report
the effective engine and keep the Linux fallback state visible.

## Minimal Hardware Probe

This probe is the first implementation task and the gate for every later task.
It uses one isolated TCP or UDP flow and one explicit mark.

### Preconditions

- `REG_FE_CSR_IFC_CFG` bit 0 is clear before and throughout the test.
- RX17 has no consumer role and its DMA/CPU indices remain unchanged.
- PPe is initialized and the normal CN flowtable path already works.
- A test client and the side-router/sink provide independent packet counters.
- The test flow is routed through a policy-route table to a known LAN-side
  gateway that does not apply NAT to the forwarded tuple.

### Procedure

1. Record PPe entry state/stats, Linux CPU/QDMA counters, RX17 indices, FE IFC
   configuration, and sink counters.
2. Arm the debugfs probe with one exact mark and verify that no other flow is
   accepted.
3. Send at least one marked TCP/UDP flow from the test client. Confirm the
   driver records exactly one candidate with the expected 5-tuple, mark,
   ingress, final egress, and MAC/VLAN/DSA metadata.
4. Continue the same flow at a rate above the configured PPe bind threshold.
   Require one exact-tuple POLICY_FOE to reach `BND`.
5. Send 10,000 additional packets. Require the sink counter to increase by
   10,000, PPe entry packet statistics to increase by 10,000, zero duplicate
   packets, zero RX17 movement, and no ARM64/QDMA processing of mature packets.
6. Send return traffic directly from the side router to the client. Require
   successful delivery without a reverse FOE and without changing the forward
   entry.
7. Stop traffic until the PPe aging interval expires. Require the entry to
   leave `BND`; send another packet and require exactly one Linux slow-path
   delivery followed by a successful rebind.
8. Clear the probe and require the POLICY_FOE to become invalid. Send more
   traffic and require the unchanged nftables/ip-rule slow path to deliver it
   exactly once.
9. Record restore evidence and leave FE IFC disabled, RX17 indices caught up,
   and no probe-owned FOE or routing state installed.

### Pass Criteria

- One candidate and one expected bound FOE only.
- Exact tuple, mark, ingress, egress, MAC, VLAN/DSA metadata, and TTL mode.
- Mature flow has zero RX17, CDM/QDMA, and duplicate counts.
- Asymmetric return works.
- Aging and explicit invalidation both return the flow to Linux safely.
- Restore is complete after success, failure, signal, and script timeout.

Failure blocks production controller work. The team must investigate hardware,
driver metadata, or PPe tuple semantics rather than expanding the PoC.

## Production Acceptance

After the minimal probe passes:

- CN direct and non-CN policy-route traffic must both survive 2.5G target tests
  appropriate to the installed physical port.
- Multi-flow tests must cover at least 10 clients, TCP and UDP, shared address
  lists, multiple marks, hash collisions, and short flows.
- Reload tests must mutate gateway, device, mark, CN list, and interface state
  while traffic is active.
- Stop/restart tests must prove no stale FOE survives.
- All unsupported and failure paths must remain fail-open through Linux.

## Rollout and Rollback

The PPe-first engine is opt-in until the probe and production acceptance tests
pass. Rollback disables policy-engine activation, clears probe and policy FOEs,
removes only the `airoha_ppe_policy_*` rules and marks, and leaves ordinary
Linux flowtable/PPe support intact.

An image rollback must also disable the policy service before reboot so a stale
explicit FOE cannot outlive the userspace policy that created it.

## Compatibility

- Existing LuCI address-list and mangle-rule data remain readable.
- `npu_capture` becomes a deprecated display-only field and is not programmed
  while PPe-first mode is active.
- `action=direct` means normal routing and PPe flowtable eligibility.
- `action=linux` must be removed or shown unsupported because PPe-first cannot
  guarantee that an established normal flow avoids PPe.
- `action=route` remains the only action that emits a policy mark and candidate.
- The NPU ABI v8 files may remain in the image only if the policy service does
  not publish them or enable FE IFC in PPe-first mode.
- Overlapping IFC-based tunnel offload and PPe-first policy are unsupported and
  must be reported as a configuration conflict.

## Risks

- A PPe hash collision can delay or prevent one-way bind; Linux remains safe.
- Short flows may finish before bind and remain CPU-heavy.
- Offloaded packets no longer traverse nftables, tc, conntrack, or accounting
  for that direction after bind.
- Neighbor and bridge changes can redirect hardware traffic if invalidation is
  delayed.
- Manual FOEs share finite PPe capacity with normal flowtable traffic.
- DSA, bridge, VLAN, PON, Wi-Fi WED, and GSO metadata vary by ingress/egress.
  Unsupported combinations must stay on Linux.

## Completion Criteria

- The one-way probe evidence file records PASS with all restore checks.
- The production engine publishes no CN list or policy snapshot to Core 6.
- FE IFC policy capture is disabled in every PPe-first state.
- Mature CN and policy-route flows use PPe; exception flows use Linux exactly
  once.
- Every configuration and network invalidation test passes.
- LuCI reports the effective engine, hardware state, and fallback reason.
