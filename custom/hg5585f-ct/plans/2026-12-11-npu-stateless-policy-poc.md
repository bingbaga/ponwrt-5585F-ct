# AN7581 NPU Stateless Policy PoC Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a declarative policy service that installs destination-prefix steering through generic netlink, lets NPU Core 6 perform stateless side-router diversion in zero-copy fashion, and keeps equivalent nftables policy as fail-open fallback.

**Architecture:** Userspace parses a small UCI policy model, resolves egress/VLAN/neighbor metadata through kernel notifications, and atomically publishes ordered rules to Core 6. FE IFC uses verified IPv4 destination-prefix TCAM matching to isolate candidate traffic on QDMA0 RX17; Core 6 matches source/prefix/protocol state in cached tables and transmits through QDMA1 TX31 or falls back to CDM1. The service generates nftables rules so unsupported, failed, or disabled configurations continue through Linux.

**Tech Stack:** OpenWrt 6.18 kernel, Airoha AN7581 FE/IFC, QDMA0 RX17/QDMA1 TX31, RV32IMC Core 6, Linux generic netlink, procd/UCI, nftables.

**Spec:** This plan, together with `custom/hg5585f-ct/NPU_TUNNEL_IMPLEMENTATION.md` and live evidence in `custom/hg5585f-ct/NPU_TUNNEL_EVIDENCE.md`.

## Global Constraints

- Keep upstream source directories untouched; all kernel/source changes are reproducible patches applied by `custom/hg5585f-ct/apply-customizations.sh`.
- Use only exclusive QDMA0 RX17 and QDMA1 TX31; never touch RX16, vendor Wi-Fi cores, or Linux-managed rings.
- IPv4 is the PoC scope. IPv6, conntrack, NAT, arbitrary nft bytecode, and encrypted/TUN state machines remain Linux fallback.
- Rules are stateless and unidirectional; never require a reverse packet for an NPU fast-path hit.
- A malformed, unsupported, stale, or disabled policy fails open through equivalent nftables rules.
- Build scratch and temporary artifacts live under `/data/tmp/ponwrt-5585F-ct`.
- Feeds/FIB/neighbor changes update resolved egress metadata without requiring a reboot.

## Review Focus

- Destination-prefix boundary: a packet inside the programmed prefix hits RX17 while the adjacent prefix does not.
- Egress identity: ARP/MAC/DSA port changes must update the action before stale forwarding is used.
- Rule inversion: unsupported negation must reject the policy during validation and retain nftables fallback.
- Resource isolation: tunnel rules, RX16, management SSH, ARP, broadcast, Wi-Fi, and malformed packets must not be captured accidentally.
- Update atomicity: interruption during a policy replace must leave the prior complete policy or fail open.

### Task 1: Preserve and verify the FE IFC prefix probe

**Files:**
- Create: `custom/hg5585f-ct/npu-policy/ifc-prefix-probe.sh`
- Modify: `custom/hg5585f-ct/NPU_TUNNEL_EVIDENCE.md`

**Interfaces:**
- Consumes: FE IFC registers `0x1fb50200/04/10/14/18` and QDMA0 RX17 pointers.
- Produces: a repeatable live proof that rule 50 matches DIPv4 host-order key/mask on page 2 with IPv4-valid page 8 value/mask `0x42/0xc2`.

- [x] Step 1: Run a positive test for `192.168.199.0/24`; RX17 advanced and the first descriptor had `ctrl=0x8000004e`, `msg1=0x2b1e0000` (`CRSN=0x1e`).
- [x] Step 2: Run a negative test for `192.168.198.0/24` against the same destination; RX17 did not advance.
- [ ] Step 3: Commit the probe and evidence without live-test secrets.
- [ ] Step 4: Re-run the probe after firmware integration and require restored `IFC_CFG`, RX16 unchanged, and RX17 CPU index caught up to DMA index. (Pre-integration baseline restored successfully.)

### Task 2: Policy specification and fallback compiler

**Files:**
- Create: `custom/hg5585f-ct/npu-policy/npu_policy.py`
- Create: `custom/hg5585f-ct/npu-policy/tests/test_npu_policy.py`
- Create: `custom/hg5585f-ct/npu-policy/npu-policy-format.md`

**Interfaces:**
- Produces: `load_policy(path) -> Policy`, `compile_ifc_prefix(policy) -> IfcRule`, and `compile_nft_fallback(policy) -> str`.
- `Policy` exposes `ingress`, `source_cidr`, `destination_cidr`, `protocols`, `destination_ports`, `mark`, `egress`, `next_hop`, and `dec_ttl`.

- [x] Step 1: Write tests asserting `192.168.199.0/24` compiles to page-2 key/mask `0xc0a8c700/0xffffff00` and page-8 key/mask `0x42/0xc2`.
- [x] Step 2: Run tests and confirm missing implementation failures.
- [x] Step 3: Implement validation for IPv4 CIDRs, protocol/port constraints, and first-match ordering.
- [x] Step 4: Implement deterministic nftables output containing `meta mark set`, exclusion return rules, and no conntrack dependency.
- [x] Step 5: Run tests and confirm boundary/adjacent-prefix cases pass.

### Task 3: Generic-netlink policy control plane

**Files:**
- Create: `custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch`
- Modify: `custom/hg5585f-ct/patches/airoha/998-92-net-airoha-npu-tunnel-ctrl.patch`
- Modify: `custom/hg5585f-ct/apply-customizations.sh`

**Interfaces:**
- Family: `airoha_npu_policy`.
- Commands: `POLICY_CMD_SET`, `POLICY_CMD_GET`, `POLICY_CMD_CLEAR`.
- Attributes: enabled, mode, rule count, source/destination network and mask, ingress/egress ifindex, protocol range, destination-port range, internal mark, dec-ttl, flags.

- [ ] Step 1: Add a kernel compile smoke target and a deliberately invalid `SET` test command. (Full kernel build is the compile gate; invalid userspace inputs are unit-tested.)
- [x] Step 2: Implement versioned, bounded message parsing and reject unsupported inversion/multiple actions.
- [x] Step 3: Resolve ingress and egress devices, ARP neighbor, QDMA port/DSA tag, and publish one seqlock snapshot.
- [x] Step 4: Program IFC page-2/page-8 positive destination-prefix steering and restore the previous rule on clear/error.
- [ ] Step 5: Verify compile, netlink validation, idempotent replace, clear, and fail-open behavior.

### Task 4: Core 6 stateless policy data path

**Files:**
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_abi.h`
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.c`
- Create: `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.py`

**Interfaces:**
- ABI v4 adds up to eight policy rules with cached source/destination masks, ingress/egress metadata, internal mark, and counters.
- Core action order: decap, encap, policy, CDM1 fallback.

- [x] Step 1: Write a test for matching `192.168.199.0/24` and rejecting `192.168.198.0/24`.
- [x] Step 2: Run the test and confirm the current ABI lacks policy fields.
- [x] Step 3: Add policy fields and first-match lookup using cached tables.
- [x] Step 4: Implement TTL decrement, IP checksum update, source/destination MAC rewrite, and TX31 egress.
- [x] Step 5: Preserve CDM1 fallback for no-match, fragment, local, BUM, Wi-Fi, and malformed traffic.
- [ ] Step 6: Build the RV32 image with zero data/bss and run structural tests.

### Task 5: Declarative OpenWrt service and nftables fallback

**Files:**
- Create: `custom/hg5585f-ct/npu-policy/npu-policyctl.c`
- Create: `custom/hg5585f-ct/npu-policy/package/Makefile`
- Create: `custom/hg5585f-ct/npu-policy/files/etc/config/npu_policy`
- Create: `custom/hg5585f-ct/npu-policy/files/etc/init.d/npu-policy`
- Create: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`
- Create: `custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py`
- Modify: `custom/hg5585f-ct/apply-customizations.sh`

**Interfaces:**
- `npu-policyctl set --src CIDR --dst CIDR --in IFACE --out IFACE --via IP [--proto PROTO] [--dport MIN-MAX] [--mark N]`
- `npu-policyctl status`
- `npu-policyctl clear`

- [x] Step 1: Write tests for required arguments and malformed CIDRs/ports.
- [x] Step 2: Run tests and confirm the CLI is absent.
- [x] Step 3: Implement raw generic-netlink request/response encoding without non-base dependencies.
- [x] Step 4: Add the procd service that applies NPU policy and keeps the equivalent nftables fallback for CDM1/Wi-Fi/fragment paths.
- [ ] Step 5: Verify package build and service lifecycle in the image.

### Task 6: Live integration and fail-open verification

**Files:**
- Modify: `custom/hg5585f-ct/NPU_TUNNEL_EVIDENCE.md`
- Create: `custom/hg5585f-ct/npu-policy/verify-live.sh`

**Interfaces:**
- Consumes: built image and `npu-policyctl`.
- Produces: a live-evidence section with topology, counters, CPU/IRQ deltas, and restoration proof.

- [ ] Step 1: Apply a prefix rule and verify RX17 `CRSN=0x1e` plus NPU transmit counters on a wired side-router path.
- [ ] Step 2: Verify adjacent-prefix traffic and SSH/ARP/DHCP remain outside RX17.
- [ ] Step 3: Stop the policy and verify nftables fallback preserves connectivity.
- [ ] Step 4: Restart/reload 100 times and verify no descriptor, IFC rule, or neighbor leak.
- [ ] Step 5: Run a short 1G multi-flow and small-packet test; record actual PPS and cycle cost.


