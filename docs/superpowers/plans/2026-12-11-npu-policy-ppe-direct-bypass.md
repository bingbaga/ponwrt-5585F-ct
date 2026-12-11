# NPU Policy PPe Direct Handoff Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add verified `PPE_DIRECT`, `LINUX_DIRECT`, and `SIDE_ROUTE` policy outcomes so ordinary traffic can use PPe while proxy candidates use the side route and every unsupported path falls back to Linux exactly once.

**Architecture:** ABI v8 adds a per-rule direct mode and PPe capability bits. Core 6 caches the effective decision; a PPe handoff sends the unmodified packet through TX31 to PPe, while a PPe miss falls through the probe-verified Linux CPU port. Two hardware probes must pass before the corresponding board capability is enabled.

**Tech Stack:** Linux 6.18 Airoha PPE/FC drivers, AN7581 FE IFC, QDMA0 RX17/QDMA1 TX31, RV32 Core 6, generic netlink, UCI, LuCI, nftables, shell and C/Python tests.

**Spec:** `docs/superpowers/specs/2026-12-11-npu-policy-ppe-direct-bypass-design.md`

## Global Constraints

- Router is currently unreachable; no PPe runtime success may be claimed before probes 1 and 2.
- Keep 8 ordered rules, 10 shared lists, 6,144 ranges, and 512 cache entries.
- `SIDE_ROUTE` remains action IDs `1..7`; action `0` remains direct.
- `PPE_DIRECT` never rewrites L2, decrements TTL, sets mark, or implements NAT.
- `LINUX_DIRECT` remains the current CDM1 path.
- A packet accepted by a TX31 descriptor must never be retransmitted through CDM1.
- The complete nftables/Linux fallback remains active.
- No PPe capability is enabled from a generic "PPe exists" check; probes supply the evidence.
- The existing policy epoch remains monotonic across clear/set and must cover capability changes.

## Review Focus

- A TX31-to-PPe enqueue succeeds but Linux also receives or transmits the packet; tests must require exactly one egress copy.
- PPe becomes unavailable after a cached PPE decision; tests must prove epoch/capability invalidation before TX.
- An unknown PPe flow does not reach the probe-verified Linux CPU port; the injection probe must cover both FOE hit and FOE miss.
- PPe FOE priority is inferred incorrectly and NPU overhead remains on mature direct flows; the precedence probe must measure RX17 and PPe independently.
- A destination-only non-CN rule sends side-router return traffic back to the side router; compiler and LuCI tests must require explicit exclusion/source scope.

---

### Task 1: Probe-control contract and evidence artifact

**Files:**
- Create: `custom/hg5585f-ct/npu-policy/probes/ppe-probe.sh`
- Create: `custom/hg5585f-ct/npu-policy/tests/test_ppe_probe.py`
- Modify: `custom/hg5585f-ct/npu-policy/Makefile`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`

**Interfaces:**
- Produces: `npu-policyctl probe ppe-inject --dst IP --proto {tcp|udp} --dport PORT --count N`.
- Produces: `npu-policyctl probe foe-first --dst IP --proto {tcp|udp} --dport PORT --count N`.
- Produces: installed executable `/usr/libexec/npu-policy/ppe-probe.sh`.
- Produces: a JSON evidence file containing probe id, flow tuple, before/after counters, pass/fail, and restore status.

- [ ] **Step 1: Write the failing test**

Add tests that run the probe shell with stub counters. Assert that `ppe-inject` succeeds only when PPe hit increases by the sent count, the verified Linux CPU port receives no duplicate, and RX17 does not re-enter during handoff or miss. Assert that `foe-first` succeeds only when PPe increases and RX17 remains unchanged.

- [ ] **Step 2: Run test to verify it fails**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_ppe_probe.py -v`

Expected: FAIL because the probe script and command do not exist.

- [ ] **Step 3: Implement `ppe_probe` shell entry with `ppe-inject` and `foe-first` subcommands**

The command captures counters before and after, sends an externally generated test flow, restores debugfs/IFC state on every exit, emits JSON, and exits nonzero on duplicate, timeout, or missing increment.

- [ ] **Step 4: Run test to verify it passes**

Run the Step 2 command. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add custom/hg5585f-ct/npu-policy/probes/ppe-probe.sh custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl custom/hg5585f-ct/npu-policy/Makefile custom/hg5585f-ct/npu-policy/tests/test_ppe_probe.py
git commit -m "test(npupolicy): add PPe hardware probe contract"
```

### Task 2: Probe 1 - TX31 to PPe and miss fallback

**Files:**
- Modify: `custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch`
- Create: `custom/hg5585f-ct/npu-policy/evidence/ppe-inject-probe.md`

**Interfaces:**
- Consumes: Task 1 `probe ppe-inject`.
- Produces: evidence for `PPE_INJECT_VERIFIED` and the exact `ppe_tx_msg0/1` metadata.
- Produces: debugfs `/sys/kernel/debug/airoha_npu_tunnel/ppe_probe`, disabled unless the probe is armed.
- Produces: a recorded tuple `(ppe_id, handoff_fport, tx_msg0, tx_msg1, default_cpu_port, default_cpu_nbq, ingress_metadata)`.

- [ ] **Step 1: Add a disabled probe action behind a debugfs gate**

Add a debugfs-only `ppe_probe` write that enumerates registered PPe engines and documented candidate fport/TX tuples without enabling production policy. It must not hardcode PPE1/PPE2 or CDM1/CDM2. Tests assert that policy traffic still uses CDM1 while the probe is disabled.

- [ ] **Step 2: Establish an isolated direct flow and record pre-probe counters**

Disable policy IFC or use a fixture outside its capture envelope while building the baseline FOE so the flow reaches Linux normally. Record PPe FOE hit, PPe bytes, WAN egress, Linux CPU-port, RX17, TX31 timeout, and interface counters.

- [ ] **Step 3: Inject the established flow for 10,000 packets**

Require one WAN egress and one PPe hit per injected packet, zero Linux CPU-port duplicate, and zero RX17 re-entry.

- [ ] **Step 4: Inject an unknown flow for 100 packets**

Require a PPe miss, exactly one delivery through the verified default CPU port per packet, no RX17/TX31 re-entry or hang, and Linux processing.

- [ ] **Step 5: Verify NAT, TTL, checksum, and FOE age**

Run the controlled TCP and UDP fixtures through Linux NAT. Compare packet captures and PPe/FOE counters; reject the probe on duplicate NAT, wrong TTL, bad checksum, or stale FOE.

- [ ] **Step 6: Record evidence and choose the capability**

Write the complete handoff tuple, required ingress metadata, miss CPU port/nbq, and pass/fail result to `ppe-inject-probe.md`. Only PASS permits setting the board `PPE_INJECT_VERIFIED` capability in Task 5.

- [ ] **Step 7: Commit**

```bash
git add custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch custom/hg5585f-ct/npu-policy/evidence/ppe-inject-probe.md
git commit -m "feat(npupolicy): add isolated PPe injection probe"
```

### Task 3: Probe 2 - established FOE versus IFC precedence

**Files:**
- Modify: `custom/hg5585f-ct/npu-policy/probes/ppe-probe.sh`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_ppe_probe.py`
- Create: `custom/hg5585f-ct/npu-policy/evidence/ppe-foe-first-probe.md`

**Interfaces:**
- Consumes: `probe foe-first` and a valid PPe-offloadable flow from Task 2.
- Produces: evidence for `PPE_FOE_FIRST_VERIFIED`.

- [ ] **Step 1: Add a failing test for the precedence assertion**

Assert PASS only when the PPe hit count advances by the packet count and the RX17 DMA index does not advance. A PPe hit with RX17 movement must fail.

- [ ] **Step 2: Run test to verify it fails**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_ppe_probe.py::PpeProbeTest::test_foe_first_requires_no_rx17_movement -v`

Expected: FAIL until the precedence assertion is implemented.

- [ ] **Step 3: Establish the flow and enable an isolated matching IFC rule**

Use a dedicated IFC slot, confirm the rule match, and record initial RX17, PPe, and CPU counters.

- [ ] **Step 4: Send 10,000 established-flow packets**

Require PPe hit increase equal to packets and RX17 unchanged. A small fixed overhead is not accepted as PASS; all 10,000 post-FOE packets must leave RX17 unchanged. Restore the IFC slot even on failure.

- [ ] **Step 5: Test FOE miss behavior**

Delete or age the FOE entry and confirm the next packet follows the policy-candidate path or reaches Linux exactly once as defined by the selected fport.

- [ ] **Step 6: Record evidence**

Write PASS/FAIL, counters, IFC slot, flow tuple, and restore evidence. Only PASS permits `PPE_FOE_FIRST_VERIFIED`.

- [ ] **Step 7: Commit**

```bash
git add custom/hg5585f-ct/npu-policy/probes/ppe-probe.sh custom/hg5585f-ct/npu-policy/tests/test_ppe_probe.py custom/hg5585f-ct/npu-policy/evidence/ppe-foe-first-probe.md
git commit -m "test(npupolicy): verify PPe FOE and IFC precedence"
```

### Task 4: Conditional capture-scope gate when FOE precedence fails

Execute this task only when Task 3 records FAIL. When Task 3 passes, record
`not_required` and continue to Task 5.

**Files:**
- Modify: `custom/hg5585f-ct/npu-policy/probes/ppe-probe.sh`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`
- Modify: `custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_ppe_probe.py`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py`
- Create: `custom/hg5585f-ct/npu-policy/evidence/capture-scope-probe.md`

**Interfaces:**
- Produces: `npu-policyctl probe scope --src CIDR --ingress IFNAME --count N`.
- Produces: a validated capture-scope mode if source or ingress IFC matching is usable.
- Produces: explicit `scope_required` refusal if arbitrary `not in CN` cannot be isolated.

- [ ] **Step 1: Add a failing refusal test**

Assert that with FOE precedence failed and no verified capture scope, both an all-client `destination not in CN` route rule and an all-client direct rule do not publish NPU policy and report `scope_required` while nftables remains active.

- [ ] **Step 2: Run test to verify it fails**

Run: `TMPDIR=/data/tmp python3 -m unittest discover -s custom/hg5585f-ct/npu-policy/tests -p test_cli_contract.py -v`.

Expected: FAIL because the scope gate does not exist.

- [ ] **Step 3: Probe source and ingress IFC matching**

Use a dedicated IFC slot. Verify that packets from an isolated client source or ingress match RX17 while a control client does not. Record both positive and negative counters and restore the slot.

- [ ] **Step 4: Implement verified scope serialization or refusal**

If both positive and negative probes pass, serialize the verified source/ingress capture scope alongside the destination envelope. If they fail, never publish generic all-client `not in CN` to NPU; require an explicit smaller destination capture or retain Linux fallback.

- [ ] **Step 5: Run focused tests**

Run the Step 2 test. Expected: PASS for the supported branch or deterministic `scope_required` refusal.

- [ ] **Step 6: Commit**

```bash
git add custom/hg5585f-ct/npu-policy/probes/ppe-probe.sh custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch custom/hg5585f-ct/npu-policy/tests/test_ppe_probe.py custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py custom/hg5585f-ct/npu-policy/evidence/capture-scope-probe.md
git commit -m "feat(npupolicy): gate capture scope after PPe precedence probe"
```

### Task 5: ABI v8 direct modes and capability contract

**Files:**
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_abi.h`
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_policy.h`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.c`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.py`

**Interfaces:**
- Produces: `TUN3_SHM_ABI_VER=8U`, `TUN3_POLICY_DIRECT_AUTO_PPE=0U`, `TUN3_POLICY_DIRECT_LINUX=1U`.
- Produces: `TUN3_F_PPE_RUNTIME_READY`, `TUN3_F_PPE_INJECT_VERIFIED`, `TUN3_F_PPE_FOE_FIRST_VERIFIED`.
- Produces: `struct tun3_policy_rule.direct_mode` using an existing reserved word.
- Produces: `tun_u32 tun3_policy_effective_direct_flags(tun_u32 direct_mode, tun_u32 ctrl_flags)`.

- [ ] **Step 1: Write failing ABI and effective-direct tests**

Assert that direct mode is valid only for action zero, AUTO resolves to PPe only with both runtime and verified capabilities, and AUTO resolves to Linux when either bit is absent. Assert all existing struct sizes remain unchanged.

- [ ] **Step 2: Run test to verify it fails**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_core6_policy.py -v`

Expected: FAIL on ABI version and missing fields/functions.

- [ ] **Step 3: Implement ABI v8 fields and `tun3_policy_effective_direct_flags()`**

The helper returns `TUN3_POLICY_ACTION_PPE_LOOKUP` only for AUTO with both required capability bits; every other AUTO or unavailable case returns `0` (Linux direct). Route actions ignore direct mode.

- [ ] **Step 4: Run the C and Python tests**

Run the Step 2 command. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_abi.h custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_policy.h custom/hg5585f-ct/npu-policy/tests/test_core6_policy.c custom/hg5585f-ct/npu-policy/tests/test_core6_policy.py
git commit -m "feat(npupolicy): add ABI v8 direct-mode contract"
```

### Task 6: Snapshot and UCI direct-mode compiler

**Files:**
- Modify: `custom/hg5585f-ct/npu-policy/npu_policy_abi.h`
- Modify: `custom/hg5585f-ct/npu-policy/npu-policy-netlink.c`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py`

**Interfaces:**
- Consumes: ABI v8 direct-mode constants.
- Produces: family version `5`, snapshot magic `0x4e503750`.
- Produces: UCI `action=direct` maps to `TUN3_POLICY_DIRECT_AUTO_PPE`; `action=linux` maps to `TUN3_POLICY_DIRECT_LINUX`; `action=route` keeps action IDs `1..7`.

- [ ] **Step 1: Write failing compiler tests**

Add ordered-rule fixtures with direct-auto, Linux-only, and side-route actions. Assert the snapshot lines contain `0`, `1`, and explicit route action IDs. Assert an invalid nonzero action ID with a direct mode is rejected.

- [ ] **Step 2: Run focused tests and verify failure**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py -v`

Expected: FAIL because `action=linux` and the direct-mode field are unsupported.

- [ ] **Step 3: Extend the snapshot grammar and validation**

Append `direct_mode` to the internal rule line, populate the wire rule's reserved byte, bump family/snapshot versions, and validate `direct_mode` only when `action_id == 0`.

- [ ] **Step 4: Run focused tests**

Run the Step 2 command. Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add custom/hg5585f-ct/npu-policy/npu_policy_abi.h custom/hg5585f-ct/npu-policy/npu-policy-netlink.c custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py
git commit -m "feat(npupolicy): compile direct PPe and Linux actions"
```

### Task 7: Kernel capability publication and policy validation

**Files:**
- Modify: `custom/hg5585f-ct/patches/airoha/998-92-net-airoha-npu-tunnel-ctrl.patch`
- Modify: `custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py`

**Interfaces:**
- Produces: `u32 airoha_ppe_npu_policy_caps(struct airoha_eth *eth)`.
- Produces: capability bits and action-zero `tx_msg0/tx_msg1` in SHM.
- Produces: epoch bump when PPe runtime readiness or direct metadata changes.
- Produces: board constants `AIROHA_NPU_PPE_INJECT_VERIFIED` and `AIROHA_NPU_PPE_FOE_FIRST_VERIFIED`, each `0` or `1` from recorded evidence.

- [ ] **Step 1: Write failing kernel contract tests**

Assert PPe is not published ready before `ppe->hw_initialized`, PPe deinit clears runtime readiness, verified bits come from board evidence, every capability/metadata change increments policy epoch and publishes a new even `cfg_seq`, and a configured default CPU port that differs from the probed tuple disables handoff.

- [ ] **Step 2: Run test to verify it fails**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py -v`

Expected: FAIL on missing capability functions and fields.

- [ ] **Step 3: Implement the capability query and publication**

Expose a read-only readiness query from `airoha_ppe.c`; do not initialize PPe as a side effect of a status query. Read the live default CPU port pair and reject handoff on mismatch with the probed tuple. Board-verified flags are selected only from recorded probe status in the board patch.

- [ ] **Step 4: Validate direct mode and action-zero handoff metadata**

Reject AUTO_PPE when injection metadata is missing if the verified injection flag is enabled. Nonzero route actions must carry no direct mode.

- [ ] **Step 5: Run the focused tests**

Run the Step 2 command. Expected: PASS.

- [ ] **Step 6: Cleanly replay and compile the kernel object**

Run: `make target/linux/clean && make target/linux/prepare && make target/linux/compile`.

Expected: PASS and `airoha_npu_tunnel.o` contains the capability and policy symbols.

- [ ] **Step 7: Commit**

```bash
git add custom/hg5585f-ct/patches/airoha/998-92-net-airoha-npu-tunnel-ctrl.patch custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py
git commit -m "feat(npupolicy): publish PPe direct capabilities"
```

### Task 8: Core 6 PPe handoff and cache decision

**Files:**
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.c`
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_policy.h`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.c`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.py`

**Interfaces:**
- Consumes: `tun3_policy_effective_direct_flags()` and action-zero handoff metadata.
- Produces: `PPE_DIRECT`, `LINUX_DIRECT`, and `SIDE_ROUTE` execution branches.
- Produces: counters `ppe_direct_ok`, `ppe_direct_unavailable`, `linux_direct_fallback`.

- [ ] **Step 1: Write failing decision/cache tests**

Assert direct-auto resolves PPE when capabilities are present and Linux when absent. Assert a direct cache hit recomputes effective mode from the current reloaded `ctrl_flags`, so a prefix epoch that remains valid cannot keep using PPE after capability loss. Assert a route action never consults PPe state.

- [ ] **Step 2: Run focused tests and verify failure**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_core6_policy.py -v`

Expected: FAIL because Core has only direct/CDM and route branches.

- [ ] **Step 3: Implement `PPE_DIRECT` execution**

Use action-zero TX metadata and the original packet without L2/TTL modification. Capability and effective direct mode are recomputed on every direct execution, including cache hits, immediately before descriptor construction; failure selects CDM1 before enqueue.

- [ ] **Step 4: Add pre-enqueue and post-enqueue accounting**

Increment `ppe_direct_unavailable` only before enqueue. After descriptor acceptance, completion timeout increments `ppe_direct_tx_timeout` and must not retransmit through CDM1.

- [ ] **Step 5: Run focused tests**

Run the Step 2 command. Expected: PASS.

- [ ] **Step 6: Build RV32 with the existing stack gate**

Run: `custom/hg5585f-ct/npu-fw/tunnel/build_tunnel_core6.sh /data/tmp/npu-policy-ppe-rv32`.

Expected: PASS, `.text` only, no undefined symbols, maximum frame no larger than the 32,768-byte gate.

- [ ] **Step 7: Commit**

```bash
git add custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.c custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_policy.h custom/hg5585f-ct/npu-policy/tests/test_core6_policy.c custom/hg5585f-ct/npu-policy/tests/test_core6_policy.py
git commit -m "feat(npupolicy): hand direct policy flows to PPe"
```

### Task 9: LuCI, status, and response-loop safeguards

**Files:**
- Modify: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/mangle_rules.js`
- Modify: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/address_lists.js`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/libexec/rpcd/luci.npu_policy`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py`

**Interfaces:**
- Produces: actions `direct`, `linux`, and `route` in LuCI.
- Produces: capability/status fields `ppe_ready`, `ppe_inject_verified`, `ppe_foe_first_verified`.
- Produces: validation warning/error when a destination-only `not in CN` rule lacks an effective source scope or reservation exclusion.

- [ ] **Step 1: Write failing UI and compiler tests**

Assert the three actions serialize correctly, status reports the three capability fields, and a `dst not in CN` proxy rule without source scope or the mandatory reserved-network exclusions is rejected with an actionable message.

- [ ] **Step 2: Run focused tests and verify failure**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py -v`

Expected: FAIL on missing UI values/status/validation.

- [ ] **Step 3: Implement UI and status changes**

Show "PPe preferred" only as a mode, never as active acceleration until both status flags permit it. Display effective Linux fallback when either capability is absent.

- [ ] **Step 4: Implement response-loop validation**

For a non-CN destination inversion, require `src_list`/source scope and hard-fail publication if the effective exclusion list lacks private, CGNAT, link-local, loopback, multicast, reserved, WAN, or side-router-local networks. LuCI may offer a checked "add required exclusions" helper, but the compiler must reject an incomplete effective policy. Leave the complete nftables rule intact after refusal.

- [ ] **Step 5: Run focused tests**

Run the Step 2 command. Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/mangle_rules.js custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/address_lists.js custom/hg5585f-ct/npu-policy/files/usr/libexec/rpcd/luci.npu_policy custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py
git commit -m "feat(npupolicy): expose PPe direct and Linux fallback modes"
```

### Task 10: Full validation and image rebuild

**Files:**
- Modify: `custom/hg5585f-ct/NPU_POLICY_REVIEW.md`
- Modify: `docs/superpowers/specs/2026-12-11-npu-policy-ppe-direct-bypass-design.md`
- Modify: `docs/superpowers/plans/2026-12-11-npu-policy-ppe-direct-bypass.md`

**Interfaces:**
- Consumes: all previous tasks and both hardware evidence documents.
- Produces: final verification record and build artifacts.

- [ ] **Step 1: Run the full host/container test suite**

Run: `TMPDIR=/data/tmp python3 -m unittest discover -s custom/hg5585f-ct/npu-policy/tests -p 'test_*.py' -v`.

Expected: all tests pass with zero failures or errors.

- [ ] **Step 2: Run JS, shell, and patch-format checks**

Run `node --check`, `sh -n`, and `git diff --check`. Expected: exit 0.

- [ ] **Step 3: Cleanly rebuild kernel, packages, rootfs, recovery, and sysupgrade**

Run clean target prepare/compile, package compile/install, target install, and confirm manifest contains the policy and LuCI packages.

- [ ] **Step 4: Verify the final RV32 and rootfs hashes**

Require `.text` only, no undefined symbols, stack budget pass, and both firmware paths identical.

- [ ] **Step 5: Record probe outcome and effective mode**

Update the design/review with exactly which capability bits were enabled and why. If a probe failed, record the disabled capability and fallback mode; do not label it successful.

- [ ] **Step 6: Commit**

```bash
git add custom/hg5585f-ct/NPU_POLICY_REVIEW.md docs/superpowers/specs/2026-12-11-npu-policy-ppe-direct-bypass-design.md docs/superpowers/plans/2026-12-11-npu-policy-ppe-direct-bypass.md
git commit -m "docs(npupolicy): record PPe direct validation"
```
