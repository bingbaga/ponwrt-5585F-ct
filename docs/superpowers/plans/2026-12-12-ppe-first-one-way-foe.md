# PPe-First One-Way FOE Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove and then productionize an AN7581 PPe-first policy path where CN traffic never enters Core 6 and an explicitly marked asymmetric side-router flow uses a one-way PPe FOE after its first Linux-classified packets.

**Architecture:** Keep FE IFC disabled. Linux nftables evaluates the CN set, marks only non-CN policy-route flows, and routes them through the existing ip-rule table. A gated Airoha Ethernet xmit hook registers the routed 5-tuple as a software PPe candidate; PPe miss arbitration binds an identical original/new tuple, after which mature packets stay in hardware while every unsupported or failed case falls back to Linux.

**Tech Stack:** Linux 6.18 Airoha Ethernet/PPe, AN7581 FE/PPe/DSA/bridge path, nftables, `ip rule`, OpenWrt UCI/procd, shell/Python contract tests, LuCI, CCS build container.

**Spec:** `docs/superpowers/specs/2026-12-12-ppe-first-one-way-foe-design.md`

## Global Constraints

- Task 1 is a hardware gate. Do not implement Tasks 2-6 until its evidence file records PASS.
- PPe-first operation requires `REG_FE_CSR_IFC_CFG` bit 0 to remain clear; never enable RX17 without a stopped/owned consumer.
- PPe-first policy and IFC-based NPU tunnel capture are mutually exclusive on an overlapping ingress path.
- Do not upload CN ranges, route snapshots, or policy actions to Core 6 in PPe-first mode.
- Direct rules must not execute `notrack`; only matching policy-route rules do.
- A policy mark is matched as an exact 32-bit value and must be unique across policy routes.
- Initial hardware support is IPv4 TCP/UDP only. Fragments and unsupported metadata stay on Linux.
- Original and new IPv4 tuples are identical; the policy FOE must not perform NAT.
- Never overwrite a PPe hash slot directly from xmit. Use software candidates plus PPe miss arbitration.
- A bind attempt never causes a packet to be dropped, duplicated, or retransmitted by another path.
- Flush probe and policy FOEs on config, service, neighbor, FDB, interface, PPe reset, and generation changes.
- Existing nftables and `ip rule` fallback remains active before, during, and after PPe bind failures.
- Mature-flow evidence requires zero RX17 movement, zero CDM/QDMA duplicate, and a 10,000-packet sink delta equal to the sent count.
- Unsigned images require `sysupgrade -T`; preserve configuration with `sysupgrade -c -v`.
- Every live hardware operation follows `custom/hg5585f-ct/LIVE_DEVICE_SAFETY.md`; any operation whose only failure recovery is manually removing power is forbidden.
- Never use ad-hoc absolute-address `devmem` writes on a live router. Register mutations require a reviewed bounded interface with old-value capture, single-variable change, readback verification, automatic cleanup, and an independent recovery path.
- Before touching the router, explicitly assess CPU hang, management-link loss, SoC reset, watchdog failure, packet-blackhole, and boot-failure risk. Any unknown or irrecoverable result blocks execution.

## Review Focus

- A direct CN rule that mistakenly receives `notrack` loses normal conntrack/flowtable PPe offload; Task 2 tests the raw-chain split.
- A PPe hash collision that overwrites an unrelated flow can misroute traffic; Task 4 tests candidate-only arbitration and no direct commit.
- A stale gateway MAC, FDB port, mark, or VLAN can keep forwarding after reconfiguration; Task 4 tests explicit and event-driven flush.
- Side-router return traffic can be marked back toward the side router; Task 2 tests source scope and return bypass.
- A failed bind can duplicate or drop the triggering packet; Task 1 tests exact sink delivery and restore on traffic/helper failure.

---

### Task 1: One-way PPe FOE hardware probe

**Files:**
- Create: `custom/hg5585f-ct/patches/airoha/999-01-net-airoha-ppe-policy-probe.patch`
- Create: `custom/hg5585f-ct/npu-policy/probes/ppe-one-way-probe.sh`
- Create: `custom/hg5585f-ct/npu-policy/tests/test_ppe_one_way_probe.py`
- Create: `custom/hg5585f-ct/npu-policy/evidence/ppe-one-way-probe.md`
- Modify: `custom/hg5585f-ct/npu-policy/Makefile`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`
- Modify: `custom/hg5585f-ct/apply-customizations.sh`
- Test: `custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py`

**Interfaces:**
- Produces: `/sys/kernel/debug/ppe/policy_probe` with `arm <hex-mark>`, `clear`, and read-only status/counters.
- Produces: `int airoha_ppe_policy_probe_xmit(struct airoha_eth *eth, struct sk_buff *skb, struct net_device *conduit, unsigned int dsa_tag)`, which resolves the tagged DSA user netdev before constructing the candidate.
- Produces: `npu-policyctl probe ppe-one-way --mark HEX --proto {tcp|udp} --dst IP --sport N --dport N --settle-count N --count N`.
- Consumes: `NPU_PPE_COUNTER_FILE`, `NPU_PPE_TRAFFIC_HELPER`, `NPU_PPE_EVIDENCE_FILE`, and `NPU_PPE_BIND_TIMEOUT` test overrides.
- Consumes traffic-helper interface: `ppe-one-way {bind|measure} MARK IP {tcp|udp} SPORT DPORT COUNT`.
- Consumes: existing `airoha_ppe_foe_entry_prepare()`, candidate list, `airoha_ppe_foe_insert_entry()`, and `/sys/kernel/debug/ppe/entries` statistics.

- [x] **Step 1: Write the failing probe contract test**

Create `test_ppe_one_way_probe.py` with fake counter and traffic-helper files. Assert: the script arms one mark; the bind helper runs before measurement; PASS requires one candidate, one bound exact tuple, 10,000 measurement packet increments, zero sink mismatch/duplicate, `ife_enabled=0`, and zero RX17 delta; missing bind, collision, timeout, helper failure, and clear failure each return nonzero and still run restore.

- [x] **Step 2: Run the probe test to verify it fails**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_ppe_one_way_probe.py -v`

Expected: FAIL because `ppe-one-way-probe.sh` and the `ppe-one-way` delegation do not exist.

- [x] **Step 3: Implement the probe shell and policyctl delegation**

Implement strict IPv4/port/count parsing, a bounded bind wait, separate bind/measure helper calls, measurement before/after snapshots, JSON evidence, signal-safe `clear`, and failure reasons including `bind_missing`, `tuple_mismatch`, `collision`, `duplicate`, `ifc_enabled`, `rx17_movement`, and `restore_failed`. Add `probe ppe-one-way` dispatch to `npu-policyctl`.

- [x] **Step 4: Write the failing kernel-hook contract test**

Extend `test_netlink_cli.py` or the probe test to assert that the patch contains a default-disarmed debugfs gate, an xmit call gated by the probe flag and exact mark, `PPE_PKT_TYPE_IPV4_HNAPT`, identical orig/new tuples, and `airoha_ppe_foe_flow_commit_entry()` rather than direct hardware overwrite.

- [x] **Step 5: Run the kernel-hook contract test to verify it fails**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_ppe_one_way_probe.py custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py -v`

Expected: FAIL because `999-01-net-airoha-ppe-policy-probe.patch` does not exist and the Makefile/apply script do not install it.

- [x] **Step 6: Implement `999-01-net-airoha-ppe-policy-probe.patch` and stage it**

Add probe state to `struct airoha_ppe`; allocate one candidate before arming; invoke the probe helper at the start of `airoha_dev_xmit_common()` before descriptor construction; derive the IPv4 tuple and final egress from xmit metadata; reject unsupported metadata without changing xmit behavior; keep the hook disarmed unless debugfs explicitly arms it. Add the patch and probe script to `apply-customizations.sh` and the probe script to the package Makefile.

- [x] **Step 7: Run all host tests and static checks**

Run: `TMPDIR=/data/tmp python3 -m unittest discover -s custom/hg5585f-ct/npu-policy/tests -p 'test_*.py' -v`

Run: `git diff --check && sh -n custom/hg5585f-ct/npu-policy/probes/ppe-one-way-probe.sh && sh -n custom/hg5585f-ct/apply-customizations.sh`

Expected: all tests PASS and both shell scripts parse.

- [x] **Step 8: Build and hardware-test the probe image**

Use the CCS builder, verify kernel replay applies `999-01`, produce the ABI-current HG5585F-CT sysupgrade image, validate the artifact hash and `sysupgrade -T`, and flash only after the user confirms the device recovery path. Run the probe from a separate test client with its own sink counter; do not self-generate the measured traffic on `ponwrt`.

- [x] **Step 9: Record evidence and enforce the gate**

Write complete before/after counters, tuple, mark, ingress/egress, MAC/VLAN/DSA metadata, FOE hash/state, aging result, asymmetric-return result, failure/restore results, firmware hash, and PASS/FAIL to `ppe-one-way-probe.md`. If the result is not PASS, stop the plan and do not start Task 2.

- [x] **Step 10: Commit**

```bash
git add custom/hg5585f-ct/patches/airoha/999-01-net-airoha-ppe-policy-probe.patch \
  custom/hg5585f-ct/npu-policy/Makefile \
  custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl \
  custom/hg5585f-ct/npu-policy/probes/ppe-one-way-probe.sh \
  custom/hg5585f-ct/npu-policy/tests/test_ppe_one_way_probe.py \
  custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py \
  custom/hg5585f-ct/npu-policy/evidence/ppe-one-way-probe.md \
  custom/hg5585f-ct/apply-customizations.sh
git commit -m "test(ppe): gate design on one-way FOE hardware probe"
```

---

### Task 2: Linux-only classification and FE IFC off mode

**Files:**
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`
- Modify: `custom/hg5585f-ct/npu-policy/files/etc/config/npu_policy`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py`
- Modify: `custom/hg5585f-ct/npu-policy/npu-policy-format.md`

**Interfaces:**
- Consumes: existing ordered UCI rules and `render-nft` output.
- Produces: nft raw-chain `notrack` only for `action=route` matches.
- Produces: `apply` never sends a Core 6 policy snapshot in `engine=ppe` mode.
- Produces: activation fails unless `/sys/kernel/debug/airoha_npu_tunnel/status` reports `ifc_active=0` after `npu-policy-netlink clear`.
- Produces: a configuration conflict when NPU tunnel state requires overlapping FE IFC capture.

- [x] **Step 1: Write the failing nft split tests**

Extend `test_cli_contract.py` with a direct rule followed by a route rule. Assert the direct match appears in mangle with `return` but no `notrack`; the route match appears in raw with `notrack` and in mangle with the exact mark; the route-return reply sourced outside the client list does not match; `engine=ppe` produces no `set --snapshot-file` call; and activation rejects overlapping IFC tunnel state.

- [x] **Step 2: Run tests to verify they fail**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py -v`

Expected: FAIL because all compiled rules currently enter the raw `notrack` chain and ordered mode publishes an NPU snapshot.

- [x] **Step 3: Implement the PPe-first control path**

Add `engine=ppe` to the UCI model. In this mode call the netlink `clear` operation, require `ifc_active=0`, skip `compile_npu_snapshot`, write raw only for route rules, write mangle return/mark rules in original order, apply ip rules and routes, and retain Linux fallback on every error. Deprecate `npu_capture` without programming it.

- [x] **Step 4: Run tests to verify they pass**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py -v`

Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl \
  custom/hg5585f-ct/npu-policy/files/etc/config/npu_policy \
  custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py \
  custom/hg5585f-ct/npu-policy/npu-policy-format.md
git commit -m "feat(ppe): keep CN classification in Linux"
```

---

### Task 3: Exact policy-mark registry

**Files:**
- Create: `custom/hg5585f-ct/patches/airoha/999-02-net-airoha-ppe-policy-flow.patch`
- Create: `custom/hg5585f-ct/npu-policy/tests/test_ppe_policy_flow.py`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`
- Modify: `custom/hg5585f-ct/apply-customizations.sh`

**Interfaces:**
- Produces: `/sys/kernel/debug/ppe/policy_marks` commands `clear`, `add <hex-mark>`, and `show`.
- Produces: `bool airoha_ppe_policy_mark_allowed(u32 mark)`.
- Produces: `int airoha_ppe_policy_candidate_xmit(struct airoha_eth *eth, struct sk_buff *skb, struct net_device *egress, u32 generation)`.
- Consumes: Task 1 probe evidence PASS.

- [x] **Step 1: Write failing registry and generation tests**

Assert duplicate marks are rejected; zero is rejected; unlisted marks are ignored; `clear` flushes candidates and bound entries; a reload between classification and xmit rejects the stale generation; and at most the eight current policy routes are accepted.

- [x] **Step 2: Run tests to verify they fail**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_ppe_policy_flow.py -v`

Expected: FAIL because the registry and production xmit helper do not exist.

- [x] **Step 3: Implement the mark registry and candidate helper**

Use a spinlock-protected sorted mark array in `struct airoha_ppe`. `npu-policyctl apply` clears all policy entries before nft/ip changes, increments the local generation, applies routes, then registers every exact policy-route mark. The xmit helper checks the generation and mark before parsing or allocating anything.

- [x] **Step 4: Run tests to verify they pass**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_ppe_policy_flow.py custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py -v`

Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add custom/hg5585f-ct/patches/airoha/999-02-net-airoha-ppe-policy-flow.patch \
  custom/hg5585f-ct/npu-policy/tests/test_ppe_policy_flow.py \
  custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl \
  custom/hg5585f-ct/apply-customizations.sh
git commit -m "feat(ppe): register exact policy marks"
```

---

### Task 4: Production flow manager, arbitration, and invalidation

**Files:**
- Modify: `custom/hg5585f-ct/patches/airoha/999-02-net-airoha-ppe-policy-flow.patch`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_ppe_policy_flow.py`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`
- Modify: `custom/hg5585f-ct/npu-policy/files/etc/init.d/npu-policy`

**Interfaces:**
- Produces: bounded POLICY_CANDIDATE table keyed by exact mark, IPv4 tuple, ingress, and normalized egress identity.
- Produces: debugfs `policy_status` counters from the design.
- Consumes: `NETEVENT_NEIGH_UPDATE`, bridge FDB events, netdev unregister/down events, and PPe unload/reset cleanup.
- Produces: `npu-policyctl ppe-flush` used by apply, clear, stop, and rollback.

- [x] **Step 1: Write failing collision and invalidation tests**

Assert candidate insertion never calls direct hardware commit; an unrelated bound slot is not replaced; a tuple mismatch leaves the candidate pending; neighbor/FDB/interface events flush policy entries; apply/clear/stop flush before removing marks; candidate timeout emits a counter and falls back; and every cleanup path is idempotent.

- [x] **Step 2: Run tests to verify they fail**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_ppe_policy_flow.py -v`

Expected: FAIL because the lifecycle manager is not implemented.

- [x] **Step 3: Implement the bounded flow manager and safe cleanup**

Preallocate candidate slots, hash exact flow keys, enforce a configurable limit, bind only through the existing PPe miss arbitration, hold egress references safely, flush stale generations, and expose counters. Use conservative all-policy flushes for relevant neighbor/FDB/interface events in the PoC.

- [x] **Step 4: Run tests and static checks**

Run: `TMPDIR=/data/tmp python3 -m unittest discover -s custom/hg5585f-ct/npu-policy/tests -p 'test_*.py' -v`

Run: `git diff --check`

Expected: all tests PASS and no whitespace errors.

- [x] **Step 5: Commit**

```bash
git add custom/hg5585f-ct/patches/airoha/999-02-net-airoha-ppe-policy-flow.patch \
  custom/hg5585f-ct/npu-policy/tests/test_ppe_policy_flow.py \
  custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl \
  custom/hg5585f-ct/npu-policy/files/etc/init.d/npu-policy
git commit -m "feat(ppe): manage one-way policy FOE lifecycle"
```

---

### Task 5: LuCI and status migration

**Files:**
- Modify: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/mangle_rules.js`
- Modify: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/status.js`
- Modify: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/policy_routes.js`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/libexec/rpcd/luci.npu_policy`
- Test: `custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py`

**Interfaces:**
- Consumes: Task 4 `policy_status` and existing UCI sections.
- Produces: visible engine mode, FE IFC state, candidate/bound/fallback/collision counters, and active policy marks.

- [x] **Step 1: Write failing UI contract tests**

Assert the pages show `PPe-first`, hide/deprecate `npu_capture`, remove the unsupported Linux-only direct action, show FE IFC must be off, expose fallback reasons, and never claim active offload when the status engine or counters are missing.

- [x] **Step 2: Run tests to verify they fail**

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py -v`

Expected: FAIL because the current UI still presents NPU capture and direct modes.

- [x] **Step 3: Implement the UI/status changes**

Keep address-list import and drag ordering. Rename the policy engine indicator and update banners to explain first-packet Linux behavior. Display `unavailable`, `candidate`, `bound`, `collision`, and `fallback` clearly.

- [x] **Step 4: Run JavaScript and policy tests**

Run: `node --check custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/mangle_rules.js && node --check custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/status.js && node --check custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/policy_routes.js`

Run: `TMPDIR=/data/tmp python3 -m unittest custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py -v`

Expected: syntax checks and tests PASS.

- [x] **Step 5: Commit**

```bash
git add custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu \
  custom/hg5585f-ct/npu-policy/files/usr/libexec/rpcd/luci.npu_policy \
  custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py
git commit -m "feat(luci): expose PPe-first policy state"
```

---

### Task 6: Integration build and hardware acceptance

**Files:**
- Create: `custom/hg5585f-ct/npu-policy/evidence/ppe-first-acceptance.md`
- Modify: `custom/hg5585f-ct/NPU_POLICY_REVIEW.md`
- Modify: `custom/hg5585f-ct/apply-customizations.sh`

**Interfaces:**
- Consumes: Tasks 1-5.
- Produces: final sysupgrade/recovery image, manifest, hashes, kernel symbols, test log, and hardware evidence.

- [x] **Step 1: Run the full host and kernel contract suite**

Run: `TMPDIR=/data/tmp python3 -m unittest discover -s custom/hg5585f-ct/npu-policy/tests -p 'test_*.py' -v`

Run: `git diff --check`

Run: `sh -n custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl && sh -n custom/hg5585f-ct/apply-customizations.sh`

Expected: all checks PASS.

- [x] **Step 2: Replay patches and build serial-final artifacts**

Use CCS to clean-extract Linux 6.18.60, apply all configured patches, compile the kernel/packages/rootfs/image serially for image assembly, verify the new symbols and FE IFC default state, and record artifact hashes. Do not reuse the failed concurrent `target-dir` state.

- [x] **Step 3: Run multi-flow hardware acceptance**

Run CN direct, non-CN TCP, non-CN UDP, short-flow, 10-client, multiple-mark, gateway-MAC change, rule reload, service stop/start, reboot, and fail-open tests. Record candidate/bind/fallback/collision counters and independent sink counts. Require zero unexplained drops or duplicates.

- [ ] **Step 4: Run sustained performance tests**


状态：1G `lan4` 的 64B、512B、1500B 持续测试已完成；物理 2.5G 目标尚未实测，因此本步骤保持未勾选。
Measure packet sizes 64, 512, and 1500 bytes at 1G and the physical 2.5G target. Report achieved PPS/Gbps, CPU utilization, PPe entry counts, bind rate, collision rate, and fallback rate. Do not call theoretical PPe capacity a measured result.

- [x] **Step 5: Record acceptance and rollback evidence**

Document image hashes, commands, test topology, counters, failures, aging, restore, and rollback behavior. Update `NPU_POLICY_REVIEW.md` to state that ABI v8 IFC/Core policy is a research path and PPe-first is the production policy path only after this evidence passes.

- [x] **Step 6: Commit**

```bash
git add custom/hg5585f-ct/npu-policy/evidence/ppe-first-acceptance.md \
  custom/hg5585f-ct/NPU_POLICY_REVIEW.md \
  custom/hg5585f-ct/apply-customizations.sh
git commit -m "test(ppe): record PPe-first acceptance evidence"
```
