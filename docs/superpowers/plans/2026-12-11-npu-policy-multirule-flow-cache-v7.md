# NPU Policy Multi-Rule Flow Cache ABI v7 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add eight ordered NPU policy rules, action IDs, shared lists, a 512-entry flow cache, and dependency-selective invalidation.

**Architecture:** ABI v7 publishes shared list objects and ordered rules. Core 6 performs first-match evaluation on cache misses and caches exact-flow decisions tagged by a rule-prefix epoch. No cache sweep is required when a list changes.

**Tech Stack:** C kernel generic netlink, POSIX shell, C host tools, RV32IMC Core 6, LuCI JavaScript, Python unittest, OpenWrt CCS build.

**Spec:** `docs/superpowers/specs/2026-12-11-npu-policy-multirule-flow-cache-v7-design.md`

## Global Constraints

- IPv4 only.
- 8 rules, 8 actions, 10 lists, 6,144 shared ranges, 512 cache entries.
- `action_id=0` is direct/fallback; route actions use `1..7`.
- Keep the complete nftables fallback active.
- Cache entries are fixed-capacity and overwrite on collision/LRU eviction.
- Router remains unreachable; no throughput claim without live evidence.

## Review Focus

- A list edit must invalidate only cache decisions whose ordered-rule prefix depends on it.
- An action/gateway/MAC edit must invalidate the same logical dependency boundary.
- Odd `cfg_seq`, fragment keys, hash collisions, and full cache sets must fail safe.
- Multiple overlapping rules must resolve in UCI order.
- SHM must remain below 256 KiB and each simulated list state table must remain exact.

### Task 1: ABI v7 types and pure policy cache matcher

**Files:**
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_abi.h`
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_policy.h`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.c`
- Test: `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.py`

**Interfaces:**
- Produces: `TUN3_MAX_POLICIES=8`, `TUN3_MAX_POLICY_LISTS=10`, `TUN3_POLICY_FLOW_CACHE_ENTRIES=512`.
- Produces: shared `tun3_policy_list` objects and `tun3_policy_action` objects.
- Produces: `tun3_policy_first_match()` and `tun3_policy_prefix_epoch()`.

- [x] **Step 1: Add failing tests** for ordered overlapping rules, action 0, prefix epochs after a middle-list change, and SHM size below 256 KiB.
- [x] **Step 2: Run focused tests and confirm the v6 types fail.**
- [x] **Step 3: Implement ABI v7 types plus pure first-match and prefix-epoch helpers.**
- [x] **Step 4: Run the C matcher and Python contract tests; require pass.**
- [x] **Step 5: Commit.**

### Task 2: Multi-rule user-space snapshot compiler

**Files:**
- Modify: `custom/hg5585f-ct/npu-policy/npu_policy_abi.h`
- Modify: `custom/hg5585f-ct/npu-policy/npu-policy-netlink.c`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py`

**Interfaces:**
- Consumes: UCI `rule`, `policy_route`, and `address_list` sections.
- Produces: one atomic `AIROHA_NPU_POLICY_A_SNAPSHOT` binary attribute containing actions, lists, rules, and ranges.

- [x] **Step 1: Add failing shell/netlink tests** for two ordered rules, shared lists, action IDs 0/1/2, unsupported-rule truncation, and a snapshot below the NLA limit.
- [x] **Step 2: Run focused tests and confirm only one rule is uploaded.**
- [x] **Step 3: Implement snapshot generation, stable list IDs, deduplication, and netlink upload.**
- [x] **Step 4: Run shell/netlink and full tests; require pass.**
- [x] **Step 5: Commit.**

### Task 3: Kernel multi-snapshot validation and selective epochs

**Files:**
- Modify: `custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py`

**Interfaces:**
- Consumes: `AIROHA_NPU_POLICY_A_SNAPSHOT`.
- Produces: 8 validated ordered rules, 10 shared list range/state tables, 8 resolved actions, and per-rule `prefix_epoch`.

- [x] **Step 1: Add failing patch-contract tests** for snapshot parsing, first-match order, list content epochs, 256 KiB bounds, and atomic pointer swap.
- [x] **Step 2: Run focused tests and confirm v6 one-rule publication fails.**
- [x] **Step 3: Implement snapshot parsing, shared-list validation/state construction, action resolution, prefix epochs, and SHM publication.**
- [x] **Step 4: Replay the kernel patches and compile `airoha_npu_tunnel.o`; require pass.**
- [x] **Step 5: Commit.**

### Task 4: Core 6 first-match and fixed flow cache

**Files:**
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.c`
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_policy.h`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.c`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.py`

**Interfaces:**
- Consumes: ABI v7 ordered rules, actions, lists, and `prefix_epoch`.
- Produces: 256-set/two-way exact-flow cache; hit executes `action_id`, miss evaluates rules and inserts the result.

- [x] **Step 1: Add failing tests** for hit after first match, action 0 fallback, two-way LRU eviction, full-key collision rejection, and middle-list epoch invalidation.
- [x] **Step 2: Run focused tests and confirm no flow cache exists.**
- [x] **Step 3: Implement full-key cache lookup/insertion, ordered rule evaluation, and per-packet epoch validation.**
- [x] **Step 4: Build RV32 and run all tests; require only `.text`, no undefined symbols, and a valid stack budget.**
- [x] **Step 5: Commit.**

### Task 5: LuCI/status and rebuild

**Files:**
- Modify: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/mangle_rules.js`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/libexec/rpcd/luci.npu_policy`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py`
- Modify: `custom/hg5585f-ct/NPU_POLICY_REVIEW.md`

**Interfaces:**
- Produces: status fields for NPU rule count, action IDs, flow hits/misses/evictions.

- [x] **Step 1: Add failing status/UI tests** for multiple offloaded rules and cache telemetry.
- [x] **Step 2: Implement status/UI reporting.**
- [x] **Step 3: Run all tests and rebuild packages/images.**
- [x] **Step 4: Verify manifest, firmware, SHM size, hashes, and signing state.**
- [x] **Step 5: Commit.**
