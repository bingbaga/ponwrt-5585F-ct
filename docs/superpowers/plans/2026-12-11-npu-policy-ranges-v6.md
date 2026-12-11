# NPU Policy Large Address Lists ABI v6 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the 64-prefix linear matcher with an ABI v6 interval, `/16` state, `/8` bucket, and binary-search matcher that supports geolocation-scale `not in` lists.

**Architecture:** Userspace normalizes IPv4 CIDRs to sorted disjoint intervals and uploads them through generic netlink. The kernel validates the intervals, builds `/8` bucket indices and `/16` state tables, publishes them through SHM, and Core 6 evaluates exact membership while applying inversion after the lookup.

**Tech Stack:** LuCI JavaScript, POSIX shell, C host tools, Linux 6.18 generic netlink, Airoha SHM, RV32IMC Core 6, Python unittest, OpenWrt/CCS build.

**Spec:** `docs/superpowers/specs/2026-12-11-npu-policy-ranges-v6-design.md`

## Global Constraints

- IPv4 only; ignore IPv6 entries in imported files.
- Maximum 4,096 normalized intervals per source/destination set and 6,144 total.
- `/16` states are `none=0`, `all=1`, `mixed=2`, `reserved=3`.
- `not in` is exact membership inversion; no complement materialization.
- Core 6 range reads use `cfg_seq`; sequence changes fall back to Linux.
- Full nftables fallback remains active after NPU installation.
- The router remains unreachable; no live forwarding claim is permitted.

## Review Focus

- Two lists with identical contents must not consume two range-pool copies.
- A mixed `/16` at either end of a `/8` bucket must not miss its interval.
- IPv6 lines from the CN source must be skipped while malformed IPv4 still fails.
- Source/destination lists together must stay within the shared range budget.
- A seqlock change during lookup must never produce a stale fast-path action.

---

### Task 1: ABI v6 and pure range matcher

**Files:**
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_abi.h`
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_policy.h`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.c`

**Interfaces:**
- Produces: `struct tun3_policy_range`, `struct tun3_policy_range_set`, and constants in the ABI header.
- Produces: `tun3_policy_range_set_contains(set, ranges, states, address)`.
- Produces: `tun3_policy_matches(rule, src_set, src_ranges, src_states, dst_set, dst_ranges, dst_states, ...)`.

- [x] **Step 1: Add failing tests** for `/16` none/all/mixed states, lower/upper bucket boundaries, exact `not in`, and malformed counts.
- [x] **Step 2: Run the C matcher test and confirm missing range types/functions fail.**
- [x] **Step 3: Implement ABI v6 and the pure matcher.**
- [x] **Step 4: Run the C matcher test and complete suite; require pass.**
- [x] **Step 5: Commit.**

### Task 2: Userspace CIDR-to-range compiler and netlink upload

**Files:**
- Modify: `custom/hg5585f-ct/npu-policy/npu_policy_abi.h`
- Modify: `custom/hg5585f-ct/npu-policy/npu-policy-netlink.c`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py`

**Interfaces:**
- Consumes: comma CIDR arguments and `--src-list-file` / `--dst-list-file`.
- Produces: canonical `(start,end)` range attributes and range counts.

- [x] **Step 1: Add failing tests** for merge/adjacent collapse, `/8` split, IPv6 filtering, >4,096 rejection, and encoded range counts.
- [x] **Step 2: Run focused tests and confirm the new mode is absent.**
- [x] **Step 3: Implement dynamic CIDR collection, normalization, file parsing, bounded encoding, and `range-self-test`.**
- [x] **Step 4: Run netlink and full tests; require pass.**
- [x] **Step 5: Commit.**

### Task 3: Core 6 ABI v6 lookup and safe publication

**Files:**
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.c`
- Modify: `custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch`
- Modify: `custom/hg5585f-ct/patches/airoha/998-92-net-airoha-npu-tunnel-ctrl.patch`

**Interfaces:**
- Consumes: validated range descriptors, range pool, and state tables.
- Produces: exact source/destination membership inside Core 6 with per-packet seqlock validation.

- [x] **Step 1: Add failing patch/source contract tests** for ABI v6 size, state constants, and range publication.
- [x] **Step 2: Run focused tests and confirm failure.**
- [x] **Step 3: Implement kernel validation/state construction/publication and Core 6 lookup.**
- [x] **Step 4: Replay both kernel patches and compile the Airoha object plus RV32 firmware.**
- [x] **Step 5: Commit.**

### Task 4: Large-list shell compilation and nftables fallback

**Files:**
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py`
- Modify: `custom/hg5585f-ct/npu-policy/npu-policy-format.md`

**Interfaces:**
- Consumes: UCI manual `entry` values and validated imported file paths.
- Produces: normalized list files for netlink and complete nftables sets for fallback.

- [x] **Step 1: Add failing tests** for imported CN-like files, IPv6 skipping, malformed IPv4 rejection, >64 eligibility, file-backed netlink arguments, and nft fallback.
- [x] **Step 2: Run focused tests and confirm the 64-item gate fails them.**
- [x] **Step 3: Implement one-pass list validation/file handling and remove the 64-item gate.**
- [x] **Step 4: Run shell plus full tests; require pass.**
- [x] **Step 5: Commit.**

### Task 5: LuCI import, ACL, status, and package layout

**Files:**
- Modify: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/address_lists.js`
- Modify: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/mangle_rules.js`
- Modify: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/root/usr/share/rpcd/acl.d/luci-app-airoha-npu.json`
- Modify: `custom/hg5585f-ct/npu-policy/Makefile`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/libexec/rpcd/luci.npu_policy`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py`

**Interfaces:**
- Consumes: `/etc/npu-policy/lists` file uploads and netlink range counts.
- Produces: FileUpload in Address Lists, range-count status, and updated eligibility badges.

- [x] **Step 1: Add failing LuCI tests** for FileUpload root, ACL, list directory, and range-count RPC.
- [x] **Step 2: Run focused tests and confirm missing UI/ACL failures.**
- [x] **Step 3: Implement UI, RPM/ACL, status, and package directory changes.**
- [x] **Step 4: Run JavaScript syntax and LuCI tests; require pass.**
- [x] **Step 5: Commit.**

### Task 6: Full CN fixture validation and image build

**Files:**
- Modify: `custom/hg5585f-ct/NPU_POLICY_REVIEW.md`
- Modify: `docs/superpowers/specs/2026-12-11-npu-policy-ranges-v6-design.md`
- Output: `output/npu-policy-v6/`

**Interfaces:**
- Consumes: all prior changes and the current CN IPv4 snapshot.
- Produces: the 2,807-range compile report, RV32/kernel/rootfs evidence, and final artifacts.

- [x] **Step 1: Add a failing large-fixture test with the current CN snapshot or an equivalent stored fixture.**
- [x] **Step 2: Make it pass without network access during tests.**
- [x] **Step 3: Run complete local tests, patch replay, kernel build, RV32 build, and package/image rebuild.**
- [x] **Step 4: Verify manifest, rootfs contents, hashes, and the absence/presence of firmware signing keys.**
- [x] **Step 5: Update review/ledger, download artifacts, and commit.**

Final evidence: 38 tests pass; the CN fixture compiles to 2,807 ranges;
CCS successfully applies 998-92/998-93 to a fresh Linux 6.18.60 tree and
builds the packages and both images. The 7,040-byte RV32 firmware has only
`.text` and no undefined symbols. Artifacts are under `output/npu-policy-v6/`.
Firmware signing keys were absent during the build.
