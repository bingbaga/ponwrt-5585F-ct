# NPU Policy LuCI and Fixed Address-List Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Build a LuCI-managed RouterOS-style mangle page set whose IPv4 address lists are compiled into a fixed Core 6 table, with ordered nftables fallback and optional policy-route acceleration.

**Architecture:** LuCI edits one `npu_policy` UCI configuration containing address lists, policy routes, and ordered rules. `npu-policyctl` compiles the complete first-match policy to nftables and ip rule/routes, then publishes only a provably equivalent policy-route rule and its flattened prefix lists to the existing generic-netlink kernel control plane. Core 6 scans fixed prefix arrays in shared memory without ARM64, nft, or userspace involvement.

**Tech Stack:** LuCI JavaScript forms, UCI, POSIX shell, nftables, iproute2, Linux generic netlink, Linux 6.18 Airoha driver, RV32IMC Core 6 firmware, Python unittest, C host tests, OpenWrt buildroot.

**Spec:** `docs/superpowers/specs/2026-12-11-npu-policy-luci-design.md`

## Global Constraints

- IPv4 only; maximum 64 CIDRs per source/destination list for NPU eligibility.
- The first enabled rule is the only NPU candidate in this release.
- Direct means no mark and Linux main-table routing; direct rules are never NPU-accelerated.
- NPU hit must perform policy-route transmission; all non-hits and unsupported syntax stay in nftables.
- Preserve `notrack` before conntrack and keep the full nftables policy active after a successful NPU install.
- Do not touch RX16, vendor Wi-Fi cores, PON, or IFC rule 40.
- Rule 50 is reserved for policy; tunnel rules remain 51..79.
- User-facing validation must reject CIDR, interface, route reference, mark, and table errors before modifying live networking.
- The target is currently unreachable; only build and host-side verification can be completed in this iteration.

## Review Focus

- `not in` must reject an address that falls inside any list member while accepting an outside address.
- A rule with an earlier direct action must prevent a later policy-route rule from using NPU.
- A missing optional device must still generate a correct route; two configured devices must not leak rules.
- Duplicate marks/table ids must not overwrite another policy route.
- A broader NPU capture prefix must never produce a successful fast-path action for a packet outside the exact address list.
- Malformed input must retain the previous complete policy or leave the nftables fallback active.

---

### Task 1: UCI model and shell compiler

**Files:**
- Modify: `custom/hg5585f-ct/npu-policy/files/etc/config/npu_policy`
- Modify: `custom/hg5585f-ct/npu-policy/files/usr/sbin/npu-policyctl`
- Modify: `custom/hg5585f-ct/npu-policy/files/etc/init.d/npu-policy`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_cli_contract.py`
- Modify: `custom/hg5585f-ct/npu-policy/npu-policy-format.md`

**Interfaces:**
- Consumes: section types `settings`, `address_list`, `policy_route`, and `rule` from `/etc/config/npu_policy`.
- Produces: `npu-policyctl apply` generates `/var/run/npu-policy/npu_policy.nft`, applies route objects, and invokes `npu-policy-netlink` with flattened prefix options for at most one candidate rule.

- [x] **Step 1: Add failing shell-contract tests** for first-match `direct`, first-match route mark, `in`/`not in` set syntax, duplicate mark rejection, duplicate table rejection, optional `dev`, and ineligible later NPU rule.
- [x] **Step 2: Run the focused CLI tests and observe the current one-rule parser fail.**
- [x] **Step 3: Implement section enumeration, validation, deterministic nft generation, route state cleanup, and conservative NPU candidate selection.**
- [x] **Step 4: Run `python3 -m unittest discover -v custom/hg5585f-ct/npu-policy/tests` and require all tests green.**
- [x] **Step 5: Commit the UCI compiler and tests.**

### Task 2: Fixed address-list Core 6 matching

**Files:**
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_abi.h`
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_policy.h`
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.c`
- Modify: `custom/hg5585f-ct/npu-fw/tunnel/tests/test_core6_policy.c` (path under `custom/hg5585f-ct/npu-policy/tests/test_core6_policy.c`)

**Interfaces:**
- Produces: ABI v5 with `TUN3_MAX_POLICY_PREFIXES=64`, `struct tun3_policy_prefix`, per-rule prefix counts, and SHM arrays for one source/destination list.
- Produces: `tun3_policy_matches(rule, src_prefixes, dst_prefixes, src_ip, dst_ip, proto, dport, ingress_port)`.

- [x] **Step 1: Add failing C tests** for one-prefix membership, multi-prefix membership, `not in`, first/last address in a prefix, empty list, and the 64-prefix bound.
- [x] **Step 2: Run the core matcher test and observe the current API fail to compile.**
- [x] **Step 3: Implement prefix-array matching and copy the arrays during the seqlock reload.**
- [x] **Step 4: Rebuild the RV32 image and require `.text` only plus zero undefined symbols.**
- [x] **Step 5: Run the complete public test suite and commit the ABI/firmware change.**

### Task 3: Generic-netlink list upload

**Files:**
- Modify: `custom/hg5585f-ct/npu-policy/npu_policy_abi.h`
- Modify: `custom/hg5585f-ct/npu-policy/npu-policy-netlink.c`
- Modify: `custom/hg5585f-ct/patches/airoha/998-93-net-airoha-npu-policy-netlink.patch`
- Modify: `custom/hg5585f-ct/npu-policy/tests/test_netlink_cli.py`

**Interfaces:**
- Consumes: comma-separated IPv4 CIDRs for `--src-prefixes`, `--dst-prefixes`, inversion flags, and `--capture-cidr`.
- Produces: bounded binary `NLA_BINARY` arrays of host-order network/mask pairs and a validated capture prefix.

- [x] **Step 1: Add failing CLI parser tests** for 64 prefixes, 65-prefix rejection, malformed CIDR rejection, inversion flags, and capture parsing.
- [x] **Step 2: Run the netlink CLI test and observe missing-option failure.**
- [x] **Step 3: Implement bounded encoding and kernel-side strict validation.**
- [x] **Step 4: Compile the host netlink client and run all policy tests.**
- [x] **Step 5: Commit the list-upload protocol.**

### Task 4: LuCI menu and pages

**Files:**
- Create: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/root/usr/share/luci/menu.d/luci-app-airoha-npu.json`
- Create: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/root/usr/share/rpcd/acl.d/luci-app-airoha-npu.json`
- Create: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/address_lists.js`
- Create: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/mangle_rules.js`
- Create: `custom/hg5585f-ct/luci-app-airoha-npu-overlay/htdocs/luci-static/resources/view/airoha_npu/policy_routes.js`
- Create: `custom/hg5585f-ct/npu-policy/files/usr/libexec/rpcd/luci.npu_policy`
- Modify: `custom/hg5585f-ct/npu-policy/Makefile`
- Modify: `custom/hg5585f-ct/apply-customizations.sh`

**Interfaces:**
- Consumes: UCI sections from Task 1.
- Produces: LuCI views `airoha_npu/address_lists`, `airoha_npu/mangle_rules`, and `airoha_npu/policy_routes`; RPC method `luci.npu_policy.getStatus`.

- [x] **Step 1: Add a failing overlay/package contract test** that requires the three menu paths, ACL methods, executable RPC backend, and `sortable=true` rule section.
- [x] **Step 2: Run the overlay contract test and observe missing files fail.**
- [x] **Step 3: Implement the three forms, menu, ACL, status RPC, and overlay injection.**
- [x] **Step 4: Run `node --check` on each view/RPC-related JavaScript and the package contract tests.**
- [x] **Step 5: Commit the LuCI integration.**

### Task 5: Build and end-to-end validation

**Files:**
- Modify: `custom/hg5585f-ct/NPU_POLICY_REVIEW.md`
- Create: `custom/hg5585f-ct/npu-policy/tests/test_luci_policy.py`

**Interfaces:**
- Consumes: all earlier tasks.
- Produces: a LuCI/NPU policy sysupgrade artifact and a result report that separates build evidence from unavailable live evidence.

- [x] **Step 1: Add a failing integration test** that checks config -> nft text -> netlink candidate behavior using fake `uci`, `nft`, `ip`, and netlink executables.
- [x] **Step 2: Fix integration mismatches until the complete public suite passes.**
- [x] **Step 3: Build through CCS and verify the manifest contains `npu-policy` and the LuCI app.**
- [x] **Step 4: Check RV32 sections/undefined symbols, sysupgrade signature/hash, and JavaScript syntax.**
- [x] **Step 5: Record the build result and remaining live-test block in the review document.**
