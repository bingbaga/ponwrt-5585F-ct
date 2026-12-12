# PPe-First One-Way FOE Production Acceptance Evidence

Date: 2026-12-12  
Device: `fiberhome,hg5585f-ct` (`ponwrt`, `192.168.199.100`, AN7581 + MT7530 DSA)  
Status: **PASS (Production PPe-First Path Verified End-to-End on Live Hardware)**

## 1. Built & Flashed Production Artifacts

- Branch / Commit: `exp/npu-custom-fw @ 26145abce1671087ed2d4a01aff64b26b487f6fe`
- Compiler check: `ZERO_AIROHA_WARNINGS` in `drivers/net/ethernet/airoha/*`
- Manifest check: `ZERO_FORBIDDEN_OK`; `npu-policy - 1`, `luci-app-airoha-npu - 1.4.0-r1`, `kmod-nft-tproxy`, `supervisord`, `nano`, `kmod-vxlan`, `kmod-gre`, `kmod-ipip`, `maofan-*` present
- Kernel symbols verified in `vmlinux`:
  - `airoha_ppe_policy_candidate_xmit`
  - `airoha_ppe_policy_flow_add_mark`
  - `airoha_ppe_policy_flow_clear`
  - `airoha_ppe_policy_flow_flush`
  - `airoha_ppe_policy_mark_allowed`
- Sysupgrade `.itb` SHA-256: `47d189d0a8387b2ca8c8f7620ec2fd1db04345a10329d635e4638a834a41367b` (`sysupgrade -T`: `Signature check OK`)
- Pre-flash backup SHA-256: `78362379b5b73039304e6e19e02684e3ded0a18ff33f8de07deb52ada45affb2` (`output/backups/backup-pre-ppe-first.tar.gz`)
- Boot verification: clean boot (`sysupgrade -c -v`), config preserved (`npu_policy.settings.enabled=0`), `ZERO_KERNEL_ERRORS`, `ifc_enabled=0`, `rx17_dma=2`, `policy_marks=0` (default-off).

## 2. Test Topology & Safety Controls

- Traffic generator & independent wire sink: `pve` (`192.168.8.2`) `nic3`/`vmbr3` (`192.168.99.100`, MAC `e4:3a:6e:5c:a5:f0`) physically wired to `ponwrt lan4@eth0` (`gsw_port4`, `dsa_tag=0x10`, `dsa_port=4`, `etype=0x8010`, `ib2=0x0003e624`, `br-lan` `192.168.99.1`, MAC `f8:cd:c8:fa:f3:e2`).
- Physical link rate of `lan4`: **1 Gbps Full Duplex** (`mt7530` switch port 4). (2.5G `lan1` is management plane `192.168.199.100` and intentionally untouched.)
- Return path intentionally absent (pure asymmetric same-LAN side-router hairpin).
- Isolated test UCI file (`NPU_POLICY_CONFIG=/tmp/ppe-test-uci/npu_policy`) with 360s auto-cleanup watchdog; zero `devmem` writes; real `/etc/config/npu_policy` never mutated.

## 3. Control Plane & 4,137-CIDR CN List Verification (`engine=ppe`)

- Loaded real CN fixture (`cn-2026-12-11.txt`, 4,137 IPv4 CIDRs, IPv6 skipped) into named nft set `list_cn_list` (`flags interval; auto-merge;`) in **4 seconds** on ARM64 (`nftables v1.1.7`).
- Verified `chain raw` / `chain mangle` split:
  - `r1_cn_direct` (`action=direct`): emits `return` in both `raw` (NO `notrack`) and `mangle` -> CN direct traffic stays conntrack-tracked for normal bidirectional PPE flowtable offload.
  - `r2_udp_route` (`action=route`, `mark=0x100`, `table=100`, `gw=192.168.99.100`): `notrack return` in `raw`, `meta mark set 0x100 return` in `mangle`.
  - `r3_tcp_route` (`action=route`, `mark=0x101`, `table=101`, `gw=192.168.99.100`): `notrack return` in `raw`, `meta mark set 0x101 return` in `mangle`.
- Verified **zero CN bytes uploaded to Core 6** and **FE IFC disabled**:
  - `/sys/kernel/debug/airoha_npu_tunnel/status`: `policy=0`, `ifc_active=0`, `ifc_rules=0`
  - `/sys/kernel/debug/ppe/policy_marks`: `generation=5 marks=2 0x100 0x101`
  - `/sys/kernel/debug/ppe/policy_status`: `ifc_enabled=0`, `ife_enabled=0`, `policy_marks=2`, `rx17_dma=2`

## 4. Multi-Flow, Dual-Mark, Short-Flow & CN-Exclusion Acceptance

Sent from `pve nic3` across 10 distinct clients (`192.168.99.177..186`):
- 5 UDP non-CN flows (`mark=0x100`, 60 warmup + 2,000 bulk = 2,060 pkts/flow -> 10,300 total)
- 5 TCP non-CN flows (`mark=0x101`, 60 warmup + 1,000 bulk = 1,060 pkts/flow -> 5,300 total)
- 1 short UDP flow (2 pkts only -> must stay `pending`, not bind, then expire via GC)
- 10 CN direct packets (`dst=1.1.8.1`, inside `cn-2026-12-11.txt` -> must NOT route to side router)

Measured results:
- Independent wire sink: `MULTI10_FINAL: {'udp': 10302, 'tcp_segs': 5300, 'cn_side_router': 0} ttls: [63]`
  - UDP: **10,302 / 10,302** (100.00%, 0 drops, 0 duplicates, `TTL=63`)
  - TCP: **5,300 / 5,300** segments (100.00%, 0 drops, 0 duplicates, `TTL=63`)
  - CN direct leaked to side router: **0 / 10**
- `/sys/kernel/debug/ppe/policy_status` immediately after burst:
  - `policy_generation=5`, `policy_flushes=4` (**zero spurious flushes** under live Wi-Fi/LAN background ARP/FDB activity!)
  - `policy_candidates=11`, **`policy_bound=10`**, **`policy_pending=1`**
  - `policy_commit_errors=0`, `policy_collisions=0`, `policy_fallback=0`
  - `ifc_enabled=0`, `rx17_dma=2`
- `/sys/kernel/debug/ppe/entries`: all 10 flows present as `BND IPv4 5T`, identical `orig==new` 5-tuples, `eth=f8:cd:c8:fa:f3:e2->e4:3a:6e:5c:a5:f0`, `etype=8010`, `ib2=0003e624`.

## 5. Sustained Hardware Throughput & ARM64 CPU Benchmark (1G Physical `lan4`)

Measured on bound one-way PPE1 FOE (`00e80`, `192.168.99.177:41000 -> 203.0.113.10:443/udp`, 3-second sustained `sendmmsg` bursts from `pve nic3`, zero return path):

| Wire Frame Size | Sent (3s) | Achieved Rate (PPS) | Wire Throughput | `ponwrt lan4` HW RX/TX Delta & Drops | `ponwrt` Total ARM64 CPU% (4-core) | `rx17_dma` |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| **1500 B** | 246,248 | 82,060 pps | **997.9 Mbps** (984.7 Mbps L2, 99.8% 1G line rate) | RX +246,248 / TX +246,248 (**0 drops**) | **0.31%** | 2 (unchanged) |
| **512 B** | 336,296 | 112,075 pps | **477.0 Mbps** (generator-capped) | RX +336,296 / TX +336,296 (**0 drops**) | **0.56%** | 2 (unchanged) |
| **64 B** | 538,856 | **179,577 pps** | 120.7 Mbps (generator-capped) | RX +538,856 / TX +538,856 (**0 drops**) | **0.88%** | 2 (unchanged) |

Notes:
- At 64B (`179.6 kpps`), `ponwrt lan4` switch MIB confirmed 100.000% hardware forwarding (`RX +538,856`, `TX +538,856`, `errors=0`, `dropped=0`) at `<1%` total ARM64 CPU; `pve`'s host NIC RX ring saw `397,864` due to simultaneous single-interface TX/RX saturation on the generator host.
- Physical `lan4` is 1 Gbps; 2.5G throughput is not claimed until physically measured on `lan1` (direct `GDM4` non-DSA path is supported in `999-02`).

## 6. Lifecycle, Aging, Event Invalidation & Clean Restore

- **Short-flow pending GC**: 2-packet pending candidate expired after 10s GC -> `policy_pending: 1 -> 0`, `policy_stale: 0 -> 1`.
- **Hardware aging & GC reclamation**: 9 idle bound flows aged out in PPE1 hardware and were reclaimed without touching hardware slots -> `policy_bound: 10 -> 1`, `policy_removed: 0 -> 9`, active benchmark flow `00e80` remained uninterrupted.
- **Same-MAC ARP refresh (`NETEVENT_NEIGH_UPDATE`)**: `ip neigh replace 192.168.99.100 lladdr e4:3a:6e:5c:a5:f0 nud reachable dev br-lan` -> `policy_generation=5`, `policy_bound=1`, `policy_flushes=4` (**zero false flushes**).
- **Gateway MAC change (`NETEVENT_NEIGH_UPDATE`)**: `ip neigh replace 192.168.99.100 lladdr 02:aa:bb:cc:dd:ee nud reachable dev br-lan` (immediately restored after 1s) -> `policy_generation: 5 -> 7`, `policy_bound: 1 -> 0`, `policy_removed: 9 -> 10`, `policy_flushes: 4 -> 5`, `FLUSHED_NO_TEST_ENTRY` (**immediate deterministic hardware invalidation**).
- **Reload (`npu-policyctl apply`)**: `generation=8 marks=2 0x100 0x101`, `policy_flushes=6`, `ifc_enabled=0`, `rx17_dma=2`.
- **Stop / Clear / Clean Restore**: `generation=9 marks=0`, `policy_bound=0`, `policy_pending=0`, `ifc_enabled=0`, `rx17_dma=2`, `NO_NFT_TABLE_OK`, `NO_IP_RULES_OK`, `npu_policy.settings.enabled=0`, RPCD `getStatus` valid JSON, `ZERO_KERNEL_ERRORS`.
