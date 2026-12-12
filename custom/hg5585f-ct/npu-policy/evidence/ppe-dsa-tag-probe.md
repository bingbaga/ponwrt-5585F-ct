# PPe DSA Tag Probe

Date: 2026-12-12

Status: **LIVE HARDWARE GATE PASS** (2026-12-12 on `fiberhome,hg5585f-ct`, `ponwrt` `192.168.199.100`)

## Root cause

The earlier PPe candidate passed `eth0`, the DSA conduit, to
`airoha_ppe_foe_entry_prepare()`. That function obtains DSA output metadata by
resolving a user netdev such as `lan4`; resolving `eth0` fails. The resulting
FOE entry therefore had `etype=0x0800` and lacked the DSA destination-port bit.

## Single-variable implementation

- The MTK tag parser accepts exactly one destination-port bit in the tag's low
  six bits and rejects zero, multi-port, and out-of-range masks.
- The Ethernet xmit hook now passes the tag returned by
  `airoha_get_dsa_tag()` into the probe.
- The probe resolves the selected DSA port through the conduit's DSA tree and
  passes the real user netdev, rather than the conduit, to
  `airoha_ppe_foe_entry_prepare()`.
- `policy_probe` now reports `dsa_tag`, `dsa_port`, and `dsa_egress`.
- The probe remains default-disarmed. Unsupported or ambiguous DSA metadata
  leaves the packet on the Linux slow path.

## Host verification

The production parser header was compiled by a host C test with literal tag
vectors:

```text
0x0008 -> destination port 3 -> lan4
0x0108 -> destination port 3 -> lan4
0x0000 -> rejected
0x000c -> rejected (multi-port)
0x0040 -> rejected (outside the six-bit port mask)
```

The complete host suite passed:

```text
Ran 95 tests in 4.673s
OK
```

`git diff --check`, the apply script syntax check, and a full Linux 6.18.60
rebuild from a cleaned kernel source directory also passed. The staged header
was present in the compiled source with SHA-256
`e83ffb2fdb169dd95e63b37d7f47bd5a8dc4440c46bb94564eb9698c9d2ba719`.

## Built artifacts

- Sysupgrade SHA-256:
  `086ed7dfd24bf4e0ae4b0ab243dde9ef18dc7044225ec0f7beb53be8aee46a47`
- Recovery SHA-256:
  `2bf6ca710eaf7f882cacf54b884028e89bbfc4c536673464046389e60cb44ff8`
- Kernel patch SHA-256:
  `6fd3d41e56b64d6b3e9eaed6764c6412c2f40de4fea36763bfb2a8c2ab3cff89`
- Local artifacts: `output/dsa-tag-probe/`

## Live read-only check

The restored router currently runs revision `r43460-ae39e00a9c` and still has
the old three-argument probe. The route
`192.168.99.1 -> 192.168.99.254` uses `br-lan`, whose only active switch user
port is `lan4@eth0`. A bounded tracefs kprobe was mounted, used, and removed
automatically. It confirmed the management plane remained reachable, but could
not expose the new fourth argument because the running kernel predates this
change; no live tag value is claimed from that check.

## Live Hardware Gate Verification (PASS — 2026-12-12)

After pre-flash safety review, config backup (`output/backups/backup-pre-dsa-tag.tar.gz`, SHA-256 `f885045e231f0aadc8c1c30109343c1ead2c2a53528c928ea1076ea8b3d49f5e`), SHA-256 verification, and `sysupgrade -T` (`Signature check OK`), the `dsa-tag-probe` image (`086ed7dfd24bf4e0ae4b0ab243dde9ef18dc7044225ec0f7beb53be8aee46a47`) was flashed via `sysupgrade -c -v`. Boot succeeded cleanly with zero kernel errors, config preserved, `FE_IFC_CFG=0x00000000`, `ifc_enabled=0`, and `rx17_dma=2`.

### Live DSA Port Topology Correction

Sysfs inspection on `ponwrt` (`lan2..lan4`) confirmed:
- `lan2`: `gsw_port2` (`dsa_port=2`, `dsa_tag=0x04`)
- `lan3`: `gsw_port3` (`dsa_port=3`, `dsa_tag=0x08`)
- `lan4`: `gsw_port4` (`dsa_port=4`, `dsa_tag=0x10`, `etype=0x8010`, `ib2=0x0003e624`)

`airoha_policy_dsa_tag_parse()` uses `__builtin_ctz(mask)` dynamically, so it resolved `lan4` as `dsa_tag=0x10 dsa_port=4 dsa_egress=lan4` accurately on live hardware.

### Independent Wire Test Topology

- Traffic generator & independent sink: `pve` (`192.168.8.2`) `nic3`/`vmbr3` (`192.168.99.100`, MAC `e4:3a:6e:5c:a5:f0`), physically connected to `ponwrt lan4` (`br-lan` `192.168.99.1`, MAC `f8:cd:c8:fa:f3:e2`).
- Return path intentionally **absent** (pure asymmetric same-LAN side-router hairpin: client sends `SMAC=e4:3a:6e:5c:a5:f0 -> DMAC=f8:cd:c8:fa:f3:e2`, `src=192.168.99.180 -> dst=203.0.113.10:443`, `TTL=64`; sink verifies `PACKET_HOST` frames with `SMAC=f8:cd:c8:fa:f3:e2 -> DMAC=e4:3a:6e:5c:a5:f0`, `TTL=63`, valid IPv4 checksum).
- Management plane (`lan1`, `192.168.199.100`) untouched; zero `devmem` writes; automatic cleanup watchdog active.

### Phase 1 — Disarmed Baseline (Linux Slow Path)
- Sent 5 UDP frames (`192.168.99.180:52555 -> 203.0.113.10:443`), received `5/5` forwarded frames on `nic3` (`TTL=63`).

### Phase 2A — Armed UDP Asymmetric Hairpin (10,000-Packet Wire Proof)
- Armed `echo "arm 100" > /sys/kernel/debug/ppe/policy_probe` (`mark=0x100`).
- Settle burst (16 frames): `sent=16 rx=16 unique=16 ttls=[63]`.
- Hardware FOE entry bound on packet #2:
  ```text
  019c0 BND IPv4 5T orig=192.168.99.180:52555->203.0.113.10:443 new=192.168.99.180:52555->203.0.113.10:443 eth=f8:cd:c8:fa:f3:e2->e4:3a:6e:5c:a5:f0 etype=8010 data=007f0000 vlan=0,0 ib1=61000130 ib2=0003e624
  policy_probe: armed=1 register=1 mark=256 candidates=1 bound=1 tuple_matches=1 collisions=0 tuple_mismatch=0 failure_stage=0 dsa_tag=0x10 dsa_port=4 dsa_egress=lan4 ifc_enabled=0 rx17_dma=2
  ```
- Measurement burst (10,000 unique UDP frames):
  - Wire sink: `BULK sent=10000 rx=10000 unique=10000 dups=0 bad_ip_csum=0 ttls=[63] elapsed=0.604s`
  - Router `nft mangle_prerouting` counter: **before = `2` pkts (`184` B), after = `2` pkts (`184` B), delta = `0`** (10,000/10,000 packets stayed 100% in PPE1 silicon, zero ARM64 CPU hits).
  - FOE `ib1` timestamp refreshed (`0x61000130 -> 0x61000149`).
  - `ifc_enabled=0`, `rx17_dma=2` (zero NPU Core 6 movement).

### Phase 2B — Armed TCP Asymmetric Hairpin + FIN CPU Kick
- Flow `192.168.99.180:52556 -> 203.0.113.10:443/tcp`:
  - Bound FOE `01a40 BND IPv4 5T ... etype=8010 ib1=210001c4 ib2=0003e624`.
  - Sent `2,016` TCP data frames + `1` `FIN+ACK` frame:
    - Wire sink (accounting for `nic3` GRO coalescing): `TCP3 sent=2017 gro_pkts=955 pre_fin_segs=2016 total_segs=2017 unique=2017 fin_seen=1 ttls=[63]`.
    - Router `nft mangle_prerouting` counter: **`3` pkts (`300` B)** (`2` initial bind packets + `1` `FIN+ACK` automatically kicked to CPU by PPE1; **0** of `2,014` established TCP data packets touched ARM64 CPU).

### Cleanup & Gate Decision
- `echo clear > /sys/kernel/debug/ppe/policy_probe` removed the bound FOE entry immediately (`CLEAN_NO_TEST_ENTRY`), `armed=0`, `ifc_enabled=0`, `rx17_dma=2`.
- **Hardware Gate Decision: PASS** — Tasks 2–6 of the PPe-First One-Way FOE plan are unblocked.
