# AN7581 Two-Core NPU Traffic Behavior Auditor

This port runs the traffic auditor only on NPU Core 4 and Core 5. Core 4
performs the FOE anomaly scan and owns the merged OAF classification,
watchlist matching and risk scoring work. Core 5 exclusively polls QDMA RX16,
parses L7 traffic and clears PPE DPI copies. Core 6 is reserved for the existing
TUN3 tunnel offload firmware and is never loaded, started or stopped here.

## Architecture

- **Kernel RX16 reservation (`999-03`)**: reserves QDMA0 RX16 (256
  descriptors) and QDMA1 RX16 (128 descriptors) from NPU DRAM offset
  `0x620000`. The region is capped at `0xd0000` bytes, which covers
  `0x84620000..0x846effff` and leaves a 64 KiB guard gap before Core 6
  `tunnel_payload` at `0x84700000`.
- **PPE DPI marking (`999-04`)**: exposes
  `/sys/kernel/debug/ppe/audit_dpi_mode` (`0=off`, `1=L7 ports`, `2=all L4`),
  sets `AIROHA_FOE_DPI` on newly committed FOE entries, and routes CRSN `0x1b`
  PCE copies to RX16. A bounded Peterson lock serializes ARM64 PPE SRAM MMIO
  with NPU access while the auditor is active.
- **Core 5 (`run_core5`)**: polls both exclusive RX16 rings, handles
  scatter-gather fragments, parses Ethernet/MTK DSA/VLAN/PPPoE plus IPv4/IPv6,
  TCP/UDP, TLS SNI, HTTP Host, DNS QNAME and QUIC v1/v2 Initial SNI, publishes
  L7 events, and clears the associated DPI bit after extraction or the sample
  limit.
- **Core 4 (`run_core4`)**: scans 256 FOE entries per batch, tracks active
  clients and anomaly windows, and after every batch calls `c6_step()` to run
  the former Core 6 engine. That helper classifies up to 16 L7 events per call
  with external OAF data, matches up to 64 watchlist rules, consumes anomaly
  alerts, publishes rule-hit records, maintains risk scores, and performs the
  1000 ms decay.
- **Core 6**: `_start()` returns `0xdead0006` if hart 6 is invoked. The CLI
  only writes `run 5...` then `run 4...`, and only writes `stop 5` and
  `stop 4`. Core 6 TUN3 ownership is unchanged.

## ABI Compatibility

The shared-memory region remains ABI v3 (`0x44520000` uncached alias,
`0x84520000` physical). The header, ring metadata, alert/L7 rings, Core 6
status block, rule table, rule-hit ring, risk table, event-class table and OAF
telemetry retain their upstream layouts and offsets. Core 4 now populates the
Core 6 compatibility fields:

- `core6_state`, `core6_heartbeat`, `core6_loops`, `core6_error`
- `l7_cursor`, `alert_cursor`, `last_decay_ms`, `rule_hits_total`
- `rules_gen`, `rules_active` and per-rule match counters
- risk score/counters and OAF classification/telemetry regions

Clients, LuCI and other ABI v3 consumers continue to read the same fields.
`status --json` also reports `engine_mode: "dual-core-4-5"` as an additive
field.

The linker script places the image at `0x84420000` and asserts that
`.rodata`, `.data`, `.bss` and their small-data variants are zero. All mutable
state remains on the per-core stack or in uncached SHM.

## Build and Test

The build prefers Clang with `--target=riscv32`, `rv32imc_zicsr_zifencei`,
`ilp32`, `ld.lld`, `llvm-objcopy` and `llvm-objdump`. It falls back to an
available `riscv64-*-gcc` or `riscv32-*-gcc` cross compiler. The section check
inspects the linked ELF independently of the linker assertions and then builds
and runs the host parser/risk selftest.

```sh
TMPDIR=/data/tmp bash custom/hg5585f-ct/npu-fw/audit/npu_audit_build.sh \
  /data/tmp/npu-audit-build

TMPDIR=/data/tmp cc -std=c11 -O2 -Wall -Wextra -Werror \
  custom/hg5585f-ct/npu-fw/audit/audit_selftest.c \
  -o /data/tmp/audit_selftest
/data/tmp/audit_selftest
```

The native tests cover TLS, HTTP, DNS, QUIC, malformed/truncated packets,
SHA-256/AES/GCM primitives, watchlist matching, risk saturation/decay and OAF
wildcards. `apply-customizations.sh` runs the same build during a CCS build and
installs the resulting binary at `/lib/firmware/airoha/npu_audit.bin`.

## Live Interface

The packaged native CLI controls only Core 4 and Core 5. The LuCI service runs
`airoha-npu-audit start`; stop likewise touches only those two harts.

```sh
/usr/sbin/airoha-npu-audit start --dpi-mode 1
/usr/sbin/airoha-npu-audit status --json
/usr/sbin/airoha-npu-audit snapshot --json --limit 200
/usr/sbin/airoha-npu-audit stop
```

The upstream three-core throughput and start/stop measurements are historical
evidence for the parser and DPI path only. They do not authorize a Core 6 audit
start on this branch; every live hardware test remains subject to
`LIVE_DEVICE_SAFETY.md` and require an independently tested rollback path.
