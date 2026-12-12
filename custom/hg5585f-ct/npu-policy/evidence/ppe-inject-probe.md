# PPe TX31 injection probe

Date: 2026-12-11

Status: **PENDING — probe gate and ABI v8 path implemented; live firmware probe
requires booting the newly built image.**

The current flashed ABI v7 firmware unconditionally sends action zero through
CDM1. The next image adds:

- ABI v8 direct modes and capability bits;
- debugfs `/sys/kernel/debug/airoha_npu_tunnel/ppe_probe`;
- an explicit `arm <ppe-id>` gate;
- action-zero TX metadata publication only while armed;
- `direct` -> AUTO_PPE with Linux fallback, `linux` -> explicit CDM1;
- rejection of PPe handoff on a default-CPU tuple mismatch.

## Candidate tuple

The live AN7581 driver and register probe currently identify:

```text
ppe_id=0
handoff_fport=4       FE_PSE_PORT_PPE1
tx_msg0=0x00000000
tx_msg1=0x047f0000
default_cpu_port=5    CDM2
default_cpu_nbq=unobserved
ingress_metadata=unobserved
```

These values are candidates until the armed probe checks both an established
FOE hit and an unknown-flow miss. `PPE_INJECT_VERIFIED` remains `0` in the
build.

## Required live checks before enabling the capability

1. Establish a direct flow while the probe is disarmed and confirm normal PPe
   FOE behavior.
2. Arm PPE1 and send established-flow packets through the capture.
3. Require every submitted packet to leave `linux_direct_fallback` unchanged,
   produce no CPU-port duplicate, and preserve TCP/UDP delivery.
4. Send an unknown flow and confirm exactly one delivery through CDM2/Linux,
   with no RX17/TX31 loop.
5. Verify packet bytes, NAT, TTL, and checksum remain unchanged.
6. Repeat for 10,000 packets and only then set
   `AIROHA_NPU_PPE_INJECT_VERIFIED=1`.

Disarm (`echo clear > .../ppe_probe`) and reload policy after every test. The
gate must never remain armed on a production boot.
