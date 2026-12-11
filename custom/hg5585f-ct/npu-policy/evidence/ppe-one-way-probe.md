# PPe One-Way FOE Hardware Probe

Date: 2026-12-12

Verdict: **FAIL — candidate registration and binding work, but the bound
one-way IPv4 HNAPT FOE does not forward packets.**

## Hardware-tested image

- Board: FiberHome HG5585F-CT, AN7581
- Kernel: 6.18.60
- Sysupgrade SHA-256: `03d977943d93839c4ddbb88252d46b095480d229f179402d69d048ff6ddf9a1c`
- `FE_IFC_CFG`: `0x00FFBB1E` before, during, and after the probe (`FE_IFC_EN=0`)
- RX17 DMA index: `2` before, during, and after the probe
- PPe hardware initialization: `ppe_initialized: 1`

## Final probe image

After the hardware run, the probe userland was rebuilt into the final image so
that the tested kernel code and the packaged probe scripts are available in the
same artifact. This rebuild changes only the corrected userland payload; the
FAIL evidence above remains authoritative for the PPe hardware gate.

- Final sysupgrade SHA-256: `232dc9b6d9f39aee7517d3535b88f1650e5bc831bffe5534cfbd80db5d5d9235`
- Final recovery SHA-256: `32eab45fe75423667351a292a8f3e9c7bb1e747153c49fe8f70d99c8249dbee5`
- Final `npu-policy.apk` SHA-256: `2d9d6d17abffd8b5a363fddcf1d00d3adb9e2868ddddcb978910a1349f377d40`
- Kernel probe patch SHA-256: `98a4b25f7b24626a92ece3d3a444d47d5f7f402a34745032151d80304cdac9f9`
- Package build and final target install both exited `0`.
- The installed rootfs probe script and `npu-policyctl` match the packaged
  sources byte-for-byte and contain `NPU_PPE_POLL_INTERVAL`, truncating debugfs
  control writes, and the `probe ppe-one-way` dispatch.

## Test flow

- Test client: `192.168.99.180`
- Policy gateway: `192.168.99.254` on `br-lan`
- Forward tuple: `192.168.99.180:52555 -> 203.0.113.10:443` UDP
- Exact policy mark: `0x100`
- The flow was `notrack`ed before conntrack, marked in the mangle hook, and
  routed through table 100 to the LAN-side test gateway.
- An independent client-side AF_PACKET sink counted frames transmitted by the
  router. The sink was paced to avoid burst-loss artifacts and reported exact
  counts before the FOE was armed.

## Counters

After the first 128 packets:

```text
armed=1 register=1 mark=256 candidates=1 bound=1 tuple_matches=1 collisions=1
tuple_mismatch=0 check_calls=5 hash_invalid=0 insert_calls=2 commit_error=0
ifc_enabled=0 rx17_dma=2 foe_packets=0
```

After a second batch of 128 packets:

```text
armed=1 register=1 mark=256 candidates=1 bound=1 tuple_matches=1 collisions=1
tuple_mismatch=0 check_calls=11 hash_invalid=0 insert_calls=2 commit_error=0
ifc_enabled=0 rx17_dma=2 foe_packets=0
```

The independent sink observed only 3 of 256 packets after the candidate was
armed. Before arming, the same paced path delivered every packet.

## Bound entry

```text
019c0 BND IPv4 5T
  orig=192.168.99.180:52555->203.0.113.10:443
  new=192.168.99.180:52555->203.0.113.10:443
  eth=f8:cd:c8:fa:f3:e2->bc:24:11:3e:7e:40
  etype=0800 data=007f0800 vlan=0,0 ib1=61000027 ib2=0003e620
  packets=0 bytes=0
```

The software arbitration reported exactly one candidate and one bound entry.
The original and new tuples are identical and the MAC metadata matches the
frames observed on the wire. The hardware entry nevertheless does not count or
forward the mature packets.

## Clear behavior

Writing `clear` removed the tuple from `/sys/kernel/debug/ppe/entries`, left
`FE_IFC_CFG=0x00FFBB1E`, and preserved `rx17_dma=2`.

## Gate decision

The result does not satisfy the production gate. Tasks 2-6 must not start.
The next design decision must address the hardware action/egress encoding for
an identical original/new IPv4 HNAPT entry; another software cache or Core 6
change does not address this failure.
