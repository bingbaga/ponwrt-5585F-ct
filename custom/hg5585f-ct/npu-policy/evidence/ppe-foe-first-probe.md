# PPe FOE versus IFC probe

Date: 2026-12-11 (Asia/Shanghai)

Result: **FAIL — IFC precedes the established PPe FOE for LAN-to-WAN packets.**

The test avoided a global policy change by using an exact `/32` capture for one
already-established TCP flow. This has the same IFC path as `0.0.0.0/0` for
that destination.

## Flow and baseline

- Client: `192.168.99.179` behind `192.168.99.1`.
- Destination: `141.95.207.211:443/tcp` (`proof.ovh.net`).
- Before policy: conntrack was `[HW_OFFLOAD]`; PPe returned data without CPU
  forwarding.
- RX17 DMA index before enabling IFC: `0x2`.

## IFC active

The temporary capture was `141.95.207.211/32` with a direct action:

```text
initial RX17 DMA index: 0x2
after enabling IFC:     0xA
Core 6 rx_pkts=8, cdm_fallback=8
```

While the download continued, RX17 and Core counters advanced every sample:

| Sample | RX17 DMA | Core rx/fallback | Client download bytes |
| --- | ---: | ---: | ---: |
| 1 | `0x52` | 80 / 80 | 24,604,680 |
| 2 | `0x5A` | 88 / 88 | 26,669,064 |
| 3 | `0x62` | 96 / 96 | 28,848,136 |
| 4 | `0x69` | 103 / 103 | 30,912,520 |
| 5 | `0x71` | 111 / 111 | 32,976,904 |

The established conntrack entry's LAN-side packet count increased in lockstep
with RX17. Return data continued to move through PPe while the client downloaded
at the configured rate. The packet direction that is not stopped at the PPe
FOE is therefore still captured by IFC and sent through Core 6 to CDM1.

Prediction made by the probe contract:

```text
PASS only when PPe increases and RX17 does not move
FAIL as soon as an established-flow packet moves RX17
```

The probe failed immediately and was not continued to the full 10,000-packet
acceptance count because every sampled packet already violated the gate.

## Restore control

After restoring the original UCI file and reloading policy:

- config and backup SHA256 matched
  `6e657529065a4c4fdcad9816767eff38a51971cb3a50a27f7bde65fa16e634df`;
- `enabled=0`, capture `192.168.0.0/16`;
- IFC inactive and Core 6 stopped;
- nftables `inet npu_policy` absent;
- RX17 DMA remained `0xA0` for five consecutive samples while the same
  conntrack entry advanced from 192 to 255 LAN-side packets.

## Capability decision

`PPE_FOE_FIRST_VERIFIED` remains `0`. A broad capture still uses
`IFC -> RX17 -> Core`. `PPE_DIRECT` can avoid the Linux CPU but cannot claim
that mature traffic avoids NPU. A source/ingress or narrower destination
capture scope is required for majority-traffic isolation.
