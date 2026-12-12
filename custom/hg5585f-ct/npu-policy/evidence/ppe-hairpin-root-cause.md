# PPe Hairpin FOE Root-Cause Matrix

Date: 2026-12-12

Status: investigation incomplete. The probe correctly remains a **FAIL** gate.

## Question

After `policy_probe` reported a bound IPv4 5T entry, determine whether the
failure was caused by tuple selection, the PPe entry type, the static/TTL flags,
or the egress action for a side-router on the same bridge as the client.

## Repro and instrumentation

- Test client: `192.168.99.180`
- Same-interface gateway: `192.168.99.254` on `br-lan`
- Forward tuple: `192.168.99.180:52555 -> 203.0.113.10:443` UDP
- Mark: `0x100`
- The normal same-interface route delivered every test packet before arming.
- A kprobe on `airoha_ppe_policy_probe_xmit` reported the egress as `eth0`,
  the internal GDM1/switch conduit.
- A kprobe on `airoha_dev_xmit` distinguished CPU transmission from PPe hits.
- `devmem` was used on the selected PPE1 SRAM entry and, during an unsafe later
  experiment, on the wrong FE global register described below.

The armed HNAPT entry was:

```text
019c0 BND IPv4 5T
  orig=192.168.99.180:52555->203.0.113.10:443
  new=192.168.99.180:52555->203.0.113.10:443
  eth=f8:cd:c8:fa:f3:e2->7e:d1:6d:cc:e4:79
  etype=0800 data=007f0800 vlan=0,0 ib1=61002984 ib2=0003e620
```

During a 100-packet post-bind batch, the sink received 1 packet while the CPU
`airoha_dev_xmit` kprobe recorded no target transmissions. The PPe hardware
therefore claimed the packets through the bound entry and discarded them; this
is not a tuple miss that returned to Linux.

## One-variable matrix

| Change from bound HNAPT entry | Packets delivered | Result |
| --- | ---: | --- |
| Unmodified bound HNAPT | 2/16 and 1/100 | Hardware claimed the flow, then dropped it |
| Clear `AIROHA_FOE_IB1_BIND_TTL` | 0/32 | No improvement |
| Set `AIROHA_FOE_IB1_BIND_STATIC` | 0/32 | No improvement |
| Convert to `PPE_PKT_TYPE_IPV4_ROUTE` with the documented ports padding | 1/32 | No improvement |
| Change PPe egress from GDM1 to GDM2 | 0/32 | No improvement; GDM2 loopback was not enabled |
| Remove FAST_PATH and PSE_QOS flags | 0/16 | No improvement |

A control flow to a different GDM (`lan1`) delivered `10000/10000` packets,
but the CPU transmit kprobe still counted those packets. It therefore does not
prove PPe acceleration and only shows that the Linux path remains intact when
the hardware entry does not claim the flow.

## Current conclusion

The original tuple is recognized and the bound hardware entry suppresses the
CPU fallback. TTL handling, the static flag, and HNAPT versus routed 3T do not
explain the loss. The remaining fault is the hardware egress action for a
packet entering the integrated switch through GDM1 and being routed back
through that same switch toward the side router.

This points to one of two hardware models:

1. same-GDM output is not a legal direct PPe action and requires a configured
   GDM2/internal loopback path; or
2. AN7581 requires the bridge L2B parent plus HNAPT subflow metadata rather
   than a standalone routed HNAPT entry for this hairpin.

Do not continue production implementation until either model is proven with an
independent packet sink. A software retry fallback cannot recover packets that
PPe has already claimed.

## Safe follow-up probe

The next probe must change one output model at a time through a reviewed kernel
interface. A shell around ad-hoc `devmem` writes is not acceptable because a CPU
or bus hang can prevent both the normal and timer-based cleanup from running.

1. Add the mutation behind a default-disarmed debugfs interface with a single
   owner/generation, bounded polling, saved old state, readback assertions, and
   an automatic clear path.
2. Do not arm it on hardware until an independent OOB console or automatic
   power/watchdog recovery path has been verified.
3. Enable the documented GDM2 loopback state without touching
   `REG_FE_DMA_GLO_CFG`; route the candidate PPe entry to GDM2 and require exact
   external sink delivery plus CPU-transmit evidence.
4. If loopback fails, build an L2B parent plus HNAPT subflow probe using the
   existing `airoha_ppe_foe_commit_subflow_entry()` shape.
5. Keep the original HNAPT gate as FAIL until a later probe records a complete
   PASS with packet accounting and cleanup.

## Recovery note

During an early loopback experiment, the intended port-enable registers were:

```text
REG_FE_VIP_PORT_EN = 0x1fb50000 + 0x01f0 = 0x1fb501f0
REG_FE_IFC_PORT_EN = 0x1fb50000 + 0x01f4 = 0x1fb501f4
```

The executed command instead wrote `0xFFFFFF0A` to
`REG_FE_DMA_GLO_CFG = 0x1fb50000`. The old value was not captured, the address
was not derived through the symbolic register macro, and the command was not
run in a transaction with automatic GDM/FE-state restoration. The remaining
ad-hoc expression `0x1fb50000+0x24` was invalid, but the earlier global-FE write
had already removed management connectivity. The MMIO write was volatile and
did not change UCI or flash, but that did not make it recoverable because the
normal restore path depended on the network it had broken.

This incident is the reason for the mandatory
`custom/hg5585f-ct/LIVE_DEVICE_SAFETY.md` gate: no live absolute-address
register write is allowed, one hardware variable changes per test, recovery
must be independent of the damaged path, and an operation whose only recovery
is manual power removal is prohibited.
