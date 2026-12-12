# Repository Live-Device Safety Gate

Before any command that can change a live router or its management plane, read
and follow `custom/hg5585f-ct/LIVE_DEVICE_SAFETY.md`.

- Do not execute an operation whose only failure recovery is manually removing
  power.
- Volatile register writes are treated as irreversible unless an independent,
  already-tested rollback path exists.
- Ad-hoc absolute-address `devmem` writes on a live routing device are
  prohibited. Hardware mutation requires a reviewed bounded interface with an
  old-value snapshot, one-variable change, readback verification, timeout, and
  automatic cleanup.
- Before touching hardware, state whether the action can hang the CPU, lose the
  management link, reset the SoC, disable the watchdog, create a packet
  blackhole, or prevent boot. If any answer is unknown, stop before the live
  operation.
- Stop immediately on an unexpected readback, command timeout, lost SSH,
  watchdog event, or sink loss. Do not probe the same broken path blindly.
