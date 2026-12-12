# Live Device Safety Rules

These instructions are mandatory for all work under `custom/hg5585f-ct/`.

Before any command that changes a live router, NPU, FE, GDM, PPe, QDMA, PON,
Wi-Fi, flash, bootloader, firewall, routing, or management-plane state, read and
follow [LIVE_DEVICE_SAFETY.md](LIVE_DEVICE_SAFETY.md).

- If recovery from failure requires physically unplugging power, do not run the
  operation.
- A volatile write is not automatically reversible. The rollback path must not
  depend on the network, login session, process, core, interrupt, or hardware
  block that the operation can break.
- Ad-hoc `devmem` writes on a live routing device are prohibited. Hardware
  mutation must use a reviewed, bounded, auto-restoring driver/debugfs test
  interface. `devmem` remains acceptable only for reads in an already proven
  mapped and side-effect-free register range.
- Never combine an unverified physical address with a global register write.
  Resolve every address from the source header (`BASE + symbolic offset`), show
  the calculation, dump the old value, and verify the readback.
- Change one hardware variable at a time. Do not batch unrelated FE, GDM, PPe,
  QDMA, or QoS writes.
- Before touching hardware, explicitly assess whether the action can hang the
  CPU, drop the management link, reset the SoC, corrupt traffic, stop the
  watchdog, or claim packets into a black hole. If that assessment is unknown,
  stop at host tests or simulation.
- Stop immediately on a timeout, lost SSH, unexpected readback, watchdog event,
  packet loss beyond the stated threshold, or missing cleanup evidence. Do not
  issue blind recovery commands through the same broken data path.
