# Live-Device Safety Rootfs Flash

Date: 2026-12-12

## Artifact

- Repository commit: `e9f4a6bc60f6480e6bb897849ba171d016b63593`
- Sysupgrade SHA-256:
  `a7445a4661504ba4ba5f29116b90a721ed16d02e3dc5eda99ae31216a092d4d7`
- FWTool metadata identifies `fiberhome,hg5585f-ct`.
- `sysupgrade -T -c` reported `Signature check OK`.
- The initial all-profile packaging pass failed after generating the target image
  because unrelated device profiles referenced absent PHY/I2C packages. The
  target was then rebuilt with `TARGET_DEVICES=fiberhome_hg5585f-ct`; that build
  exited `0` and produced the image recorded here.
- Pre-flash configuration backup SHA-256:
  `16a027eee42ca8bb3d0f8df9e93d29ec49ceab9e0ab5dc977f129ae749d8deb7`
- Backup files are stored locally under
  `output/ppe-one-way-safety-flash/`.

## Flash procedure

The image was transferred over the isolated test LAN, verified again on the
router, and started with detached `start-stop-daemon`:

```text
sysupgrade -c -v /tmp/ponwrt-safety-sysupgrade.itb
```

`-c` preserves changed files under `/etc`. The initial ad-hoc `nohup` launch
did not run because BusyBox does not provide `nohup`; it changed no flash state.
The retry used the installed `start-stop-daemon --background` facility.

## Post-boot verification

- Uptime reset to approximately one minute after the reboot.
- `/etc/ppe-safety-preflash.txt` survived with the expected image hash.
- Existing `npu_policy` UCI objects and the disabled rule state survived.
- Installed `/usr/libexec/verify-npu-amp.sh` SHA-256:
  `e46d88efa7b6362e4a0fa7de01ecc26fefc6c3f10615e43f2bd56d6ac80a35a9`.
- The installed script contains the scoped SHM self-test and `trap cleanup
  EXIT`, and contains no executable `devmem` command.
- `/usr/libexec/verify-npu-amp.sh` read-only mode passed:
  Cores 4/5/6 are in AMP idle state with advancing heartbeats and
  `fault_mcause=0`.
- FE IFC remains disabled and RX17 DMA index is `2`.
- No test `ppe_*` nft tables or armed PPe candidates remain.
- The preserved `npu_policy` configuration remains disabled and the startup
  fallback reported active Linux/nftables policy handling.
- After two minutes of uptime, `eth0`, `lan1`, and `br-lan` were up, the WAN
  gateway answered, and no NPU fault was observed.
