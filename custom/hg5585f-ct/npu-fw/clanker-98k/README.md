# ClankerNPU AN7581 + MT7916 98K-compatible firmware

Prebuilt open-source main NPU firmware (`COMPAT_98K=1`) replacing the vendor
98K binaries inside the HG5585F-CT build working copy via
`custom/hg5585f-ct/apply-customizations.sh`.

- Source repo: `/app/ClankerNPU`
- Branch: `feat/an7581-mt7916-98k-compat` (base `main@8872070`, `GITREV=8872070-dirty`)
- Build command: `make SOC=AN7581 WIFI=MT7916 clean all disasm`
- Toolchain: `clang` 19.1.7 (`--target=riscv32-unknown-elf -mno-relax`) + `ld.lld`
- Memory layout:
  - `DRAM`: `53968 B` (`__image_end=0x8400d2b8`, `__stack7=0x8402d2c0 < 0x84400000` AMP stub)
  - `SRAM`: `15528 B` (`.data=324 B`, `.bss=15204 B`, `__bss_end=0x3e903ca4 < __ndbg_base=0x3e906800`)
- Artifacts:
  - `en7581_MT7916_npu_rv32.bin`: `53956 B`, SHA-256 `87851480eccdea13a48c5a848b80ae14aa642f83c3f2495e0b2ac6e3f5984e40`
  - `en7581_MT7916_npu_data.bin`: `324 B`, SHA-256 `398b579761aac34aaf8f6bb4b6f533e0fbdfadbc8d9c31d219aee2ddf457fc4f`

## Live-device verification (`ponwrt`, FiberHome HG5585F CT)

- Flashed image: `PonWrt SNAPSHOT r43638-a7826f7677` (`Linux 6.18.60`), config-preserving `sysupgrade`.
- Image SHA-256: `529c9800ce70976eaa12e8291562773d56323fa2b0d07a7b1df60bcf44501a29`.
- Boot confirmation:
  - `airoha-npu 1e900000.npu: MT7916 98K RX-only NPU booted`
  - `NDBG` header at `0x1e906800`: magic `0x4E444247`, layout `1`, size `0x1000`, harts `8`.
  - `PCIE0_WIN=0x00000000..0x00000000`, `PCIE1_WIN=0x1E811780..0x1E81D7C0` (matches vendor 98K).
  - AMP aux cores 4/5 (`airoha-npu-audit` ABI v4, `error=0`, `fault_mcause=0x0`) and core 6 (`tunnel_core6`, `TUN3`, `tx_err=0`, `drops_unknown=0`) coexist without overlap.
- 5 GHz Wi-Fi speed test (`00:15:27`–`00:17:29`, 40 samples):
  - `lan1` peak DL `779.1 Mbps` / UL `145.2 Mbps` (`rx 1.34 GB`, `tx 260 MB`); `phy1-ap0` stack saw only `449 KB` / `747 KB`.
  - Peak total CPU `7.2%` (DL `3.6%–5.3%`, UL `6.2%–7.2%`); `sirq` `0.0%–1.2%`.
  - Station `a2:30:c0:23:f5:41`: `tx_bytes 2.01 GB`, `rx_drop_misc 0`.
  - NPU harts `0/1/2/3/7`: `trap=0`, `NC_TDMA_TX_FULL=0`, `NC_TUN_DROP=0`; `airoha_npu_audit_acct`: `drops=0`.
- Non-CN policy routing test (`00:19:07`–`00:21:12`, 40 samples):
  - `lan4` carried `949.6 MB` RX / `207.4 MB` TX (`drop +0/+0`); `br-lan` stack saw only `289 KB` / `312 KB`.
  - Peak total CPU `5.1%` (steady `2.5%–3.7%`); `c0=6.6% c1=7.5% c2=5.0% c3=6.9%`.
  - `npu-policyctl`: `policy_candidates 333->673`, `policy_bound 2->118` (peak `179`), `policy_commit_errors=0`, `policy_fallback=0`.
  - NPU harts `0/1/2/3/7`: `trap=0`, `NC_TDMA_TX_FULL=0`; `dmesg` clean (no oops/panic/timeout/hang/reset/ser/error).
- Remaining test item: 2.4 GHz (`phy0-ap0`) client association & RX offload check.
