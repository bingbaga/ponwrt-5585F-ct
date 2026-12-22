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
