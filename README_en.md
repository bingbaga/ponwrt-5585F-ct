# PonWrt AN7581 Enhanced Firmware (Linux 6.18.67)

[简体中文](README.md) | English

[![GitHub Actions Build Status](https://img.shields.io/github/actions/workflow/status/wuziwei/ponwrt-AN7581/build-zn504.yml?branch=master&style=flat-square&logo=github)](https://github.com/wuziwei/ponwrt-AN7581/actions)
[![Latest Release](https://img.shields.io/github/v/release/wuziwei/ponwrt-AN7581?style=flat-square&logo=github)](https://github.com/wuziwei/ponwrt-AN7581/releases)
[![Target](https://img.shields.io/badge/SoC-Airoha%20AN7581-blue?style=flat-square)](https://github.com/wuziwei/ponwrt-AN7581)
[![Kernel](https://img.shields.io/badge/Kernel-Linux%206.18-informational?style=flat-square)](https://github.com/wuziwei/ponwrt-AN7581)
[![License](https://img.shields.io/badge/License-GPL--2.0-orange?style=flat-square)](LICENSE)

> [!IMPORTANT]
> **Scope, Testing & Supported PON Modes Notice**
> This repository is an enhanced downstream build of [pbs05/ponwrt](https://github.com/pbs05/ponwrt) (synced to `22ef18f9` / ImmortalWrt / Linux `6.18.67`). **All tuning and runtime verification are primarily based on FiberHome HG5585F-CT; the other 15 AN7581 PON models are built in the same multi-profile batch without hardware testing.**
> **Supported PON Line Modes**: Limited by upstream `pbs05/openwrt-pon-drivers`, only **XG-PON, XGS-PON, and 10G-EPON (`epon-10g-1g`, `epon-10g-10g`)** are supported. **GPON (2.5G/1.25G) and 1G-EPON (`epon-1g`) are not supported yet** (and are rejected at mode-set time via `patches/13` to prevent `epon-1g` reboot on AN7581). Back up stock partitions, Wi-Fi EEPROM calibration, and PON/PPPoE credentials before flashing.

The sections below highlight only the supported models and differences from upstream `pbs05/ponwrt` (`22ef18f9`).

---

## 1. Supported AN7581 Models (16 Profiles)

Each CI run builds **16 AN7581 PON device profiles** (`CONFIG_TARGET_MULTI_PROFILE=y` with per-device rootfs), publishing `-squashfs-sysupgrade.itb`, `-initramfs-recovery.itb`, per-file `.sha256`, `ponwrt-airoha-an7581.manifest`, and `sha256sums.txt`:

| Vendor | Model | Image Profile Prefix | Hardware Summary | Test Status |
| :--- | :--- | :--- | :--- | :--- |
| **FiberHome** | **HG5585F-CT** | `ponwrt-airoha-an7581-fiberhome_hg5585f-ct` | AN7581 + MT7916D Wi-Fi 6 + 2.5G + USB | **Primary build & test target** |
| **FiberHome** | HG5585F-CT (USB-SFP) | `ponwrt-airoha-an7581-fiberhome_hg5585f-ct-usb-sfp` | HG5585F-CT USB-to-SFP optical variant | Batch-built, untested on device |
| **FiberHome** | HG5585F-CU | `ponwrt-airoha-an7581-fiberhome_hg5585f-cu` | AN7581 + MT7916D Wi-Fi 6 + USB | Batch-built, untested on device |
| **FiberHome** | HG5585F-CU (USB-SFP) | `ponwrt-airoha-an7581-fiberhome_hg5585f-cu-usb-sfp` | HG5585F-CU USB-to-SFP optical variant | Batch-built, untested on device |
| **FiberHome** | HG5385F-CT | `ponwrt-airoha-an7581-fiberhome_hg5385f-ct` | AN7581 + MT7916D Wi-Fi 6 + 2.5G + USB | Batch-built, untested on device |
| **FiberHome** | HG5385F-CT (USB-SFP) | `ponwrt-airoha-an7581-fiberhome_hg5385f-ct-usb-sfp` | HG5385F-CT USB-to-SFP optical variant | Batch-built, untested on device |
| **FiberHome** | HG5382A | `ponwrt-airoha-an7581-fiberhome_hg5382a` | AN7581 + 2.5G wired ONT | Batch-built, untested on device |
| **FiberHome** | AN4475-G2 | `ponwrt-airoha-an7581-fiberhome_an4475-g2` | AN7581 + 10G xPON / FTTR platform (MT7990 Wi-Fi 7 kmod not bundled by default) | Batch-built, untested on device |
| **ZNXT** | ZN504XG-D | `ponwrt-airoha-an7581-znxt_zn504xg-d` | AN7581 + EN8811H 2.5G wired ONT | Batch-built (primary validation moved to HG5585F-CT) |
| **ZNXT** | ZN515XG-D | `ponwrt-airoha-an7581-znxt_zn515xg-d` | AN7581 + MT7916D Wi-Fi 6 + 2.5G + USB | Batch-built, untested on device |
| **H3C** | HM2004-DU | `ponwrt-airoha-an7581-h3c_hm2004-du` | AN7581 + MT7916D Wi-Fi 6 + 2.5G + USB | Batch-built, untested on device |
| **Gemtek** | XG2010G | `ponwrt-airoha-an7581-gemtek_xg2010g` | AN7581 + 2.5G / 10G wired ONT | Batch-built, untested on device |
| **Nokia** | XG-040G-MD (UBI) | `ponwrt-airoha-an7581-nokia_xg-040g-md-ubi` | AN7581 + 2.5G + USB ONT | Batch-built, untested on device |
| **Nokia** | XG-040G-MD (UBI-USB-SFP) | `ponwrt-airoha-an7581-nokia_xg-040g-md-ubi-usb-sfp` | AN7581 + USB-SFP variant | Batch-built, untested on device |
| **Nokia** | XG-040G-TF (UBI) | `ponwrt-airoha-an7581-nokia_xg-040g-tf-ubi` | AN7581 wired ONT | Batch-built, untested on device |
| **Unionman** | UNG00A | `ponwrt-airoha-an7581-unionman_ung00a` | AN7581 + 2.5G wired ONT | Batch-built, untested on device |

---

## 2. Key Differences vs. Upstream `pbs05/ponwrt`

1. **Wi-Fi 6 Hardware Offload (WED v1 TX + 98K NPU RX) & Long-Run Stability (MT7916)**:
   - Kernel patches `990–998` + `948` and `mt76` patches `130–139` enable WED1 TX (`wed_enable=Y`, `wed_red_enable=Y`) and 98K NPU dual-core fast pipeline RX (`npu_enable=Y`, `npu_fast_flag=Y`) across HG5585F / ZN515XG-D / HM2004-DU (with clean NPU fallback) using cacheable `GFP_DMA32` RX pages; runtime-tunable via `/etc/modules.d/mt7915e`.
   - `948` enables PSE Port 7 shared buffer pool; `patch_tdma_lock.py` injects `lock_id=10` hardware mutex, post-lock `fence iorw, iorw`, in-place `0x5B50` `tdma_length_guard`, and `pkt_idx`/`len` bounds checks (bit-identical to upstream PR #140).
   - `139` fixes 98K NPU periodic GTK rekey (`SET_KEY`) clearing BA reorder windows and synchronizes/cleans BA state cleanly; `997` + `137` + `138` backport upstream SER / `PS_SYNC v2` / serialized L2 reset fixes and preserve WED/NPU state across L1/L2 recovery; conditional `patches-airoha/146` & `147` release split 98K Ethernet A-MSDU subframes immediately and preserve shared 98K `RX_HDR_TRANS` when the secondary 5 GHz PHY stops.
   - `hostapd` runs with `oom_score_adj=-500`; legacy `max_inactivity=60` is cleared to restore the `300s` default without overwriting user wireless settings; board-allowlisted `10-mt7916-an-eeprom` (`START=08`), conflict-free 4-core IRQ pinning, and selective `phy1-ap0` RPS (`rps_cpus=3`).
2. **XG-PON / OLT Reliability & Config Preservation**:
   - `patches/05` adds `xgpon_rx_overrun_recovery` auto-healing (`restart_mac` with 60s cooldown) for steady-state `O5` `RX MBI FIFO overrun` (upstream `openwrt-pon-drivers` Issue #17).
   - `patches/01`, `02`, `07`, `08` provide EN7572 cold-start laser debounce, Web-selectable LOID padding & OMCI wire-bytes inspection, full CTC OAM VLAN instance retention (up to 32, upstream PR #14), Huawei GPON/XG-PON vendor OMCI MEs & `ANI-G` instance 1 support (upstream PR #17), plus Nokia XG-040G-MD `lan1` LED defaults/migration (upstream PR #93); `backup-fiberhome-pon.sh` / `restore-fiberhome-pon.sh` auto-protect `/etc/config/pon`, Honk, Tailscale, and `airoha_hwqos` state across upgrades via `/etc/sysupgrade.conf`.
3. **Zero-Drop Ethernet, Dual-Stack PPE Offload, Native Hardware QoS, Crypto & 512MB Memory Engineering**:
   - Kernel `952` wires real `NETIF_F_RXCSUM` toggling in `airoha_eth` and defaults `eth0` (`GDM1`/MT7530) to `rx off` (`pon0`/`lan1` keep hardware RXCSUM) to eliminate false LAN TCP drops; `953` reuses `q->skb->dev` on scattered RX continuation descriptors without breaking interleaved PON control frames; `609-03` avoids sleeping in atomic `en7581_pci_disable()`; `745` extends AN7581 PCS manual RX calibration to E2 silicon; `746` pre-deasserts child PHY reset GPIOs before MT7530 MDIO scan (and AN7581 internal GSW PHYs use `phylib` polling instead of `131`/GICv3 63 interrupts to prevent `NO-CARRIER` stalls); `998-08` shares a single random OUI base across GDMs when factory MAC storage is erased; `998-17` dynamically allocates PPE `UPDMEM` `smac_id` for IPv6 802.1Q subinterfaces; generic `709-02` fixes DSA untag-PVID bridge VLAN flowtable offload; upstream PR `#78` (`946-04`), `#74` (`940-05`), and `#68` (`998-05`/`998-06`) add explicit PSE selector writes, UDP GRO fraglist DSCP/TTL propagation, and 2.5G HSGMII RX lock recovery; `CONFIG_WATCHDOG_SYSFS=y` + `procd` patch clamps default watchdog timeout to AN7581's 28s hardware limit; `pon0` keeps `gro on` with `rx-gro-list off`.
   - Kernel `931`/`932`/`991`/`996`/`997`/`998-01~03` fix AN7581 IPv4+IPv6 PPPoE, dual-PPE MTU/UPDMEM sync, bridge slave offload, `IB2_FAST_PATH`, flow rebind state reset, and QDMA0 WRED; `999-05` wires flowtable `FLOW_ACTION_PRIORITY` (from generic `708`) into PPE `AIROHA_FOE_QID` without touching wire DSCP/ECN and preserves `skb->priority` across HTB offload leaf TX queues (`txq >= 32`), paired with `kmod-sched-ets`, `tc-tiny`, and the opt-in (default disabled) `/usr/libexec/airoha-hwqos.sh` + `/etc/config/airoha_hwqos` helper (independent `inet airoha_hwqos` nft table, T-CONT HTB+ETS offload); `999-06` gates GDM3/4 TX channels and drains `MBI_TX_BUSY` before link-down and XFI PCS reset to prevent permanent 2.5G TX deadlocks under active/PPE traffic (based on upstream PR `#169`, hardened for dual-NBQ shared-GDM4 and `998-05/06` compatibility); generic `835-06` clears stale netdev LED software blink on link loss; `flow_offloading=1`, `flow_offloading_hw=1`, `fullcone=0`, `packet_steering=0` are paired with `firewall4` patches `003`–`007` (L3 TUN & multicast bypass, sysfs `devtype` fallback, Ethernet/PPP allowlist, per-device isolation against whole-table software fallback, `macvlan` lower-device flowtable support, and `hw=1`-only bridge flowtable with `nft -c` per-device probe) plus `fw4-offload-check.sh` hotplug reconciliation on PPPoE reconnect.
   - Drops `kmod-crypto-hw-eip93` to avoid DMA overhead/priority inversion while enabling mainline ARM64 NEON bit-sliced AES (`CONFIG_CRYPTO_AES_ARM64_BS` / `NEON_BLK`, `prio=250/225/200`) in `an7581/config-6.18`, and builds in `kmod-regulator-userspace-consumer=y` to prevent ~34s USB power-off on `regulator-output` boards (e.g. Nokia XG-040G-MD).
   - Integrates `honk` eBPF (`v0.1.0-beta.8` + `doona-lite 0.1.0-rc.10`, `DEBUG_INFO_BTF`, `KPROBES`, `/usr/libexec/honk-ppe-gate.sh` with per-netns `daens` `tcp_orphan_retries=2` injection) with unified `memory.high=max` / `memory.max=288 MiB` parent+child cgroup bounds and tightened jemalloc (`narenas:1,tcache_max:4096`) to eliminate swap thrashing; integrates **AWAvenue Ads Rule (`No.Unwelcome`)** into dnsmasq (`/usr/libexec/awavenue-ads.sh`, `/etc/awavenue-whitelist.txt`, atomic `dnsmasq --test` validation & rollback); pairs `ddns-scripts-cloudflare`, `zram-swap` (`lzo-rle`, `vm.swappiness=10`), 4MB socket buffer ceilings (`4194304`), `bbr + fq_codel`, `tcp_orphan_retries=2`, `nf_conntrack_tcp_be_liberal=1`, idempotent SSDP/WSD `NOTRACK`, local NTP redirect, and disabled `br-lan` IGMP snooping. Disables idle `ttyd` autostart and unused `kmod-ovpn-backports`, and bundles `tailscale` + community LuCI disabled by default (`GOMEMLIMIT=48MiB`, `GOGC=50`, cgroup `memory.high=max` / `96MiB` ceiling, first-enable startup fix, and `firewall4` TUN exclusion).
4. **IPTV Error 1302 Fix & `rtp2httpd`**:
   - `patches/03` disables multicast bridge-port MAC learning (`learning=0`) and pins upstream BNG MAC statically; `patches/09–17` add XG-PON O5 ranging ACK fix, hardware multicast GEM RX gate (`multicast_gem_rx=auto` with upper-bridge `br-iptv` detection), Huawei/ZTE OMCI ME 332/Test/Reboot compatibility, live SFF-8472 optical telemetry in `ANI-G Get/TEST` with I2C fault guards & stock Huawei ME 350 defaults, 10G-EPON silent discovery recovery, EN7572 calibrated BOB fallback & empty-table overdrive guard, and enhanced `luci-app-iptv`; ships pre-configured `br-iptv` (`pon0.45` + `pon0.50`) and `rtp2httpd` on port `4022` with 4MB default UDP receive buffer.
5. **LuCI Themes & Telemetry**:
   - Tracks the latest MaoFan release tag at build time (currently `v1.3.6` upstream: `maofan-data`, `maofan-stun`, `luci-theme-maofan`, `luci-app-maofan`) as default theme, plus Vantage and Footstrap themes, **[Enceka/luci-app-airoha-npu](https://github.com/Enceka/luci-app-airoha-npu) v1.4.0** (with `luci-i18n-airoha-npu-zh-cn` and unified CPUfreq control replacing `luci-app-cpufreq`), `fullconenat-nft` `012` O(1) hashed tuple & batched GC optimization, enhanced `/sbin/tempinfo` (CPU + Wi-Fi + PON optics temp) & per-core 200ms `/sbin/cpuusage` LuCI telemetry, `luci-app-diskman`, `luci-app-ttyd` (installed, autostart disabled by default to save ~4 MiB RAM), HTTPS uHTTPd, `rpcd` async scan, and `patches/04` upgrade reconnect wait fix (dead `luci-app-hqos` config entry removed).
6. **CI/CD**:
   - `.github/workflows/build-zn504.yml` combines `.ccache`, `staging_dir/host*`, and `tool*` caching with cache-generation rollover, disables upstream Rust `download-ci-llvm` and trims host Rust LLVM targets to `AArch64;X86` on `aarch64` builds (~75% faster cold Rust builds), supports curated Chinese `<!-- release-notes -->` blocks with automatic paired `Revert` filtering, and collects all 16 AN7581 PON profiles per build.

---

## 3. Flashing & Building

### Keep-Settings Sysupgrade (Recommended, Never Pass `-n`)

```bash
scp -O <firmware-name>-squashfs-sysupgrade.itb root@192.168.1.1:/tmp/sysupgrade.itb
ssh root@192.168.1.1 "sysupgrade -T /tmp/sysupgrade.itb"
ssh root@192.168.1.1 "/sbin/sysupgrade /tmp/sysupgrade.itb"
```

### Optional: Native Hardware QoS (`airoha-hwqos`, Disabled by Default)

> [!NOTE]
> **Live HG5585F-CT Validation & Design Boundaries**
> - **Disabled by default** (`enabled='0'` in `/etc/config/airoha_hwqos`); when disabled, patch `999-05` is a strict no-op.
> - **Measured results** (50M subscribed uplink with ~56 Mbps steady average, `upload_mbit=48`): both `HTB` and `ETS` offload cleanly (`QDMA1_CHAN_QOS_MODE: 0x11111111 → 0x11111131`) alongside PPE hardware forwarding and Honk with zero downlink loss (`557–869 Mbps`); under 16-flow saturated upload, uplink responsiveness improves **4.36× (`81 → 353 RPM`, `736 → 170 ms`)**, HTTP loaded latency drops **81.5% (`2.10 s → 388 ms`)**, and Q7 strict-priority ICMP stays at **`p50=8.4 ms / p95=9.7 ms`**.
> - **Calibrating `upload_mbit`**: ISP BRAS burst buckets inflate 1–2s speedtest readings; set `upload_mbit` to **85%–90% of the 15–20s steady-state uplink average** (e.g. `48` for ~56 Mbps steady).
> - **Why QDMA1 hardware WRED stays off**: live tests on the 4K SRAM QDMA1 pool with both `0.8%–14.9%` (QDMA0 profile) and ultra-gentle `0.4%–3.1%` WRED showed flow-blind random drops hitting new TCP SYN handshakes (triggering multi-second RTO stalls down to `45–47 RPM`). Keeping default `TXQ_CNGST=0xE00700FA` + `DYN_QUEUE_THR=0x08000020` and isolating interactive traffic across hardware queues (`prio7_dport` / `prio5_dport` / optional `prio3_dport`) delivers the best real-world latency.
> - **Safety guards**: if the OLT places the data T-CONT on **QDMA channel 0** (shared with OMCI/OAM), shaping is refused by default; keep **`prio7_dport` (SP)** strictly for low-rate control ports (DNS/NTP/ICMP) to avoid starving default queues; existing PPE-bound flows keep their old QID until aged out.

```bash
uci set airoha_hwqos.main.enabled=1
uci set airoha_hwqos.main.upload_mbit=48
# Optional: assign medium-high WRR queue 3 to low/mid-rate interactive ports (e.g. gaming/VoIP)
# uci set airoha_hwqos.main.prio3_dport='27015-27050'
uci commit airoha_hwqos
/usr/libexec/airoha-hwqos.sh start
/usr/libexec/airoha-hwqos.sh status

# Instant rollback
/usr/libexec/airoha-hwqos.sh stop
uci set airoha_hwqos.main.enabled=0
uci commit airoha_hwqos
```

### Build from Source (Ubuntu 22.04 / 24.04)

```bash
git clone https://github.com/wuziwei/ponwrt-AN7581.git
cd ponwrt-AN7581

./scripts/feeds update -a
./scripts/feeds install -a
bash ./scripts/customize.sh

./scripts/kconfig.pl + configs/an7581.config configs/release.config > .config
make defconfig
make download -j$(nproc)
make -j$(nproc) || make -j1 V=s
```

Images are generated in `bin/targets/airoha/an7581/`.

---

## 4. Acknowledgements

- **[pbs05/ponwrt](https://github.com/pbs05/ponwrt)** · **[Enceka/ponwrt](https://github.com/Enceka/ponwrt)** ([PR #140](https://github.com/pbs05/ponwrt/pull/140)) · **[excelwang](https://github.com/excelwang)** ([PR #60](https://github.com/pbs05/ponwrt/pull/60), [#66](https://github.com/pbs05/ponwrt/pull/66), [#68](https://github.com/pbs05/ponwrt/pull/68), [#74](https://github.com/pbs05/ponwrt/pull/74), [#76](https://github.com/pbs05/ponwrt/pull/76), [#78](https://github.com/pbs05/ponwrt/pull/78), [#93](https://github.com/pbs05/ponwrt/pull/93)) · **[shb110119](https://github.com/shb110119)** ([pon-userspace#14](https://github.com/pbs05/openwrt-pon-userspace/pull/14)) · **[yomiel-s](https://github.com/yomiel-s)** ([pon-userspace#17](https://github.com/pbs05/openwrt-pon-userspace/pull/17)) · **[LazuliKao / qwe-qaq](https://github.com/qwe-qaq)** ([PR #123](https://github.com/pbs05/ponwrt/pull/123)) · **[lurenjia1213](https://github.com/lurenjia1213)** ([PR #169](https://github.com/pbs05/ponwrt/pull/169)) · **[huladabang/luci-theme-maofan](https://github.com/huladabang/luci-theme-maofan)** · **[OpenONU/OpenONU](https://github.com/OpenONU/OpenONU)** (incl. [OpenONU/AN758x](https://github.com/OpenONU/AN758x): `953` scattered RX continuation fallback, `procd` 28s watchdog clamp, `609-03` atomic PCI clock disable, `745` E2 PCS calib, `746` MT7530 PHY reset pre-deassert, `998-08` shared fallback OUI, `fw4 006` macvlan lowers, and Rust `AArch64;X86` LLVM target trim) · **[ztb666ai/Actions-OpenWrt-AN758X](https://github.com/ztb666ai/Actions-OpenWrt-AN758X)** (AN7581 ARM64 NEON AES, PON `/sbin/tempinfo`, per-core `/sbin/cpuusage`, and `regulator-output` USB power-off fix) · **[1018ji/build-ponwrt-daily](https://github.com/1018ji/build-ponwrt-daily)** · **[legna05](https://github.com/legna05)** · **[LeoooChen/PonWRT-TYFZA1](https://github.com/LeoooChen/PonWRT-TYFZA1)** · **[Kahen/PonWrt-CI-UBI](https://github.com/Kahen/PonWrt-CI-UBI)** · **[NNdroid](https://github.com/NNdroid)** · **[oenhu](https://github.com/oenhu)** · **[daeuniverse/honk](https://github.com/daeuniverse/honk)** · **[stackia/rtp2httpd](https://github.com/stackia/rtp2httpd)** · **[Enceka/luci-app-airoha-npu](https://github.com/Enceka/luci-app-airoha-npu)** · **[rchen14b/luci-app-airoha-npu](https://github.com/rchen14b/luci-app-airoha-npu)** · **[VizzleTF/luci-theme-footstrap](https://github.com/VizzleTF/luci-theme-footstrap)** · **[ImmortalWrt](https://github.com/immortalwrt/immortalwrt)** · **[OpenWrt](https://github.com/openwrt/openwrt)**
