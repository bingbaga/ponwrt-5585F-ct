# PonWrt AN7581 增强版固件 (Linux 6.18.67)

简体中文 | [English](README_en.md)

[![GitHub Actions Build Status](https://img.shields.io/github/actions/workflow/status/wuziwei/ponwrt-AN7581/build-zn504.yml?branch=master&style=flat-square&logo=github)](https://github.com/wuziwei/ponwrt-AN7581/actions)
[![Latest Release](https://img.shields.io/github/v/release/wuziwei/ponwrt-AN7581?style=flat-square&logo=github)](https://github.com/wuziwei/ponwrt-AN7581/releases)
[![Target](https://img.shields.io/badge/SoC-Airoha%20AN7581-blue?style=flat-square)](https://github.com/wuziwei/ponwrt-AN7581)
[![Kernel](https://img.shields.io/badge/Kernel-Linux%206.18-informational?style=flat-square)](https://github.com/wuziwei/ponwrt-AN7581)
[![License](https://img.shields.io/badge/License-GPL--2.0-orange?style=flat-square)](LICENSE)

> [!IMPORTANT]
> **项目定位、测试范围与 PON 制式声明**
> 本项目基于上游 [pbs05/ponwrt](https://github.com/pbs05/ponwrt)（当前同步至 `22ef18f9` / ImmortalWrt / Linux `6.18.67`，已保留与上游共同 Git 历史以便持续追踪同步）定制增强。**所有调优与固件主要围绕 FiberHome HG5585F-CT（电信版）实机编译、调优与验证；其余 15 款 AN7581 PON 型号由多机型配置同批打包提供，均无实机测试。**
> **PON 制式支持**：受上游 `pbs05/openwrt-pon-drivers` 驱动实现范围限制，当前仅支持 **XG-PON / XGS-PON / 10G-EPON（`epon-10g-1g`、`epon-10g-10g`）**，**暂不支持普通 GPON（2.5G/1.25G）与 1G-EPON（`epon-1g`）**。刷机前请务必确认宽带线路制式，并自行备份原厂分区、Wi-Fi 校准（EEPROM）以及 PON / 宽带认证配置。

以下列出当前支持的全部 AN7581 型号，以及本仓库相对上游 `pbs05/ponwrt`（`22ef18f9`）的**所有差异**。

---

## 一、支持的所有 AN7581 型号（共 16 款）

每次 CI 编译基于 `CONFIG_TARGET_MULTI_PROFILE=y` 与独立 RootFS 自动生成全部 **16 款 AN7581 PON 机型镜像**，均同时包含 `-squashfs-sysupgrade.itb`（系统升级）、`-initramfs-recovery.itb`（U-Boot 恢复）、单文件 `.sha256`、`ponwrt-airoha-an7581.manifest` 及汇总 `sha256sums.txt`：

| 厂商 | 型号 | 镜像 Profile 前缀 | 硬件概况 | 测试状态 |
| :--- | :--- | :--- | :--- | :--- |
| **FiberHome** | **HG5585F-CT（电信版）** | `ponwrt-airoha-an7581-fiberhome_hg5585f-ct` | AN7581 + MT7916D Wi-Fi 6 + 2.5G + USB | **主力实机编译与验证** |
| **FiberHome** | HG5585F-CT (USB-SFP) | `ponwrt-airoha-an7581-fiberhome_hg5585f-ct-usb-sfp` | HG5585F-CT USB 转 SFP 光口变体 | 同批出包，无实机测试 |
| **FiberHome** | HG5585F-CU（联通版） | `ponwrt-airoha-an7581-fiberhome_hg5585f-cu` | AN7581 + MT7916D Wi-Fi 6 + USB | 同批出包，无实机测试 |
| **FiberHome** | HG5585F-CU (USB-SFP) | `ponwrt-airoha-an7581-fiberhome_hg5585f-cu-usb-sfp` | HG5585F-CU USB 转 SFP 光口变体 | 同批出包，无实机测试 |
| **FiberHome** | HG5385F-CT（电信版） | `ponwrt-airoha-an7581-fiberhome_hg5385f-ct` | AN7581 + MT7916D Wi-Fi 6 + 2.5G + USB | 同批出包，无实机测试 |
| **FiberHome** | HG5385F-CT (USB-SFP) | `ponwrt-airoha-an7581-fiberhome_hg5385f-ct-usb-sfp` | HG5385F-CT USB 转 SFP 光口变体 | 同批出包，无实机测试 |
| **FiberHome** | HG5382A | `ponwrt-airoha-an7581-fiberhome_hg5382a` | AN7581 + 2.5G 有线光猫 | 同批出包，无实机测试 |
| **FiberHome** | AN4475-G2 | `ponwrt-airoha-an7581-fiberhome_an4475-g2` | AN7581 + 10G xPON / FTTR 平台（未默认编入 MT7990 Wi-Fi 7 驱动） | 同批出包，无实机测试 |
| **ZNXT** | ZN504XG-D | `ponwrt-airoha-an7581-znxt_zn504xg-d` | AN7581 + EN8811H 2.5G 纯有线光猫 | 同批出包（当前以 HG5585F-CT 验证为主） |
| **ZNXT** | ZN515XG-D | `ponwrt-airoha-an7581-znxt_zn515xg-d` | AN7581 + MT7916D Wi-Fi 6 + 2.5G + USB | 同批出包，无实机测试 |
| **H3C** | HM2004-DU | `ponwrt-airoha-an7581-h3c_hm2004-du` | AN7581 + MT7916D Wi-Fi 6 + 2.5G + USB | 同批出包，无实机测试 |
| **Gemtek** | XG2010G | `ponwrt-airoha-an7581-gemtek_xg2010g` | AN7581 + 2.5G / 10G 有线光猫 | 同批出包，无实机测试 |
| **Nokia** | XG-040G-MD (UBI) | `ponwrt-airoha-an7581-nokia_xg-040g-md-ubi` | AN7581 + 2.5G + USB 光猫 | 同批出包，无实机测试 |
| **Nokia** | XG-040G-MD (UBI-USB-SFP) | `ponwrt-airoha-an7581-nokia_xg-040g-md-ubi-usb-sfp` | AN7581 + USB-SFP 变体 | 同批出包，无实机测试 |
| **Nokia** | XG-040G-TF (UBI) | `ponwrt-airoha-an7581-nokia_xg-040g-tf-ubi` | AN7581 有线光猫 | 同批出包，无实机测试 |
| **Unionman** | UNG00A | `ponwrt-airoha-an7581-unionman_ung00a` | AN7581 + 2.5G 有线光猫 | 同批出包，无实机测试 |

> [!NOTE]
> `configs/an7581.config` 刻意保持关闭了 3 款无 PON 的海外路由器（`quantum_q1000k-ubi`、`gemtek_w1700k-ubi`、`nokia_valyrian`）。

---

## 二、与上游 `pbs05/ponwrt` 的全部差异

> 上游 `pbs05/ponwrt`（`22ef18f9`，Linux `6.18.67`）现已原生合入 MT7916 WED + 98K NPU 卸载基础栈（PR #140）、`HG5385F-CT` 机型（PR #144）、QDMA 中断分散（PR #146）、按内存缩放缓冲（PR #147）、NPU mailbox 排序（PR #133）、异步 PON 分类器回收（PR #48）、TX 忙环保护与 PSE 预留读修复（PR #65/#77/#37）以及 Linux `6.18.67` BBRv3。
> 下文精确列出**本仓库在上游 `22ef18f9` 之上保留或新增的全部差异**。

### 差异速览

| 维度 | 上游 `pbs05/ponwrt`（`22ef18f9`） | 本仓库增强与差异 |
| :--- | :--- | :--- |
| **Airoha 内核补丁** | 上游基础 6.18.67 补丁集 | 新增 **16 个定制补丁**：`745`、`746`、`902`（SkyHigh SPI-NAND）、`940-05/06`、`952`、`953`、`998-05/06/08`、`998-14/15/16/17`（动态 IPv6 PPE UPDMEM 池）、`999-05`（`FLOW_ACTION_PRIORITY` → PPE `AIROHA_FOE_QID` 与 HTB 叶队列 `skb->priority` 透传）、`999-06`（GDM3/4 2.5G 口断链与 XFI 复位前通道门控防 MBI TX 永久死锁；已移除 `998-07` 与易导致 GSW PHY GICv3 63 卡死的 `131`）；通用层含 `709-02` DSA PVID 流表修复、`835-06` LED 断链防残留闪烁与 XTX C 系列 4-bit ECC 修复 |
| **FullCone NAT 全栈** | 无 BCM FullCone NAT 支持 | 新增通用内核补丁 `982–985` + `fullconenat-nft/012`（`O(1)` 哈希元组索引与分批 GC）+ `libnftnl/002` + `nftables/103` + `fw4/001`（默认关闭 `fullcone=0` 优先硬件直转，可按需开启） |
| **内核配置与板级/DTS** | 默认 `aes-generic`，无 BTF/KPROBES/WATCHDOG_SYSFS | 开启 ARM64 NEON 位切片 AES（剔除 EIP-93）、`DEBUG_INFO_BTF`/`KPROBES`/`BPF_EVENTS`、`WATCHDOG_SYSFS`、`procd` 28s 看门狗对齐、`07_an7581_bsp_wifi_mac`、全系列 AN7581 内置 GSW PHY 统一 `phylib` 轮询（移除 `interrupts = <1..4>`）、DTS/LED 补强、`kmod-regulator-userspace-consumer` |
| **Wi-Fi (`mt76`) 与 `firewall4`** | 上游 `mt76` 未解除 SER 后 NPU `retired`；`fw4` 无 Honk 门控/TUN 排除/硬卸载加固 | 新增 `mt76` `137`/`138`（SER 恢复与 `PS_SYNC v2`）及条件目录 `patches-airoha/` `146`/`147`（98K 拆分 A-MSDU 即时释放与停 5GHz 保留共享硬件帧头转换）；`firewall4` `001–007`（含网桥流表 `hw=1` 门控与 `nft -c` 逐口降级）+ `55-fw4-offload-check` / `50-fw4-bridge-reload` / `55-fw4-pppoe-reload` 热插拔护栏 |
| **中断亲和、网络与硬件 QoS** | 上游 `airoha-irq-affinity` + `ponwrt-net-tune`；无 `tc`/`sch_ets` | `99-custom-settings` 统一禁用上游两脚本，改由 `ponwrt-net-tuning.sh` + `mt7916-cpu-affinity.sh` 接管：全 bank 4 核零撞核隔离、`eth0 rx off`、`pon0 gro on`（`rx-gro-list off`）、按内存分档缓冲（`256M→2M / 512M→4M / 1G+→8M`）、`hostapd` OOM 保护、SoC `ondemand` 按需变频（500MHz~1.2GHz）；预置 `kmod-sched-ets`、`tc-tiny` 与**默认关闭**的 `airoha-hwqos` 原生硬件 QoS（详见下文使用与风险提示，已移除无效死配置 `luci-app-hqos`） |
| **PON 链路自愈与 IPTV 1302** | 无 XG-PON `O5` 自愈、无硬件组播门控与多厂商 OLT 补丁 | 17 个浮动 Feed 补丁（`patches/01–17`，含 O5 测距 ACK 修复、硬件组播 GEM 门控 `auto`、华为/中兴 OMCI ME 332/Test/Reboot 与实时 SFF-8472 光功率回填 `ANI-G` + ME 350 原厂默认值、10G-EPON 静默发现恢复、EN7572 单槽校准自动借用与空表防过驱、IPTV QoS 与不支持模式防误切拦截）+ `airoha-pond`/`airoha-pon-debug`/PON 诊断页 + `br-iptv` & `rtp2httpd` |
| **透明代理、去广告与 512MB 内存** | 无 Honk / Lucky / AWAvenue | 原生集成 `honk`（`v0.1.0-beta.8` + `doona-lite 0.1.0-rc.10`）+ `luci-app-honk` + `honk-ppe-gate.sh` + `sb/sb-bonk/sb-honk`（cgroup `high=max / max=288M` + jemalloc `narenas:1,tcache_max:4096`）、**AWAvenue 秋风广告规则**（`No.Unwelcome`，零常驻进程 dnsmasq 整合 + 白名单与原子校验）、`lucky` + `luci-app-lucky`、`ddns-scripts-cloudflare`、`zram-swap`、停空转 `ttyd`、删 `ovpn`/内置默认关闭的 `tailscale`（`GOMEMLIMIT=48MiB` + 96MiB 硬上限） |
| **LuCI 主题与硬件观测** | 默认 Bootstrap，缺三温/分核 CPU/NPU 看板 | 自动追踪最新 **MaoFan（猫点饭）** Release（编译时拉取最新 tag，当前上游 `v1.3.6`）并设为默认 + **Vantage** & **Footstrap** + **[Enceka/luci-app-airoha-npu](https://github.com/Enceka/luci-app-airoha-npu) v1.4.0**（中文硬件卸载驾驶舱与 CPU 调频）+ `/sbin/tempinfo`（三温，与主页 CPU 温度口径统一）+ `/sbin/cpuusage`（4 核实时） |
| **CI/CD 流水线** | 官方按目标构建 | `build-zn504.yml` 单次全量产出 16 款 AN7581 PON 机型 + `.ccache`/`host*`/`tool*` 三合一缓存轮转 + Rust `download-ci-llvm=false` & `AArch64;X86` 裁剪（冷编提速 ~75%）+ 中文 Release 摘要块与成对 `Revert` 自动抵消 |

### 1. Airoha 内核定制补丁（`target/linux/airoha/patches-6.18/`，共 16 个，另含通用 6.18 补丁）
* **`902-mtd-spinand-skyhigh-workaround-premature-ready-bit.patch`**：修复 SkyHigh SPI-NAND 提前拉高就绪位导致的读写异常（通用层另含 `709-02` DSA untag-PVID 网桥 VLAN 流表精确匹配修复、XTX C 系列 SPI-NAND 4-bit ECC 修复与 `835-06` `ledtrig-netdev` 断链防残留闪烁）。
* **`745-net-pcs-airoha-extend-manual-rx-calib-to-E2-silicon.patch`**：将 AN7581 PCS 手动 RX 校准扩展至 **E2 步进芯片**，消除冷启 RX 卡死。
* **`746-net-dsa-mt7530-pre-deassert-phy-reset-gpios-before-mdio-scan.patch`**：在 MT7530 MDIO 扫描前预先释放子 PHY `reset-gpios`（并已移除易引发 AN7581 内置 GSW PHY GICv3 63 中断卡死 `NO-CARRIER` 的 `131` 补丁及各板 DTS `gsw_phy` `interrupts`）。
* **`940-05-udp-fraglist-propagate-dsfield-and-hop-limit.patch`**：UDP GRO fraglist 分段保留 DSCP / ECN 与 Hop-Limit（PR #74）。
* **`940-06-ipmr-validate-gso-mtu.patch`**：IPv4 组播路由转发校验 GSO MTU（PR #76）。
* **`952-net-airoha-wire-rxcsum-feature-in-set-features.patch`**：打通 `airoha_eth` `NETIF_F_RXCSUM` 真开关（联动 `REG_GDM_FWD_CFG` 硬件校验掩码与软件回退），配合运行时 `ethtool -K eth0 rx off` 彻底根治挂接内置 MT7530 交换机的 `eth0` 误杀合法 TCP 帧丢包（`pon0` 与 `lan1` 仍保持硬件校验卸载）。
* **`953-net-airoha-reuse-skb-dev-on-scattered-rx-fragments.patch`**：修复 `airoha_qdma_rx_process()` 在分片 RX 续描述符 `msg1 == 0` 时静默丢包的问题（保留穿插 PON 控制帧优先级，续片解析失败时复用 `q->skb->dev`）。
* **`998-05-net-pcs-airoha-propagate-config-errors.patch`** & **`998-06-net-pcs-airoha-recover-hsgmii-rx-lock.patch`**：Airoha PCS 配置错误传播与 2.5G HSGMII RX 失锁自动恢复（PR #68）。
* **`998-08-net-airoha-share-fallback-mac-base-across-gdms.patch`**：无出厂 MAC 分区（全 `0xff`）的裸板在同控制器多 GDM 间共享随机 OUI 前 3 字节，避免触发 `-EINVAL` 导致硬件转发被禁用。
* **`998-14-net-airoha-fix-ipv6-wed-and-bridge-smac.patch`**：修复 IPv6 WED 卸载与网桥源 MAC（SMAC）处理。
* **`998-15-net-airoha-ppe-sync-mtu-and-updmem-across-all-ppes.patch`**：跨全部 PPE 实例同步 MTU 与 UPDMEM。
* **`998-16-net-airoha-wed-fix-ser-irq-and-wdma-restart.patch`**：保留 SER 期间 `MT_INT_MCU_CMD` 透传与 WDMA `RX_INFO{1,2,3}_PRERES`，修复 `mtk_wed_tx_ring_setup()` 环基址覆盖与 WDMA 重启。
* **`998-17-net-airoha-ppe-dynamic-ipv6-smac-updmem.patch`**：为 IPv6 802.1Q VLAN 子接口动态分配 PPE `UPDMEM` `smac_id` 并跨 PPE 同步（PR #158）。
* **`999-05-net-airoha-honor-flow-priority-and-htb-tx-qid.patch`**：打通通用补丁 `708` 的 `FLOW_ACTION_PRIORITY` → PPE 硬件队列 `AIROHA_FOE_QID`（不篡改线速 DSCP/ECN，且不影响 Wi-Fi WED 表项），并在 PON 数据帧及 HTB offload 叶队列（`txq >= 32`）保留 `skb->priority % 8`，使硬转发流与 CPU/Honk/DNS 流量共享同一套 QDMA 8 队列调度器。
* **`999-06-net-airoha-prevent-GDM3-4-MBI-TX-deadlock-on-link-down.patch`**：在 GDM3/4（2.5G 口）执行 `Link Down` 或 XFI PCS 复位前，通过通道使能掩码门控 GDM TX 通道并等待 `MBI_TX_BUSY` 排空，根治活跃流量 / PPE 硬件转发期间断链或下联重启导致的 2.5G 口 TX 永久硬件死锁（源自上游 [pbs05/ponwrt#169](https://github.com/pbs05/ponwrt/pull/169)，并加固双 NBQ 共享 GDM4 并发检查及本仓 `998-05/06` 错误传播与失锁恢复兼容）。

### 2. FullCone NAT 全栈支持（内核 + `libnftnl` + `nftables` + `fw4`）
* 新增 `target/linux/generic/hack-6.18/982–985`（BCM FullCone NAT 支持、nftables 接入、未确认 NAT 元组预留、期望提前预留），配套 `package/libs/libnftnl/patches/002`、`package/network/utils/nftables/patches/103`、`firewall4/patches/001`，以及 **`fullconenat-nft/patches/012-hash-tuple-and-batched-gc.patch`**（`O(1)` 哈希元组索引 + 32 步有界检查 + 64 条分批 GC 与 `cond_resched()`，根治高并发 UDP 扇出下全局自旋锁软中断风暴与看门狗重启）。
* `firewall.config` 默认保持 `flow_offloading=1`、`flow_offloading_hw=1`、`fullcone=0`、`packet_steering=0` 以优先保障稳定硬件直转，需要时可在防火墙界面按需开启 FullCone。

### 3. 内核配置、DTS、板级与基础系统改动
* **内核配置（`target/linux/airoha/an7581/config-6.18` & `an7583/config-6.18`）**：
  * 关闭 `kmod-crypto-hw-eip93` 与 `cryptodev` 避免 DMA 刷脏和优先级倒挂，开启 `CONFIG_CRYPTO_AES_ARM64` / `CONFIG_CRYPTO_AES_ARM64_BS` / `CONFIG_CRYPTO_AES_ARM64_NEON_BLK` 等主线 ARM64 NEON 位切片 AES（全面替代 `aes-generic`）；
  * 开启 `CONFIG_WATCHDOG_SYSFS=y`（配合 `procd/patches/001-watchdog-clamp-default-to-device-limit.patch` 自动对齐 AN7581 28s 硬件看门狗上限）；
  * 开启 `DEBUG_INFO_BTF`、`DEBUG_INFO_BTF_MODULES`、`MODULE_ALLOW_BTF_MISMATCH`、`KPROBES`、`BPF_EVENTS`、`nfnetlink_queue`、`veth` 供 Honk eBPF 使用。
* **DTS 与板级脚本**：微调 `an4475-g2` / `hg5585f-ct` / `hm2004-du` DTS 与 `an7581.mk`，全系列 AN7581 内置 GSW PHY 移除 `interrupts = <1..4>` 统一使用 `phylib` 轮询；新增 `07_an7581_bsp_wifi_mac`（preinit 阶段预读 BSP Wi-Fi MAC）、`01_leds` 补全与 `99-hg-lan1-led`（幂等迁移 LAN1–4 LED 规则）；删除旧版 `target/linux/airoha/an7581/base-files/etc/init.d/mt7916_affinity` 统一并入 `files/` 调优体系；内置 `kmod-regulator-userspace-consumer=y` 防止 Nokia XG-040G-MD 等 `regulator-output` 机型开机 ~34s USB 断电。
* **基础包定制**：调整 `config_generate`、`sysupgrade`、`autocore`、`cpufreq`（默认 `ondemand` 按需变频且幂等不覆盖用户设置）、`firewall.config`、`dropbear.init`、`ppp.sh`，并新增 `rpcd/patches/133-rpcd-async-scan.patch`（Wi-Fi 异步扫描防界面阻塞）。

### 4. Wi-Fi (`mt76`)、`firewall4` 与运行时统一调优栈
* **`mt76` 补丁**：新增 `137-mt7915-npu-allow-ser-restart.patch`（取消 SER 后 NPU 永久置 `retired=true`）与 `138-mt7915-backport-upstream-ser-ps-and-reset-fixes.patch`（回移上游 SER / `PS_SYNC v2` 与 L2 全复位对称恢复），并在条件目录 `patches-airoha/`（仅 `pbs05/mt76` + 98K NPU 固件生效）新增 Enceka 的 `146-mt7916-release-split-98k-amsdu.patch`（即时释放被 PPE 拆分的 98K 以太网 A-MSDU 子帧消除尾延迟）与 `147-mt7916-keep-rx-translation-on-secondary-stop.patch`（停止 5GHz 副 PHY 时保持 2.4GHz 共享硬件帧头转换与 PPE 上行卸载）。
* **`firewall4` 补丁（`001–007`）**：除 FullCone（`001`）外，新增 Honk PPE 卸载门控（`002`）、排除 L3 TUN 接口（`003`）、网桥流表 Wi-Fi 卸载与控制面旁路（`004`）、硬件卸载设备过滤加固防单口故障引发整表降级（`005`）、`macvlan` 下层口流表支持（`006`）以及网桥流表仅在 `flow_offloading_hw=1` 启用并做 `nft -c` 逐口降级探测（`007`）；配套热插拔脚本 `55-fw4-offload-check`、`50-fw4-bridge-reload`、`55-fw4-pppoe-reload` 与 `/usr/libexec/fw4-offload-check.sh`，确保 PPPoE 重拨或网桥变化后 `flowtable ft` 与 `flags offload` 持续生效。
* **Wi-Fi 固件与免配置校准**：内置 `SingleSKU.dat`、`l1profile.dat`、`mt7916-sku*.dat`、`en7581_npu_{data,rv32}.bin` 及 `10-mt7916-an-eeprom` / `mt7916-an-eeprom` 自动提取校验 `factory` 校准数据。
* **统一中断亲和与网络/内存调优**：
  * `99-custom-settings` 默认禁用上游 `airoha-irq-affinity` 与 `ponwrt-net-tune` 避免规则冲突，统一由 `/usr/libexec/ponwrt-net-tuning.sh` + `/usr/libexec/mt7916-cpu-affinity.sh`（配合 `98-ponwrt-tuning`、`98-ponwrt-net`、`99-mt7916-cpu-affinity` 热插拔）接管；
  * 对白名单机型（含 `hg5585f-*`、`hg5385f-*`、`zn515xg-d`、`hm2004-du`）实施全 bank `airoha_eth.0~3`/`4~7` 与 `mt7915e`/NPU/PON 4 核零撞核隔离，并对 `phy1-ap0` 精准启用 `rps_cpus=3`；
  * 按整机内存自动分档缩放 Socket/TCP 缓冲（`256MB → 2MB`、`512MB → 4MB`、`1GB+ → 8MB`），配合 `99-ponwrt-optimized.conf`（`bbr + fq_codel`、`tcp_orphan_retries=2`、`vm.swappiness=10`、`netdev_max_backlog=4096`、`nf_conntrack_max=32768`、`nf_conntrack_tcp_be_liberal=1`）、`honk-ppe-gate.sh` 对 `daens` 命名空间同步注入 `tcp_orphan_retries=2` 防止透明代理 `LAST_ACK` 孤儿堆积、`eth0 rx off`、`pon0 gro on`（`rx-gro-list off`）、`hostapd` `oom_score_adj=-500`、SSDP/WSD 组播 `NOTRACK`、禁用 `br-lan` IGMP Snooping 保护 mDNS/HomeKit、局域网 NTP 重定向与 `30-sidestore.nft`；
  * 预置 `kmod-sched-ets`、`tc-tiny` 与**默认关闭**的原生硬件 QoS 助手（`/usr/libexec/airoha-hwqos.sh` + `/etc/config/airoha_hwqos` + `airoha-hwqos` 服务/热插拔）：仅用主线 HTB/ETS offload 对 T-CONT 通道做上行 TRTCM 整形与 `2SP+6WRR` 队列调度，通过独立 `inet airoha_hwqos` 表（priority `-5`、`ct original proto-dst` 双向匹配、排除 `br-iptv`、只做奇数 prio 7/5/3 提权不做降级）与 `honk-ppe-gate.sh` 无缝共存且不引入任何自研内核模块。

### 5. PON 链路自愈、OLT 兼容与 IPTV 1302 根治（`patches/01–17`）
* **`patches/01–17`（通过 `scripts/customize.sh` 的 `apply_feed_patch` 容错应用）**：
  * `01`：EN7572 EPON 激光冷启动采样防抖保护；
  * `02`：LuCI 支持切换 24 字节 LOID 补零方向并直显 16 进制 Wire Bytes；
  * `03`：IPTV Error 1302 根治——强制组播口关闭 MAC 学习（`learning=0` + `isolate=1`）并锁定上游 BNG 静态 FDB，防止单线复用下组播翻转覆盖业务表项；
  * `04`：LuCI 刷机断连等待修复；
  * `05`：XG-PON `O5` 稳态 `RX MBI FIFO overrun` 自愈（持续 >5s 且累计 >=10 次自动 `restart_mac`，带 60s 冷却与 `xgpon_rx_overrun_recovery` 参数开关）；
  * `06`：MaoFan 采集器零正则 conntrack 快路径补丁（上游已重构时自动检测并安全跳过）；
  * `07`：保留 OLT 下发的全部 CTC OAM VLAN 实例（上限 32 条）；
  * `08`：华为 GPON/XG-PON OLT 私有 OMCI ME（`0xfff9`/`0xffb1`/`65330`/`65346`）与 `ANI-G` 实例 `1` 响应兼容；
  * `09`：XG-PON `O5` 稳态测距 ACK 修复，根治上游 O5 误触发 Deactivate 掉线回归；
  * `10`：硬件组播 GEM 接收门控（`multicast_gem_rx`，默认 `auto` 并通过 `netdev_walk_all_upper_dev_rcu()` 自动感知上层 `br-iptv` + `rtp2httpd` 活跃组播，无组播播放时硬件级关闭组播帧接收降噪）；
  * `11`：华为 OLT 扩展 OMCI Create 与 PM ME 兼容补强；
  * `12`：`luci-app-iptv` 硬件组播门控开关与 IPTV QoS 增强；
  * `13`：在 `airoha-xpon` 模式切换入口直接拒绝未实现的 `gpon` 与 AN7581 上会触发重启的 `epon-1g`（返回 `-EOPNOTSUPP`），防止误切引发整机复位；
  * `14`：合入 OpenONU 最新 OMCI ME 332 增强安全认证（含 `AUTO` 模式下未写入 `OLT-G` 时按 G.988 优先 HMAC-SHA-256）、ANI-G/ONU-G Test、ONU-G Reboot 与华为/中兴 OLT 兼容；
  * `15`：10G-EPON 静默 Discovery 连续 30 次无 OLT 响应时自动触发 burst recovery（上游 `openwrt-pon-drivers` PR #23）；
  * `16`：EN7572 单槽校准机型自动借用有效 A2/A0 BOB 校准表（根治 107mA 激光器过驱与 `-40.00 dBm` 读数异常），双槽全空时交由 MD32 自管模拟默认值（上游 PR #7/#5）；
  * `17`：OMCI `ANI-G Get` 与 `ANI-G TEST` 接入 `/sys/kernel/debug/airoha-xpon-<pon>/frontend` 实时 SFF-8472 光模块遥测（含 I2C `error != 0` 与全 `0xffff` 异常防御），并补齐华为 ME 350 原厂 HG8010H/HG8321R 默认值（Attr 7 = `0x01` 等）。
* **PON 运维与 IPTV 代理**：新增 `airoha-pond`、`/usr/libexec/airoha-pon-debug`（无 `flowtable ft` 时安全跳过）、PON 诊断 LuCI 页面（`view/pon/diagnostics.js`）、`/usr/sbin/backup-fiberhome-pon.sh` & `restore-fiberhome-pon.sh`、`/etc/sysupgrade.conf` 白名单（保护 `/etc/config/pon`、Honk 等配置升级不丢失）；预置 `br-iptv`（`pon0.45` + `pon0.50`）与 `rtp2httpd`（监听 `4022`、4MB UDP 缓冲、内置 `/www/iptv.m3u` 并由 `95-iptv-m3u-ip` 随 LAN IP 自动同步）。

### 6. 透明代理、去广告、内网穿透与 512MB 内存工程
* **Honk eBPF 透明代理**：原生集成 `package/honk`（`v0.1.0-beta.8` + `doona-lite 0.1.0-rc.10`）、`package/luci-app-honk`、`package/luci-lib-daeuniverse`、`/usr/libexec/honk-ppe-gate.sh`（按 mark 门控防止劫持流被 PPE 误接管）及 `/usr/bin/sb`、`sb-bonk`、`sb-honk` 快捷运维脚本。
* **AWAvenue 秋风广告规则（Dnsmasq）**：内置 `No.Unwelcome` 基线规则（`/usr/share/awavenue/`）、白名单 `/etc/awavenue-whitelist.txt` 与维护脚本 `/usr/libexec/awavenue-ads.sh`；零新增常驻进程，经 `dnsmasq --test` 原子校验后生效（失败自动回滚）。
* **512MB 内存精细治理**：在 `honk.init` 与 `ponwrt-net-tuning.sh` 中将 `honk` 父/子 cgroup 统一设为 `memory.high=max`、`memory.max=288 MiB`（消除软限流引起的 ZRAM 换页抖动，同时保留硬 OOM 保险丝防拖垮整机），并将 `honk-core` jemalloc 收紧为 `narenas:1,tcache_max:4096`；默认停用空转 `ttyd` 开机自启（保留 LuCI 入口按需开启）、关闭闲置 `kmod-ovpn-backports`；内置默认关闭且不开机自启的 `tailscale` 及 LuCI 社区管理界面（配合 `GOMEMLIMIT=48MiB`、`GOGC=50`、cgroup `memory.high=max` / `96MiB` 硬上限、首次勾选自启修复及 `fw4` TUN 排除护栏，按需一键启用）。
* **常用服务预装**：原生集成 `package/lucky` + `package/luci-app-lucky`、`ddns-scripts-cloudflare`、`zram-swap` (`lzo-rle`)、`luci-app-diskman`、`kmod-sched-ets`、`tc-tiny`、uHTTPd `443` HTTPS 监听、`kmod-mtd-rw`、`ethtool`、`iperf3`（已移除无对应 feed 源的无效死配置 `luci-app-hqos`；CPU 调频与持久化已统一由 `luci-app-airoha-npu` 接管，移除冲突的 `luci-app-cpufreq`）。

### 7. LuCI 主题与硬件遥测观测
* **MaoFan（猫点饭）自动追踪最新正式版**：`scripts/customize.sh` 自动从 `huladabang/luci-theme-maofan` 拉取最新 `v*.*.*` Release Tag（当前上游 **`v1.3.6`**，原生支持 Airoha AN7581 光口状态、收发光功率与光模块温度显示，统一三源流量账本并增强硬件卸载/桥接 WAN 流量统计与大连接数 CPU 占用）并集成 `maofan-data`、`maofan-stun`、`luci-theme-maofan`、`luci-app-maofan` 设为默认主题。
* **多主题可选**：内置完整的 **Vantage** 主题与仪表盘（`files/www/luci-static/vantage*`、`luci.vantage` ucode RPC）以及 **Footstrap** 主题（`luci-theme-footstrap`）。
* **硬件状态面板**：升级集成 **[Enceka/luci-app-airoha-npu](https://github.com/Enceka/luci-app-airoha-npu) v1.4.0**（+ `luci-i18n-airoha-npu-zh-cn` 中文包：支持终端流量走向/芯片端口双模式 SVG 拓扑、PPE 单流实时速率下钻、MT7916 98K NPU 固件识别、DT `reserved-memory` 解析、CDM4/WDMA 多频无线子卡、静态缓存低开销与 CPU 调频/PLL 超频）、`/sbin/tempinfo`（三温）以及 `/sbin/cpuusage`（4 核 200ms 实时分核占用）。

### 8. CI/CD 构建流水线增强
* 工作流 [build-zn504.yml](.github/workflows/build-zn504.yml) 基于 Ubuntu 24.04，采用 `.ccache` + `staging_dir/host*` + `tool*` 三合一缓存及 `cache-rollover` 旧世代缓存自动轮转；`scripts/customize.sh` 禁用上游 Rust `download-ci-llvm`（避免 404）并将 host Rust LLVM 后端裁剪为 `AArch64;X86`（冷编耗时缩短 ~75%），单次自动编译、校验并归档全部 16 款 AN7581 PON 机型镜像；发布阶段支持优先读取提交中的中文 `<!-- release-notes -->` 摘要块并自动抵消成对 `Revert` 提交。

---

## 三、刷机与源码编译要点

### 保留配置命令行升级（推荐，切勿加 `-n`）
> 上传必须带 `-O`（OpenWrt Dropbear 默认无 SFTP），请先根据设备型号核对下载的 `.itb` 文件名及 `.sha256` 校验值。

```bash
scp -O <firmware-name>-squashfs-sysupgrade.itb root@192.168.1.1:/tmp/sysupgrade.itb
ssh root@192.168.1.1 "sysupgrade -T /tmp/sysupgrade.itb"
ssh root@192.168.1.1 "/sbin/sysupgrade /tmp/sysupgrade.itb"
```

Web 升级可在 **系统 -> 备份/升级** 上传对应机型的 `-squashfs-sysupgrade.itb` 并保持勾选 **保留配置**；救砖可通过 U-Boot Web 刷入对应机型的 `-initramfs-recovery.itb`。

### 可选：原生硬件 QoS（`airoha-hwqos`，默认关闭）

> [!NOTE]
> **HG5585F-CT 实机压测验收与设计边界**
> - **默认关闭**：`/etc/config/airoha_hwqos` 中 `enabled='0'`；未启用时内核补丁 `999-05` 与原行为严格等价。
> - **实测收益（50M 签约上行实测稳态均值 ~56 Mbps，设 `upload_mbit=48`）**：`HTB` 与 `ETS` 均成功 `offloaded`（`QDMA1_CHAN_QOS_MODE: 0x11111111 → 0x11111131`），与 PPE 硬件转发及 Honk 共存零掉线、下行 `557~869 Mbps` 零损；满载 16 并发上传下，上行响应度由 **`81 RPM` (`736 ms`) 提升 4.36× 至 `353 RPM` (`170 ms`)**，HTTP loaded 延迟由 **`2.10 s` 骤降 81.5% 至 `388 ms`**，Q7 严格优先 ICMP 全程稳定在 **`p50=8.4 ms / p95=9.7 ms`**。
> - **`upload_mbit` 校准要点**：运营商 BRAS 突发令牌桶会拉高测速仪前 1–2 秒读数，请按 **15–20 秒稳态上行均值的 `85%~90%`** 设置（例如稳态 ~56 Mbps 设 `48`；设 `58` 会溢出回 BRAS 失去整形意义）。
> - **为何保持 QDMA1 `WRED` 默认关闭**：实机在 4K SRAM 池 QDMA1 上分别验证了 `0.8%~14.9%`（QDMA0 同款）与 `0.4%~3.1%` 极温和 WRED，均因单 FIFO 流盲随机丢包误杀新建连接的 TCP SYN（触发数秒 RTO 重传，响应度跌至 `45~47 RPM`）；因此保持 `TXQ_CNGST=0xE00700FA` 与 `DYN_QUEUE_THR=0x08000020` 原厂默认阈值，依靠跨队列硬件隔离（`prio7_dport` / `prio5_dport` / 可选 `prio3_dport`）获得最佳低延迟体验。
> - **安全红线**：若业务 T-CONT 落在 **QDMA 通道 0**（与 OMCI/OAM 共享），脚本默认拒绝整形；**`prio7_dport`（SP）请仅放 DNS/NTP/ICMP 等极低带宽控制流量**，切勿填入 HTTP/BT/网盘等大流量端口以免饿死默认队列；开启前已绑定 PPE 的长连接保持原队列直到老化重建。

```bash
# 启用示例（以稳态上行 ~55 Mbps 设 48 Mbit/s 为例）
uci set airoha_hwqos.main.enabled=1
uci set airoha_hwqos.main.upload_mbit=48
# 可选：为游戏/语音等中低速率交互端口单独分配 WRR 队列 3
# uci set airoha_hwqos.main.prio3_dport='27015-27050'
uci commit airoha_hwqos
/usr/libexec/airoha-hwqos.sh start
/usr/libexec/airoha-hwqos.sh status

# 一键回退
/usr/libexec/airoha-hwqos.sh stop
uci set airoha_hwqos.main.enabled=0
uci commit airoha_hwqos
```

### 源码编译（Ubuntu 22.04 / 24.04）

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

输出目录位于 `bin/targets/airoha/an7581/`。

---

## 四、致谢 (Acknowledgements)

- **[pbs05/ponwrt](https://github.com/pbs05/ponwrt)**：上游源码底座与 Airoha AN7581/AN7583 驱动基础。
- **[Enceka/ponwrt](https://github.com/Enceka/ponwrt)**（[pbs05/ponwrt#140](https://github.com/pbs05/ponwrt/pull/140)）：AN7581 Wi-Fi 上行 PPE `IB2_FAST_PATH` 修复、缓存流重绑定状态重置、WED v1 `txfree_tbit` 中断掩码、QDMA0 硬件 WRED 与 98K NPU 双核 RX 交接访存排序（`pipeline_order`）修复。
- **[excelwang](https://github.com/excelwang)**（[pbs05/ponwrt#60](https://github.com/pbs05/ponwrt/pull/60)、[#66](https://github.com/pbs05/ponwrt/pull/66)、[#68](https://github.com/pbs05/ponwrt/pull/68)、[#74](https://github.com/pbs05/ponwrt/pull/74)、[#76](https://github.com/pbs05/ponwrt/pull/76)、[#78](https://github.com/pbs05/ponwrt/pull/78)、[#93](https://github.com/pbs05/ponwrt/pull/93)）：UBI 升级卷非空校验、QDMA TX 环满重试头部保护与软件丢包计数修复、Airoha PCS 错误传播与 2.5G HSGMII 失锁恢复、UDP GRO fraglist DSCP/TTL 传递、IPv4 组播 GSO 分段 MTU 校验、PSE 预留页显式写修复及 Nokia XG-040G-MD `lan1` LED 规则。
- **[shb110119](https://github.com/shb110119)**（[openwrt-pon-userspace#14](https://github.com/pbs05/openwrt-pon-userspace/pull/14)）& **[yomiel-s](https://github.com/yomiel-s)**（[openwrt-pon-userspace#17](https://github.com/pbs05/openwrt-pon-userspace/pull/17)）：CTC OAM 全量 VLAN 实例保留与华为 OLT 私有 OMCI ME / `ANI-G` 兼容修复。
- **[LazuliKao / qwe-qaq](https://github.com/qwe-qaq)**（[pbs05/ponwrt#123](https://github.com/pbs05/ponwrt/pull/123)）：FiberHome AN4475-G2 `u-boot,env-redundant-bool-layout` 与 `spi_nand` ECC 引擎对齐修复。
- **[lurenjia1213](https://github.com/lurenjia1213)**（[pbs05/ponwrt#169](https://github.com/pbs05/ponwrt/pull/169)）：AN7581 GDM3/4 2.5G 口 `Link Down` 与 XFI PCS 复位导致的 MBI TX 永久死锁根因定位与修复补丁。
- **[huladabang/luci-theme-maofan](https://github.com/huladabang/luci-theme-maofan)**：MaoFan（猫点饭）LuCI 主题与统计仪表盘组件。
- **[OpenONU/OpenONU](https://github.com/OpenONU/OpenONU)**（含原 [OpenONU/AN758x](https://github.com/OpenONU/AN758x)）：`nft_fullcone` `O(1)` 哈希元组索引与分批 GC（`012`）、XG-PON `O5` 测距 ACK 修复（`09`）、硬件组播 GEM 门控与 IPTV QoS（`10`/`12`）、华为/中兴 OMCI ME 332/Test/Reboot 扩展（`11`/`14`）、SkyHigh & XTX C 系列 SPI-NAND 修复、`airoha_eth` 分片 RX 续描述符复用 `q->skb->dev` 防静默丢包（`953`）、`procd` 看门狗 28s 对齐、`en7581_pci_disable` 原子上下文防睡眠（`609-03`）、AN7581 E2 芯片 PCS 手动 RX 校准（`745`）、MT7530 扫描前释放 PHY 复位（`746`）、无 MAC 分区共享随机 OUI 兜底（`998-08`）、`firewall4` `macvlan` 下层口流表支持（`006`）以及 host Rust LLVM 目标裁剪（`AArch64;X86`）。
- **[ztb666ai/Actions-OpenWrt-AN758X](https://github.com/ztb666ai/Actions-OpenWrt-AN758X)**：AN7581 内核 ARM64 NEON 位切片 AES 配置、聚合 PON 光模块温度的 `/sbin/tempinfo`、多核 CPU 使用率采集 `/sbin/cpuusage` 与 `patch-luci-cpuusage.sh`，以及 `kmod-regulator-userspace-consumer` 防 `regulator-output` USB 断电参考。
- **[1018ji/build-ponwrt-daily](https://github.com/1018ji/build-ponwrt-daily)** & **[legna05](https://github.com/legna05)**：CI Ccache 与工具链缓存架构实践。
- **[LeoooChen/PonWRT-TYFZA1](https://github.com/LeoooChen/PonWRT-TYFZA1)** & **[Kahen/PonWrt-CI-UBI](https://github.com/Kahen/PonWrt-CI-UBI)**：网络缓冲/流卸载参考、SoC 温度 RPC 与分区工具经验。
- **[NNdroid](https://github.com/NNdroid)** & **[oenhu](https://github.com/oenhu)**：激光防抖/LOID 补丁及网口优化参考。
- **[Enceka/luci-app-airoha-npu](https://github.com/Enceka/luci-app-airoha-npu)**：v1.4.0 独立演进版 Airoha AN7581/AN7583 硬件卸载实时驾驶舱、PPE 单流追踪、MT7916 98K NPU 固件识别与中文翻译。
- **[daeuniverse/honk](https://github.com/daeuniverse/honk)**、**[stackia/rtp2httpd](https://github.com/stackia/rtp2httpd)**、**[rchen14b/luci-app-airoha-npu](https://github.com/rchen14b/luci-app-airoha-npu)**、**[VizzleTF/luci-theme-footstrap](https://github.com/VizzleTF/luci-theme-footstrap)**、**[ImmortalWrt](https://github.com/immortalwrt/immortalwrt)** & **[OpenWrt](https://github.com/openwrt/openwrt)**。
