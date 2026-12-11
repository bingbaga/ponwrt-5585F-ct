# HG5585F-CT（AN7581）双 NPU 固件、热加载 AMP Stub 与隧道卸载证据文档

> 记录日期：2026-12-10  
> 目标设备：`ponwrt`（`FiberHome HG5585F CT`，WAN `lan1`=`192.168.199.100`，LAN `br-lan`=`192.168.99.1`）  
> 代码分支：`exp/npu-custom-fw`（基线 `master@6143fbec53`，Stage-0 初始提交 `8b94be9aba`，uncached 别名修复提交 `96e7f49dfb`）  
> 原则：本文档仅记录**实际观测到的寄存器读数、抓包结果、固件反汇编、源码行号与构建日志**；对尚未跑实测的项目在末尾第 9 节单列说明，不混淆实测与推论。

---

## 1. 证据一：NPU 8 核真实分工与 Core 4/5/6 空闲实测

### 1.1 实机寄存器观测（`ponwrt`，原厂 98K MT7916 RX-only 固件）
只读复现命令：
```sh
ssh ponwrt 'for i in 0 1 2 3 4 5 6 7; do printf "Core%d: BASE=%s PC=%s WDT=%s\n" $i $(devmem $((0x1ec06020+i*4))) $(devmem $((0x1ec05000+i*0x100))) $(devmem $((0x1ec10100+i*0x100))); done'
```
实测输出：
```text
Core0: BASE=0x84000000 PC=0x84000102 WDT=0x00000001  # Mailbox 控制核（空闲待命，中断唤醒）
Core1: BASE=0x84000000 PC=0x84007D98 WDT=0x00000000  # 活跃：MT7916 5GHz RX 流水线
Core2: BASE=0x84000000 PC=0x84008DC6 WDT=0x00000000  # 活跃：MT7916 5GHz RX 后段 (npu_offload_5G_2)
Core3: BASE=0x84000000 PC=0x8400533A WDT=0x00000000  # 活跃：MT7916 2.4GHz RX (core3_wifi_init_wrapper)
Core4: BASE=0x84000000 PC=0x84000102 WDT=0x00000000  # 100% 空闲
Core5: BASE=0x84000000 PC=0x84000102 WDT=0x00000000  # 100% 空闲
Core6: BASE=0x84000000 PC=0x84000102 WDT=0x00000000  # 100% 空闲
Core7: BASE=0x84000000 PC=0x840003B2 WDT=0x00000000  # 活跃：98K 公共辅助主循环 (core7_main)
```

### 1.2 二进制固件与驱动源码交叉证据
- **Linux 6.18.60 `drivers/net/ethernet/airoha/airoha_npu.c`**：
  - `REG_PC_DBG(_n)` = `0x305000 + (_n) * 0x100`（加基址 `0x1e900000` 即 `0x1ec05000 + n*0x100`）
  - `REG_CR_BOOT_TRIGGER` = `0x306000`（`0x1ec06000`）
  - `REG_CR_BOOT_CONFIG` = `0x306004`（`0x1ec06004`）
  - `REG_CR_BOOT_BASE(_n)` = `0x306020 + (_n << 2)`（`0x1ec06020 + 4n`，每核独立启动向量）
- **本仓库固件 `package/firmware/airoha-en7581-mt7916-npu-firmware/files/en7581_MT7916_npu_rv32.bin`**：
  - 偏移 `+0x24..+0x70` 读取 `mhartid` 分发 8 核；偏移 `+0x102` 为 16 位 RV32C 指令 `0xa001`（`c.j 0` 原地死循环）。
  - 符号表证实 5GHz 双核快流水线（`npu_offload_5G_2`，配合 `package/kernel/mt76/patches/135-mt76-mt7915-npu-98k-fast-pipeline-and-cacheable-rx.patch` L4-L7）、2.4GHz（`core3_wifi_init_wrapper`）、Core 7 辅助循环（`core7_main`）。
  - 符号表同时包含原厂 NPU 隧道卸载字符串：`npu_tunnel_offload_common_op`、`npu_tunnel_offload_fragment_op`、`npu_tunnel_offload_reassemble_v4/v6`、`tunnel_mail_npu_store_srv6_hdr`、`set vxlan mtu %d`，印证原厂 SDK 亦是在 NPU 而非纯 PPE 中实现 VXLAN/SRv6 隧道处理。

---

## 2. 证据二：QDMA0/QDMA1 硬件环与 `RX16 ~ RX20` 未绑中断实测

### 2.1 Linux 6.18.60 源码证据（`drivers/net/ethernet/airoha/airoha_eth.h` L505-L512）
```c
#define RX_IRQ0_BANK_PIN_MASK   0x839f      // RX 0..4, 7..9, 15
#define RX_IRQ1_BANK_PIN_MASK   0xffe00000  // RX 21..31 (bit 16..20 全部为 0)
#define RX_IRQ2_BANK_PIN_MASK   0x20        // RX 5
#define RX_IRQ3_BANK_PIN_MASK   0x40        // RX 6
```

### 2.2 `ponwrt` 实机 4 个 IRQ Bank 寄存器实测
```text
QDMA0 Bank 0: IE0=0x839FFF33 IE1=0x839F839F IE2=0x00000000 IE3=0x00000000
QDMA0 Bank 1: IE0=0x00000000 IE1=0x00000000 IE2=0xFFE0FFE0 IE3=0xFFE00000
QDMA0 Bank 2: IE0=0x00200000 IE1=0x00200020 IE2=0x00000000 IE3=0x00000000
QDMA0 Bank 3: IE0=0x00400000 IE1=0x00400040 IE2=0x00000000 IE3=0x00000000
```
- `0xFFE0` 二进制为 `1111_1111_1110_0000`，低 5 位（`RX16 ~ RX20`）在全部 4 个 Bank 中均为 `0`，ARM64 NAPI 永不响应这 5 条高区 RX 环（此外低 16 环中 `RX10 ~ RX14` 亦未绑中断）。
- 同时扫描 QDMA1（`0x1fb56000`，`pon0` 未连光路时）：32 条 TX 环与 32 条 RX 环全部 `cpu == dma == 0` 闲置。

---

## 3. 证据三：运行期翻转 `REG_CR_BOOT_CONFIG` 不触发单核热复位（PoC-1）

在 `ponwrt` 运行期将 `REG_CR_BOOT_BASE(5)`（`0x1ec06034`）写入 `0x84500000` 并单独翻转 `REG_CR_BOOT_CONFIG`（`0x1ec06004`）bit 5（`0xFF -> 0xDF -> 0xFF`，不触碰 `REG_CR_BOOT_TRIGGER`）：
```text
After bit5=0: Core5 PC=0x84000102 Core1 PC=0x84007A56 Core3 PC=0x8400533A
After bit5=1: Core5 PC=0x84000102 (未跳转至 0x84500000，其余 7 核未受影响)
```
**结论**：`REG_CR_BOOT_BASE(n)` 仅在 `REG_CR_BOOT_TRIGGER`（`0x1ec06000`）集群启动时锁存。因此自定义固件**必须在 `airoha_npu_probe()` 写 `BOOT_TRIGGER` 之前配置 `BOOT_BASE`**，或通过开机载入的常驻 **AMP Stub** 实现运行期热切换。

---

## 4. 证据四：独立 QDMA TX 环跨 PSE 硬件直发（PoC-2）

在 `npu-binary` 未使用保留区 `0x84502000` 构造 2 槽标准 `struct airoha_qdma_desc`、`0x84503000` 构造 64 字节测试帧（EtherType `0x88b5`），通过空闲的 `QDMA1 TX31`（`0x1fb56de0`）敲响 `REG_TX_CPU_IDX(31)` doorbell：
```text
Saved QDMA1 TX31: base=0x83BB8000 blk=0x00000004 cpu=0x00000000 dma=0x00000000
Test 2a (fport=GDM4/9, lan1): desc0.ctrl=0x80000040 cpu=0x00000001 dma=0x00000001
  CDM2_TX: 0x00000000 -> 0x00000001 | GDM4_TX_OK: 0x000017C2 -> 0x000017C3
Test 2b (fport=GDM1/1, eth0): desc1.ctrl=0x80000040 dma=0x00000000
  CDM2_TX: 0x00000001 -> 0x00000002 | GDM1_TX_OK: 0x00000017 -> 0x00000018
Restored QDMA1 TX31: base=0x83BB8000 cpu=0x00000000 dma=0x00000000
```
- `QDMA1`（`CDM2`）成功跨 PSE Crossbar 向 `GDM4`（WAN 2.5G）与 `GDM1`（LAN 内部交换机）硬件直发，`desc.ctrl` 硬件置位 `DONE`（`BIT(31)`），`dmesg` 零告警。

---

## 5. 证据五：VXLAN（UDP/4789）硬件独占 Redirect 至 `QDMA0 RX16`（PoC-3）

### 5.1 A/B 对照实测
发送真实 96 字节 VXLAN 报文至 `192.168.199.100:4789`（`flags=0x08`, `VNI=1100 [0x00044c]`, 内层 MAC `02:00:11:22:33:44 -> 02:00:56:58:4c:4e`, EtherType `0x88b5`, payload `INNER-VXLAN-POC3-REDIRECT-OK!!!!`）：
- **基线（`VIP[0]` 关闭）**：`ponwrt` 上 `tcpdump -i any -nn udp port 4789` 正常捕获全部 VXLAN 包。
- **开启硬件引流**（`VIP[0]`: `0x1fb50304=0x12B50000`, `0x1fb50300=0x000000A9`；`CDM1_FWD_CFG 0x1fb50408=0x09000000` 指向 `RX16`）：
  - **ARM64 `tcpdump -i lan1 -nn udp port 4789`**：**`0 packets captured / 0 packets received by filter`**（证实为独占 Redirect，非 Mirror 复制）。
  - **`QDMA0 RX16 desc[0]`（`0x81654000`）**：
    ```text
    desc0+0x04 (ctrl) = 0x80000060  (DONE=1, 长度=0x60=96 字节精确吻合)
    desc0+0x08 (addr) = 0x815D4040
    desc0+0x14 (msg1) = 0x2B1E0000  (IP4=1, L4_VALID=1, SPORT=9 [GDM4/lan1], CRSN=0x1E [VIP命中])
    ```
  - **缓冲区 `0x815D4040` 逐字节核对**：
    - `+0x00 .. +0x31`：完整 50 字节外层 Eth + IPv4 + UDP(`0x12b5`=4789) + VXLAN(`08 00 00 00 00 04 4c 00`)；
    - `+0x32 (0x815D4072) .. +0x5f`：完整内层以太网帧及 ASCII `INNER-VXLAN-POC3-REDIRECT-OK!!!!`。

### 5.2 通用非 4789 多端口 VXLAN 对照 + NPU Core 5 亲读实测（PoC-3b）
在已刷入 `r43439-96e7f49dfb` 的 `ponwrt` 上，同时配置两条自定义非 4789 UDP 端口规则：`VIP[0]` = UDP dport **`8472`（`0x2118`）**、`VIP[1]` = UDP dport **`15889`（`0x3E11`）** 指向 `QDMA0 RX16`，并向 `192.168.199.100` 并发发送 3 个 UDP 包（8472/VNI=1100、15889/VNI=2200、以及未注册对照组端口 **15890**）：
- **ARM64 `tcpdump -i lan1 -nn 'udp port 8472 or udp port 15889 or udp port 15890'`**：
  ```text
  15:49:25.565439 IP 192.168.199.1.41565 > 192.168.199.100.15890: UDP, length 32
  1 packet captured (仅放行未注册端口 15890；8472 与 15889 均为 0 packets！)
  ```
- **由 NPU Core 5 亲自通过 `PEEK32` 从 uncached DRAM 别名（`0x42b62040` / `0x42b62840`）读出落盘报文**：
  ```text
  RX16[0]: ctrl=0x80000060 len=96 msg1=0x2B1E0000 buf=0x82B62040 (npu_unc=0x42b62040)
    +24=0x3E00113E (UDP dport=0x3E11=15889, len=62) | VXLAN flags=0x08, VNI=0x000898 (2200)
    +40..+57="GENERIC-VXLAN-PORT15889-"
  RX16[1]: ctrl=0x80000060 len=96 msg1=0x2B1E0000 buf=0x82B62840 (npu_unc=0x42b62840)
    +24=0x3E001821 (UDP dport=0x2118=8472,  len=62) | VXLAN flags=0x08, VNI=0x00044C (1100)
    +40..+57="GENERIC-VXLAN-PORT8472-V"
  ```
- **结论**：实机证实 AN7581 硬件可按任意自定义 UDP 目的端口精准独占引流到 NPU 环（完全不依赖 `4789`，不误伤相邻未注册 UDP 端口），且运行自定义固件的 NPU Core 5 可直接通过 `0x4xxxxxxx` uncached 别名零拷贝读取完整外层与内层载荷。

---

## 6. 证据六：零拷贝 `+50`（2 字节对齐）发包与两项实战硬坑（PoC-4）

直接把 `QDMA1 TX31` 描述符地址指向 `0x815D4040 + 50 = 0x815D4072`（仅 2 字节对齐，零 `memcpy`），长度 `60`（`0x3c`），`fport = GDM1 (1)`：
```text
Zero-copy +50 (0x815D4072) TX: desc0.ctrl=0x8000003C dma=0x00000001
  CDM2_TX: 0x00000002 -> 0x00000003
  GDM1_TX_OK: 0x00000018 -> 0x00000019 | DROP: 0 -> 0 | RUNT: 0x00000002 -> 0x00000003
```
**同步暴露出的 2 条重要硬件约束**：
1. **`GDM1` DSA Tag 约束**：向 MT7530 DSA 交换机口 `GDM1` 发送 60B 无 DSA Tag 帧时，虽 `GDM1_TX_OK` +1，但 `GDM1_TX_RUNT` 也 +1；正式实现发往 `lan2/3/4` 必须在 `desc.msg0` 的 `SP_TAG`（bits 29:14）填入目标 DSA 端口掩码。
2. **禁止在 `TX_DMA_EN=1` 时动态覆盖运行中 Ring 的 `BASE/CPU/DMA`**：PoC-4 恢复寄存器时在 `dma=1` 状态下先改 `BASE` 再写 `CPU=0`（制造 `cpu=0 != dma=1` 误触发），引发一次看门狗重启（重启后全部接口与 Wi-Fi 自动恢复）。证明正式实现必须在 `airoha_eth.c` 初始化期（`TX_DMA_EN=1` 前）预留独占环。

---

## 7. 证据七：双独立 NPU 固件实机启动、SHM 心跳与总线直连全线验证（Stage-0）

### 7.1 踩坑与底层定位记录（commit `8b94be9aba` -> `96e7f49dfb`）
1. **首轮刷机（`r43438-8b94be9aba`）实测**：
   - `dmesg` 确认内核成功在 `0x84500000` 加载独立 160B 固件；
   - 连续采样 `REG_PC_DBG(5)` 读出 `0x84500058 -> 0x84500054 -> 0x8450004C -> 0x84500058`，证实 **Core 5 已脱离原厂固件独立高速运行**，且 Core 0/1/2/3/7 原厂 Wi-Fi 完全正常；
   - 但 ARM64 读 `0x84600000` 为 `0x00000000`。
2. **两项根因定位**：
   - **根因 A（AN7581 NPU uncached DRAM 别名）**：反汇编原厂 `en7581_MT7916_npu_rv32.bin` 偏移 `0x09d78..0x09d86`（`hostadpt` 环基址转换）：
     ```text
     0x84009d78: LW   x14, 384(x15)        # 读 REG_RX_BASE(0) 物理地址 0x8xxxxxxx
     0x84009d7c: LUI  x12, 0x40000000
     0x84009d80: ADDI x11, x12, -1         # x11 = 0x3FFFFFFF
     0x84009d84: c.and x14, x11            # phys & 0x3FFFFFFF
     0x84009d86: c.or  x14, x12            # | 0x40000000 -> 0x4xxxxxxx (UNCACHED!)
     ```
     同时反汇编 `0x0b2a6` 证实 `LUI x14, 0x1fb54000` 直接 1:1 读写 QDMA0。
   - **根因 B（`/rom` 早于 `/overlay`）**：`airoha-npu` 于 `t=3.95s` 加载固件，早于 `t=11s` 挂载 `/overlay`，直接覆盖 `/lib/firmware` 不会在下次开机生效，必须打入 `/rom` 或使用热加载 AMP Stub。
   - **附加观测**：通过 `devmem 0x1e93f000` 探测 NPU Local SRAM 尾部会触发 ARM64 总线异常（NPU Local SRAM 有效窗口低于 `0x1e93f000`，不可盲目探测未映射 SRAM 偏移）。

### 7.2 修复后实机终验（commit `96e7f49dfb`，`PonWrt SNAPSHOT r43439-96e7f49dfb`）
- **固件 SHA256**：
  - `ponwrt-airoha-an7581-fiberhome_hg5585f-ct-squashfs-sysupgrade.itb`：`0c2595bcd9bac6ae1e0974e0c3487d106531d0157453bb2b95286ba1008b668d`
  - `/lib/firmware/airoha/hg5585f_core5_rv32.bin`（160 字节）：`99ea94bd0fa67ee19f34ad7620725acb856dd453b89a7d8ff3f2ec574b4ed4fa`
- **刷机方式**：先备份 `/etc/backup.tar.gz` 与本地 `output/hg5585f-ct-8b94be9aba/ponwrt-backup-pre-8b94be9aba.tar.gz`，再经 `sysupgrade -T` + `sysupgrade -c -v` 保留配置刷入；开机后 `maofan` 主题、`lan1`/`lan4`/`br-lan`/`phy0-ap0`/`phy1-ap0` 全部无损在线。
- **实机 `/usr/libexec/verify-npu-core5.sh --peek` 完整输出**：
```text
=== 1. Kernel NPU boot log ===
[    3.953024] airoha-npu 1e900000.npu: loaded aux core5 firmware airoha/hg5585f_core5_rv32.bin (160 bytes) at 0x84500000
[    4.171913] airoha-npu 1e900000.npu: MT7916 98K RX-only NPU booted (hostadpt=0x0000000082950000)

=== 2. NPU 8-Core BOOT_BASE / PC / WDT ===
Core0: BASE=0x84000000 PC=0x84000102 WDT=0x00000001
Core1: BASE=0x84000000 PC=0x84007D9C WDT=0x00000000
Core2: BASE=0x84000000 PC=0x84008DCA WDT=0x00000000
Core3: BASE=0x84000000 PC=0x8400983E WDT=0x00000000
Core4: BASE=0x84000000 PC=0x84000102 WDT=0x00000000
Core5: BASE=0x84500000 PC=0x8450004C WDT=0x00000000
Core6: BASE=0x84000000 PC=0x84000102 WDT=0x00000000
Core7: BASE=0x84000000 PC=0x840003EE WDT=0x00000000

=== 3. Core 5 SHM Telemetry (0x84600000) ===
magic=0x56584C4E (expect 0x56584C4E) hart=0x00000005 (expect 5) abi=0x00000001
heartbeat: 0x0B9C299E -> 0x0BF6932F (delta=5925265 / sec)

=== 4. Core 5 Bus Visibility Test (PEEK32 from NPU side) ===
QDMA0_GLO_CFG    (0x1fb54004): ARM64=0x76380065  NPU_Core5=0x76380065  cmd=0x80000001 cnt=0x00000001
QDMA1_GLO_CFG    (0x1fb56004): ARM64=0x76380065  NPU_Core5=0x76380065  cmd=0x80000001 cnt=0x00000002
FE_PCE_CFG       (0x1fb50070): ARM64=0x00000006  NPU_Core5=0x00000006  cmd=0x80000001 cnt=0x00000003
QDMA0_RX16_BASE  (0x1fb54e00): ARM64=0x83282000  NPU_Core5=0x83282000  cmd=0x80000001 cnt=0x00000004

PASS: Core 5 dual-firmware PoC verified!
```

---

## 8. 证据八：上游参考分支兼容核查（`Enceka/ponwrt`）

1. **`Enceka/ponwrt` `wifi/custom-instructions`（`sqm-npu`）**：
   - 核查文件：`package/custom/sqm-npu/README.md`、`NATIVE_METERS.md` 及 `target/linux/airoha/patches-6.18/997-*`、`998-*`。
   - 事实结论：`sqm-npu` 通过 `nf_sqm` + `PPE FOE ts_id` + `QDMA Ingress TRTCM Meter (group0 ID 32..126)` + `QDMA HTB Shaper` + `switch-cpu` 硬件限速实现，**不修改 `airoha_npu.c`、不占用任何 NPU RISC-V 核心（0 核占用）**，与自定义 NPU 固件零核冲突。
2. **`Enceka/ponwrt` `exp/npu-idle-cores`（AMP Stub + OAF 流量审计）**：
   - 核查文件：`target/linux/airoha/patches-6.18/999-01-net-airoha-npu-amp-idle-cores.patch`、`target/linux/airoha/hg5585f-ct/npu-aux/audit/README.md`。
   - 事实结论：
     - `999-01` 将 Core 4/5/6（`aux_cores_mask=0x70`）引导至 `0x84400000` 常驻 AMP Stub，控制槽位于 `0x84401000`（uncached `0x44401000`），payload `0x84420000`，SHM `0x84520000`（1 MiB），`QDMA0/1 RX16` 描述符与缓冲池占 `0x84620000 ~ 0x846FFFFF`。
     - 原样叠加会与我们 Stage-0 临时地址（`0x84500000`/`0x84600000`）、Core 5 及 `RX16` 冲突；但 `0x84700000 ~ 0x849FFFFF` 尚余 **3 MiB 完全空闲**，且 `RX17 ~ RX20` 未被占用，具备按实施文档第 2 节无冲突切分的全部硬件基础。

---

## 9. 证据九：热加载 AMP Stub（`998-90`）与三固件并存实机验证（`r43443-9a7ef10c04`）

- **构建与刷机**：分支 `exp/npu-custom-fw @ 9a7ef10c04`（`PonWrt SNAPSHOT r43443-9a7ef10c04`），以 `custom/hg5585f-ct/patches/airoha/998-90-net-airoha-npu-amp-idle-cores.patch` 取代 Stage-0 静态 Core 5 补丁，并保留配置刷入 `192.168.199.100`。
- **实机现象（`/usr/libexec/verify-npu-amp.sh --hotload`）**：
  1. 启动日志：`[ 4.088056] airoha-npu 1e900000.npu: AMP aux cores enabled (mask=0x70, stub=0x84400000, tunnel=on)`，`/sys/kernel/debug/airoha_npu_aux/` 暴露 `ctrl`、`status`、`payload`、`shm`、`tunnel_payload`、`tunnel_shm` 共 6 个节点。
  2. Core 4/5/6 全部自检就绪：`BOOT_BASE=0x84400000`，`magic=0x41555831 ("AUX1")`，`state=0x00000001`，心跳持续递增；Core 0/1/2/3/7 继续运行原厂 98K（`0x84000000`），`lan1`/`lan4`/`br-lan`/`phy0-ap0`/`phy1-ap0` 正常。
  3. **热加载 / 运行 / 总线读 / 优雅停止闭环**：向 `tunnel_payload`（`0x84700000`）写入 168B `tunnel_poc_rv32.bin` 并执行 `echo "run 6 0x84700000 0x44800000" > ctrl` 后：
     - Core 6 PC 跳转至 `0x84700040`，`tunnel_shm`（`0x84800000`）上报 `magic=0x56584C4E hart=6 abi=2`，心跳 **3,095,632 次/秒**；
     - Core 6 侧 `PEEK32` 读取 `QDMA0_GLO_CFG (0x76380065)`、`QDMA1_GLO_CFG (0x76380065)`、`FE_PCE_CFG (0x00000006)`、`QDMA0_RX16_BASE (0x828D9000)` 与 ARM64 逐位一致；
     - 执行 `echo "stop 6" > ctrl` 后，Core 6 优雅返回 AMP Stub：`state=0x00000001`、`cmd=0x00000000`、`result=0x00000000`、`fault_mcause=0x00000000`、`runs=0x00000001`。
  4. **双切片并发 + 分区域 busy 锁 + 越界防护实机验证**：
     - 越界入口 `run 6 0x84520000 0x44800000`（落入 SHM 间隙）被内核拒绝；
     - Core 5 运行于 OAF 切片 `payload`（`0x84420000`，`shm=0x44520000`）期间，重写 `payload` 被正确拦截（`-EBUSY`），而热写入 `tunnel_payload`（`0x84700000`）**直接成功**；
     - 并发运行时 8 核快照实测：Core 0/1/2/3/7 运行原厂 98K（`0x8400xxxx`）、Core 4 待命 AMP Stub（`0x84400088`）、Core 5 运行 OAF 切片（`0x84420048`）、Core 6 运行 Tunnel 切片（`0x84700048`），随后双核 `stop` 均零故障返回（`Core 5 runs=1`、`Core 6 runs=2`，`fault_mcause=0`）。

---

## 10. 证据十：FE IFC 硬件直导 `QDMA0 RX17` 与 Core 6 实机全协议拆包/封包端到端回环（零重刷热加载）

- **固件源码与构建**：[tunnel_core6.c](file:///app/ponwrt-5585F-ct/custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.c)、[tunnel_core6.h](file:///app/ponwrt-5585F-ct/custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.h)、[tunnel_core6.ld](file:///app/ponwrt-5585F-ct/custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.ld)、[build_tunnel_core6.sh](file:///app/ponwrt-5585F-ct/custom/hg5585f-ct/npu-fw/tunnel/build_tunnel_core6.sh)。在 CCS 容器以 LLVM 19（`clang --target=riscv32 -march=rv32imc_zicsr_zifencei -mabi=ilp32 -Os` + `ld.lld`）编译生成 3,336 B 纯 `.text` 镜像（入口 `0x84700000`，`.rodata`/`.data`/`.bss` 严格为 0 字节以杜绝热加载 L1 D-Cache 脏行，SHA256 `4fbf91aa115de6192ce4addb333a1ba13596de99d67c6db983a2fb7b60009e48`），通过 `debugfs` 直接热写入运行中的 `ponwrt` Core 6（零重刷、零重启）。
- **FE IFC (`0x1fb50200`) `forceCPU(nbq=17)` 独占引流验证（PoC-5）**：
  - 规则 50/51 匹配 `IPv4 + proto=17 + dport=8472 / 15889`、规则 52/54 匹配 `IPv4 + proto=47 (GRE)`、规则 53/55 匹配 `IPv4 + proto=4 (IPIP)`，动作设为 `w1=(17<<10)=0x4400`、`w0=0xD0000000 (forceCPU)`；
  - **全部命中包直接进入 `QDMA0 RX17`（`CRSN=0x1e`、`SPORT=24 [GDM4]`）**，`QDMA0 RX16` 的 `DMA_IDX` 全程保持 `0x00000002`（与未来 OAF 审计零冲突），且完全不碰 `VIP[0..31]` 与 `CDM_VIP_QSEL`（与 PPPoE/DHCP/LLDP 零冲突）。
- **端到端物理网线实测（DECAP 5/5 + ENCAP 1/1 全部实收）**：
  1. **五协议全量硬件拆包 + `QDMA1 TX31 -> GDM4 (lan1)` 零拷贝回发**：从外部主机 `192.168.8.20` 发送 5 个真实隧道包至 `192.168.199.100`，经 FE IFC -> `QDMA0 RX17` -> NPU Core 6 拆包（VXLAN/GRETAP 零拷贝 `buf_phys + strip_len`；GRE L3/IPIP 补 14B 以太网头）-> `QDMA1 TX31 -> GDM4`，在 `192.168.8.20:19901` 物理网卡实收 **5/5**：
     - `[DECAP RX :19901] b'CORE6-DECAP-VXLAN-8472-VNI1100'`（自定义 UDP 端口 `8472`）
     - `[DECAP RX :19901] b'CORE6-DECAP-VXLAN-15889-VNI2200'`（自定义 UDP 端口 `15889`）
     - `[DECAP RX :19901] b'CORE6-DECAP-GRETAP-TEB'`（`IP/47, 0x6558`）
     - `[DECAP RX :19901] b'CORE6-DECAP-GRE-L3'`（`IP/47, 0x0800`）
     - `[DECAP RX :19901] b'CORE6-DECAP-IPIP-L3'`（`IP/4`）
  2. **硬件封包（Core 6 自行计算外层 IPv4 校验和 + 构造自定义端口 UDP/VXLAN 帧）**：触发 `encap_cmd=1`（目标端口 `19902`、VNI `3300`），Core 6 经 `QDMA1 TX31 -> GDM4` 发出 110 B 封装帧（外层 IPv4 校验和 `0xA9C3` 逐位正确），在 `192.168.8.20:19902` 物理网卡实收：`flags=0x08000000 VNI=3300 inner_eth=aabbccddeeff1122334455660800 inner_payload=b'CORE6-ENCAP-VXLAN-VNI3300-LIVE-SILICON-PROOF!!'`。
  3. **Core 6 统计与优雅退出**：`rx_pkts=5`、`decap_vxlan=2`、`decap_gretap=1`、`decap_gre=1`、`decap_ipip=1`、`encap_ok=2`、`tx_ok=7`、`tx_err=0`、`drops_unknown=0`；下发 `stop 6` 后 Core 6 自动恢复 `FE_IFC_CFG=0x00FFBB1E`、清空规则 50..55 并零故障返回 AMP Stub（`state=1`、`fault_mcause=0`、`runs=3`）。

---

## 11. 证据十一：独占 `QDMA0 RX17` / `QDMA1 TX31`（`998-91`）与零拷贝流水线 `iperf3` 千兆实测（`r43447-8bb51339e3`）

- **构建与刷机**：分支 `exp/npu-custom-fw @ 8bb51339e3`（`PonWrt SNAPSHOT r43447-8bb51339e3`），加入 `998-91-net-airoha-npu-exclusive-tunnel-rx17.patch` 独占预留 `QDMA0 RX17`（256 描述符 @ `0x84840000`，512 KiB 缓冲池 @ `0x84848000`，64 B headroom）与 `QDMA1 TX31`（256 描述符 @ `0x84844000` + 512 KiB 零拷贝交换池 @ `0x848C8000`），保留配置刷入 `192.168.199.100`。
- **关键硬件发现（`RX_RING_SG_EN` 1024 B 分片陷阱）**：
  - 实机 `tcpdump` 捕获确认：当 `REG_RX_SCATTER_CFG(17)`（`0x1fb54e34`）设为 `1`（`RX_RING_SG_EN_MASK`）时，AN7581 QDMA 会在 `1024 B (0x400)` 边界将 1354 B/1484 B 帧拆分到多个描述符；清零 `RX_RING_SG_EN_MASK`（`0x1fb54e34 = 0`）后，完整 `1514 B / 1984 B` 帧直接落入单个描述符，无需软件重组。该修正已同步回写至 `998-91` 与 `tunnel_core6.c`。
- **测试拓扑（真 Linux `vxlan0` + 真 `iperf3` TCP 双向经 NPU Core 6 发卡回环）**：
  - `develop` (`192.168.8.20`) 经千兆链路与网关 `192.168.199.1` 连接 `ponwrt lan1`（`1000Mb/s Full`，`192.168.199.100`）；
  - `develop` 创建 `ns_vx` 内的真实 Linux `vxlan0`（自定义端口 `8472`、VNI `1100`、MTU `1450`）运行 `iperf3 -s -p 5201`；
  - `ponwrt` NPU Core 6 运行 4,006 B 零拷贝流水线固件 `tunnel_core6.bin`（`TUN2` ABI v2）：下行普通 TCP (`dport=5201`) 由 `FE IFC -> RX17 -> Core 6` 利用 64 B headroom **原地零拷贝封包 (`pkt - 50`)** 发往 `8472`；上行 VXLAN (`dport=8472`, VNI `1100`) 由 `FE IFC -> RX17 -> Core 6` **原地零拷贝拆包 (`pkt + 50`)** 经 `QDMA1 TX31 -> GDM4` 回发。
- **`iperf3` 实测数据汇总（`MSS=1380`，理论 1G VXLAN 线速上限约 `917.5 Mbps`）**：

| 测试场景 | 实测平均吞吐 | 实测峰值吞吐 | `ponwrt` ARM64 总 CPU | `QDMA0 RX` 中断增量 | 备注 |
| --- | --- | --- | --- | --- | --- |
| 基线：无 VXLAN 直连 `iperf3` TCP（发/收） | 938 / 935 Mbps | 958 Mbps | — | — | 物理千兆链路基线 |
| **Core 6 零拷贝 VXLAN 拆包 (`-R -P 1`, 10s)** | **770 Mbps** | **852 Mbps** | **2.48%** | `+3`（SSH 控制包） | 单流，10s 传 918 MB |
| **Core 6 零拷贝 VXLAN 拆包 (`-R -P 4`, 12s)** | **891 Mbps** | **894 Mbps** | **2.95%** | **`0`** | 达 1G VXLAN 理论线速 **97.4%**（12s 传 1.25 GB） |
| **Core 6 零拷贝 VXLAN 封包 (`-P 1`, 5s)** | **609 Mbps** | **689 Mbps** | ~1–2% | ~0 | 单口发卡+网关 NAT 双倍占用 1G 链路 |
| **Core 6 零拷贝 VXLAN 封包 (`-P 4`, 10s)** | **554 Mbps** | **584 Mbps** | — | — | 10s 传 660 MB |
| **Core 6 双向同时拆包+封包 (`--bidir -P 2`, 12s)** | **422 发 + 371 收 = 793 Mbps** | **487 发 + 656 收** | **2.01%** | `+3` | 12s 共传 1.13 GB，单口总收发线速 ~1.7 Gbps |

- **累计压力与稳定性**：本轮测试 Core 6 累计零拷贝处理 **`4,417,731` 包**（拆包 `2,870,838` + 封包 `1,546,836`）、**`5.01 GB` RX / `4.94 GB` TX**，**`tx_err = 0`**、**`fault_mcause = 0`**；下发 `stop 6` 后自动恢复 `FE_IFC_CFG = 0x00FFBB1E`，`QDMA0 RX16` 全程 `DMA_IDX = 0x00000002` 未受任何影响。
- **极致数据面优化实测对比（`df57dcc4a6`，4,488 B 纯 `.text` 热加载，零重刷）**：
  - 优化手段：① 对齐 32-bit 分类（仅 4 次 `lw` 完成 VXLAN 判定）；② 预计算外层 IPv4 校验和常量（单包 4 条指令增量算校验和）+ 13 次对齐字写（1×`u16` + 12×`u32`）原地写入 50 B VXLAN 外层头；③ `local_tx_pool[256]` 驻留 Core 6 栈 L1 D-Cache + burst 级寄存器计数每批回写一次 SHM；④ `QDMA1 TX31` 改道专用 `IRQ1`（`0x1FB56DE4 |= BIT(4)`）并屏蔽 Bank0 `IRQ1` 中断（`0x1FB56028 &= ~0x30`），由 Core 6 自排空 `REG_IRQ_CLEAR_LEN(1)`（`0x1FB56064`）。

| 指标 | 优化前（`8bb51339e3`） | 极致优化后（`df57dcc4a6`） | 提升幅度 |
| --- | --- | --- | --- |
| Core 6 单包周期 (`avg_cycles/pkt`) | `4,998.7 cycles` | **`1,250.9–1,254.4 cycles`** | **4.0× 加速**（单核理论上限 **~701 Kpps / ~8.4 Gbps@1500B**） |
| 887–897 Mbps 满速拆包时 Core 6 负载 | `21.6%` | **`5.9%`** | 负载降至 1/3.6 |
| `iperf3` TCP VXLAN 拆包 (`-R -P 4`, 12s) | 891 Mbps avg / 894 Mbps peak | **887 Mbps avg / 897 Mbps peak** | 达 1G VXLAN 理论线速 **97.8%** |
| `iperf3` TCP VXLAN 封包 (`-P 4`, 12s) | 554 Mbps avg / 584 Mbps peak | **713 Mbps avg / 721 Mbps peak** | **+29%**（同步修复 `sport` 稳定性） |
| `ponwrt` ARM64 总 CPU 占用 | `2.95%` | **`0.75%–0.96%`**（与纯空载基线 `0.86%` 一致） | **零额外 ARM64 消耗** |
| `QDMA0 RX` (`airoha_eth.0`) 中断增量 | `0` | **`0`（仅 3 个 SSH 控制包）** | 零 RX 中断 |
| `QDMA1 TX` (`airoha_eth.4`) 中断增量 | `+167,442`（5s） | **`0`** | **100% 消除 TX31 中断** |
| 64B 小包高压灌包（8s 232 万包，`290.5 Kpps`） | 未测 | **累计 `3,890,533` 包 0 丢包 (`tx_err=0, drops=0`)** | 实测稳定扛住 **290+ Kpps** |

---

## 12. 证据十二：内核态全自动控制面（`airoha_npu_tunnel.c` + `TUN3` ABI v3）实机端到端验证

- **刷入固件版本**：`PonWrt SNAPSHOT r43453-df2af79f3e`（分支 `exp/npu-custom-fw @ df2af79f3e`，SHA256 `64fd7dc48fcdb0643be658710539251042e7c57f112d834bfe08960065cef6cf`，保留配置 `sysupgrade -c -v` 刷入，manifest 含 `kmod-vxlan` / `kmod-gre` / `kmod-ipip` 且零禁用包）。
- **核心架构落地**：
  - [998-90-net-airoha-npu-amp-idle-cores.patch](file:///app/ponwrt-5585F-ct/custom/hg5585f-ct/patches/airoha/998-90-net-airoha-npu-amp-idle-cores.patch)：导出 4 个内核态 AMP 辅助 API（`airoha_npu_aux_tunnel_shm` / `load` / `run` / `stop`）。
  - [998-92-net-airoha-npu-tunnel-ctrl.patch](file:///app/ponwrt-5585F-ct/custom/hg5585f-ct/patches/airoha/998-92-net-airoha-npu-tunnel-ctrl.patch)：内置于 `airoha-eth` 的 `airoha_npu_tunnel.c`，监听 `netdev`、`inetaddr`、IPv4 `fib` 与 ARP `netevent` 通知链，延迟挂载 NPU 句柄（解决 `airoha_eth @ 1.7s` 早于 `airoha-npu @ 4.2s` probe 的时序），在首个标准 Linux 隧道口 UP 时自动通过 `request_firmware("airoha/tunnel_core6.bin")` 加载 Core 6 固件、经 seqlock 热更新 `tunnel_shm`、自动配置 `FE IFC` 规则 `50..79`；在 `airoha_qdma_rx_process()` 中承接 `CDM2 -> CDM1` 慢路径回注包。
  - [tunnel_core6.c](file:///app/ponwrt-5585F-ct/custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6.c) + [tunnel_core6_abi.h](file:///app/ponwrt-5585F-ct/custom/hg5585f-ct/npu-fw/tunnel/tunnel_core6_abi.h)（`TUN3` ABI v3，LLVM 19 编译生成 `5,894 B` 纯 `.text`，零 `.rodata`/`.data`/`.bss`，安装于 `/lib/firmware/airoha/tunnel_core6.bin`）：支持最多 16 条并发隧道（VXLAN 任意自定义端口 + VNI、GRETAP 含 Key、GRE L3 含 Key、IPIP）、32 条 LPM 封包路由（含 L3 路由 VXLAN/GRETAP 内层 L2 MAC 自动重写与 TTL 递减）、32 条 LPM 拆包有线主机表、无感 seqlock 热重载与未命中/本机/ARP/广播/Wi-Fi 流量 `CDM1 (fport=0)` 自动慢路径兜底。
- **零手工 `devmem`/`debugfs` 全自动实机验证结果**：
  1. **标准 `ip link add` 自动加载与启动（`< 12 ms`）**：执行标准命令创建 `vxlan0`（自定义端口 `8472`, VNI `1100`）、`gre1`、`gretap1`（`key 42`）、`ipip1` 后，`dmesg` 自动输出：
     ```text
     [    2.138859] airoha_eth 1fb50000.ethernet: npu_tunnel: kernel control plane registered (Core 6, lazy NPU attach)
     [    6.196123] airoha_eth 1fb50000.ethernet: npu_tunnel: attached to NPU (Core 6, shm=0x0000000084800000)
     [   74.509955] airoha_eth 1fb50000.ethernet: npu_tunnel: loaded airoha/tunnel_core6.bin (5894 bytes) to 0x84700000
     [   74.521709] airoha_eth 1fb50000.ethernet: npu_tunnel: Core 6 auto-started (4 tunnels, 12 encap routes, 1 decap hosts)
     ```
     `/sys/kernel/debug/airoha_npu_tunnel/table` 自动填满 4 条隧道（全部 `ready=1`、`msg1=0x7f900000`、`dmac=48:a9:8a:61:f5:1d`）、12 条连接子网路由、`192.168.199.1/32` 有线邻接，并自动写入 3 条 `FE IFC` 硬件引流规则（`UDP/8472`、`IP/47`、`IP/4`）。
  2. **`CDM2 -> CDM1` 硬件慢路径回注实测（ARP + 本机 ICMP `ping` 100% 互通）**：从外部 Linux `vxlan_test` 执行 `ping -c 4 10.200.0.1`（路由器本机 `vxlan0` IP），全部 VXLAN 帧先经 `FE IFC -> QDMA0 RX17 -> Core 6` 判定非有线转发目标，自动经 `QDMA1 TX31 -> CDM1 (fport=0)` 回注至 Linux `lan1 -> vxlan0`，**4/4 收到回包（`0% loss`，`rtt avg = 0.961 ms`）**，且控制面经 `NETEVENT_NEIGH_UPDATE` 自动学到对端 VXLAN 内层 MAC 并自动下发 `10.200.0.2/32 -> tun[3] flags=0x7 (VALID|REWRITE_L2|DEC_TTL)`。
  3. **四协议并发硬件直通拆包实测（4/4 物理网线实收）**：同时向 `ponwrt` 发送 `VXLAN:8472 (VNI=1100)`、`GRETAP (key=42)`、`GRE L3`、`IPIP` 封装帧，外部物理网卡实收 **4/4**（`AUTO-TUN3-VXLAN-8472-VNI1100`、`AUTO-TUN3-GRETAP-KEY42`、`AUTO-TUN3-GRE-L3`、`AUTO-TUN3-IPIP-L3`），对应 `gre1` 等 Linux 隧道口 `RX packets = 0`（100% 绕过 ARM64 协议栈）。
  4. **自动控制面下的线速 `iperf3` TCP 实测（`MSS=1380`，`-P 4`，8s）**：经 `fib_notifier` 自动捕获 `ip route replace 192.168.199.250/32 dev vxlan0` 并配合 `encap_port = tcp/5201` 实测：
     - **VXLAN 拆包 (`-R -P 4`)**：**`893 Mbps` 发送 / `891 Mbps` 接收**（达 1G VXLAN 理论线速 **97.3%**，8s 传 850 MB）；
     - **VXLAN 封包 (`-P 4`)**：**`695 Mbps` 发送 / `692 Mbps` 接收**（1G 发卡 NAT 链路，8s 传 660 MB）；
     - **整轮 18s（累计 `1,289,707` 包 / `1.70 GB`）**：`ponwrt` ARM64 总 CPU 仅 **`0.79%`**（与纯空载基线一致），`airoha_eth.4` (`QDMA1 TX`) 中断增量 **`0`**，`tx_err = 0`，`drops_unknown = 0`。
  5. **全自动优雅回收**：删除全部测试隧道口后，控制面自动停止 Core 6（`npu_tunnel: Core 6 stopped cleanly (idle)`），Core 6 零故障回到 AMP Stub（`state=1`, `fault_mcause=0`, `runs=1`），`FE_IFC_CFG` 自动恢复 `0x00ffbb1e`（`ifc_rules=0`），`QDMA0 RX16 DMA_IDX` 全程保持 `0x00000002` 未受影响。

---

## 13. 尚未验证项（明确边界，避免过度宣称）

以下项目属于后续扩展与高阶压测范围，**尚未在实机跑出压测数据**：
- 2.5G 物理口（非发卡双独立口）上的 Core 6 满速极限吞吐与 64B 小包极限 PPS；
- OAF 流量审计在 Core 4/5 与 Core 6 隧道卸载同时满载运行时的延迟与告警准确率；
- 隧道拆包目标为 MT7916 Wi-Fi 终端（自动经 `CDM1` 慢路径回注 ARM64 `mt7915e`）时的实际吞吐上限；
- 多前缀并发时的 IFC 规则优先级和 2.5G 持续 PPS 上限。

---

## 14. 证据十三：FE IFC 目标 IPv4 前缀精准引流实机验证

- 测试设备仍为 `PonWrt SNAPSHOT r43453-df2af79f3e`，未重刷、未重启。规则使用空闲 IFC rule 50，动作是 `forceCPU nbq=17`，只观察独占的 `QDMA0 RX17`。
- 规则字段由原厂 TCAM 布局确认：DIPv4 位于 page 2，IPv4-valid 位于 page 8，二者分别使用两字 key/mask：
  - `DIPv4`：host-order key `0xc0a8c700`，mask `0xffffff00`，表示 `192.168.199.0/24`；
  - IPv4-valid：key/mask `0x42/0xc2`。
- **正例**：将上述前缀与 forceCPU 规则启用后，从外部发送目标为 `192.168.199.100:29988` 的 IPv4 UDP 包。RX17 DMA index 从 `0x77` 前进到 `0x7c`；首个捕获描述符为 `ctrl=0x8000004e`、长度 `78`、`msg1=0x2b1e0000`，即 `CRSN=0x1e`、`SPORT=24`（GDM4/lan1）。
- **反例**：仅把 DIPv4 前缀改为相邻的 `192.168.198.0/24`，向同一目标发送大小相同的 UDP 包，RX17 DMA index 保持 `0x7c`，增量为 0。
- **恢复**：两次试验均恢复 rule 50 的 TCAM/action、`FE_IFC_CFG=0x00ffbb1e`；RX16 未被访问，RX17 CPU index 已追平 DMA index。试验没有修改 Linux 管理环、Core 0..3/7、MT7916 或 PON。

随后只读扫描 rule 0..255 的生效位和 action 后确认，rule 40 已被原厂规则占用；当时 rule 50..56 为空闲槽。PoC 因此保留已验证的 rule 50，Core 6 隧道规则从 51 开始并跳过 50，统一使用 51..79。

用户态和 Core 6 共用同一个有状态安全边界：`br-lan` 入口会被解析为具体 GDM RX `SPORT` 位图，DIP 前缀只负责把候选包送入 RX17；Core 6 还必须通过 ingress/source/destination/protocol/dport，才执行 mark 和 TX31 直发。未命中、分片、Wi-Fi、非 IPv4 或畸形包回注 `CDM1`。nftables 的 `notrack + meta mark set` 与 table 100 策略路由始终保留，确保这些回注路径和 FE IFC 未覆盖的流量仍按同一策略走旁路由。
