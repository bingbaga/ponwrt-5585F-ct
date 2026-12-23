# HG5585F-CT（AN7581）双 NPU 固件、热加载 AMP Stub 与多协议隧道卸载实施文档

> 适用分支：`exp/npu-custom-fw`  
> 适用机型：`FiberHome HG5585F CT`（Airoha AN7581 / EN7581 + MT7916D + PonWrt 6.18.60）  
> 约束基线：严格遵守 `custom/hg5585f-ct/BUILD_CONSTRAINTS.md`，仅在 `custom/hg5585f-ct/` 维护补丁、固件源码、验证脚本与文档，不入侵上游目录。  
> 配套证据文档：`custom/hg5585f-ct/NPU_TUNNEL_EVIDENCE.md`

---

## 1. 背景与总体目标

在 AN7581 平台上，纯 PPE（Packet Processing Engine）硬件 FOE 表项仅面向固定偏移改写（MAC/NAT/VLAN/PPPoE/DS-Lite/6RD），无公开的 50~70 字节 VXLAN 封装模板表编程模型；但 AN7581 内置 8 核 RISC-V NPU（Xessor），在 HG5585F-CT 的 MT7916 RX-only 固件（现已切换为开源 `ClankerNPU`）下有 **4 个核心（Core 4 / 5 / 6 / 7）可释放给 AMP 热加载核池**，且 `QDMA0` 高 16 条收包环中有 **5 条（`RX16 ~ RX20`）未被 ARM64 中断接管**。

本实施文档旨在规划一条**零侵入原厂 Wi-Fi 固件、可演进、可回滚、且与 `sqm-npu` 和 OAF 流量审计零冲突共存**的 NPU 数据面卸载落地方案：

1. **双独立 NPU 固件并存**：原厂 98K 固件继续驻留 `0x84000000` 服务 `Core 0/1/2/3/7`，绝不二进制 patch 原厂闭源固件；自定义 RV32 固件独立编译、独立驻留于 `npu-binary@84000000` 高地址空闲区。
2. **热加载 AMP Stub 底座**：从 Stage-0 静态加载演进到对齐 `Enceka/ponwrt`（`exp/npu-idle-cores` 补丁 `999-01`）的常驻跳板（AMP Stub），实现开机后通过 `debugfs` 动态 `STOP / 加载 .bin / RUN`，开发迭代无需反复重编内核和刷机。
3. **单核多协议无加密隧道引擎**：在单一独占 NPU 核上统一承接 **VXLAN + GRE / GRETAP + IPIP** 双向拆包/封包（零拷贝拆包 + 预拼模板封包 + 异常包回退 ARM64）。
4. **四套子系统零冲突共存**：
   - 原厂 98K MT7916 Wi-Fi 卸载（Core 0 / 1 / 2 / 3 / 7）
   - `sqm-npu` 硬件限速/AQM（`Enceka/ponwrt` `wifi/custom-instructions`，**0 个 NPU 核占用**）
   - OAF 流量审计（`Enceka/ponwrt` `exp/npu-idle-cores`，合并压缩至 **Core 4 + Core 5**）
   - 通用无加密隧道卸载（**Core 6** 独占）

---

## 2. 硬件资源全局切分架构（四套共存零冲突方案）

### 2.1 NPU 8 核分工表

| 核心 | 归属子系统 | 启动基址 / 运行模式 | 职责说明 |
|---|---|---|---|
| **Core 0** | 原厂 98K 固件 | `0x84000000` | ARM64 ↔ NPU Mailbox 控制总管（`WDT=1`，禁止改动） |
| **Core 1** | 原厂 98K 固件 | `0x84000000` | MT7916 5GHz RX 流水线前段（禁止改动） |
| **Core 2** | 原厂 98K 固件 | `0x84000000` | MT7916 5GHz RX 双核快流水线后段 `npu_offload_5G_2`（禁止改动） |
| **Core 3** | 原厂 98K 固件 | `0x84000000` | MT7916 2.4GHz RX 卸载 `core3_wifi_init_wrapper`（禁止改动） |
| **Core 7** | AMP Stub 空闲核池 | `0x84400000` | 已自 `892534bd92` 起从主固件释放进 AMP 热加载核池（`aux_cores_mask=0xf0`，16 KiB 对称栈 `0x84414000..0x84418000`） |
| **Core 4** | **OAF 流量审计（合并核）** | AMP Stub `0x84400000` | 合并原 Core 4（200ms 周期 32K FOE 扫描 + MIB 刷新）与原 Core 6（OAF 分类与风险评分） |
| **Core 5** | **OAF 流量审计（L7 DPI 核）** | AMP Stub `0x84400000` | 保持 Enceka `npu_audit.c` `run_core5` 不变，消费 `RX16` 执行 TLS/HTTP/DNS/QUIC SNI 解析 |
| **Core 6** | **通用隧道卸载引擎（独占核）** | AMP Stub `0x84400000` | **独占**主路径数据面：VXLAN / GRE / GRETAP / IPIP 双向零拷贝拆封包，零抖动 |
| **0 核** | **`sqm-npu`** | 不占 NPU 核 | 由 ARM64 `nf_sqm`/`autorate` 控制面 + PPE FOE `ts_id` + QDMA 原生 Meter/Shaper 执行 |

> **说明**：
> - 在**未启用 OAF 审计**的早期调试阶段（当前 Stage-0 已实机验证），隧道 PoC 可先占 Core 5（Core 4/6 全空）；
> - 在**同时启用 OAF 审计**时，按上表将隧道迁至 **Core 6**（Core 4/5/6 硬件完全对称），即可最大限度复用 Enceka 审计的 Core 5 DPI 代码并保证隧道主路径零阻塞。

### 2.2 10 MiB NPU 保留内存切分表（`npu-binary@84000000`）

AN7581 NPU 的关键总线映射规则（已在 `NPU_TUNNEL_EVIDENCE.md` 实机反汇编证实）：
- **DRAM Cached 窗口**：`0x80000000 ~ 0xBFFFFFFF`（走写回 L1 D-Cache，用于指令执行与核内私有数据）
- **DRAM Uncached 别名**：**`uncached = (phys & 0x3FFFFFFF) | 0x40000000`**（即物理 `0x84xxxxxx` 对应 NPU uncached `0x44xxxxxx`，用于一切 ARM64↔NPU 共享内存、QDMA 描述符和报文缓冲区！）
- **外设 MMIO（FE / PPE / QDMA0 / QDMA1 / NPU Cluster）**：**1:1 物理直连 uncached**（`0x1fb50000`、`0x1fb54000`、`0x1fb56000`、`0x1ec00000`）。

10 MiB（`0x84000000 ~ 0x849FFFFF`）物理地址划分如下：

| 物理地址区间 | NPU Uncached 别名 | 大小 | 归属与用途 |
|---|---|---|---|
| `0x84000000 ~ 0x8423FFFF` | `0x44000000 ~ 0x4423FFFF` | 2.25 MiB | **原厂 98K 固件代码与运行时缓冲**（严禁触碰） |
| `0x84240000 ~ 0x843FFFFF` | `0x44240000 ~ 0x443FFFFF` | 1.75 MiB | 隔离保护带 / 预留 |
| `0x84400000 ~ 0x84401FFF` | `0x44400000 ~ 0x44401FFF` | 8 KiB | **AMP Stub 跳板代码 (`+0x400000`) + 每核控制槽 (`+0x401000`)** |
| `0x84420000 ~ 0x8451FFFF` | `0x44420000 ~ 0x4451FFFF` | 1.00 MiB | OAF 审计 payload（对齐 Enceka `999-01`） |
| `0x84520000 ~ 0x8461FFFF` | `0x44520000 ~ 0x4461FFFF` | 1.00 MiB | OAF 审计 ABI v3 SHM + OAFD 规则库（对齐 Enceka） |
| `0x84620000 ~ 0x846FFFFF` | `0x44620000 ~ 0x446FFFFF` | 896 KiB | OAF 审计独占 `QDMA0/1 RX16` 描述符与缓冲池（对齐 Enceka `999-02`） |
| **`0x84700000 ~ 0x847FFFFF`** | **`0x44700000 ~ 0x447FFFFF`** | **1.00 MiB** | **Core 6 隧道卸载固件代码段**（`.text`-only 或指令在 cached，数据在 uncached） |
| **`0x84800000 ~ 0x8483FFFF`** | **`0x44800000 ~ 0x4483FFFF`** | **256 KiB** | **Core 6 隧道 SHM**（VTEP/VNI/GRE/IPIP 快表、外层预拼模板、统计计数器、命令槽） |
| **`0x84840000 ~ 0x849FFFFF`** | **`0x44840000 ~ 0x449FFFFF`** | **1.75 MiB** | **Core 6 独占 `QDMA0 RX17/RX18` + `QDMA1 TX31` 描述符环与报文缓冲池** |

> 注：Stage-0 独立验证阶段（未合入 OAF 审计前）临时使用 `0x84500000`（代码）与 `0x84600000`（SHM）；在合入 AMP Stub（Stage-1）时正式迁移至 `0x84700000` 起的独立 3 MiB 切片，一步对齐四套共存布局。

### 2.3 QDMA 硬件环、FE 引流与 SQM Meter 隔离表

| 硬件通道 / 资源 | 归属 | ARM64 IRQ 掩码 | 引流 / 联动机制 |
|---|---|---|---|
| `QDMA0/1 RX00..09, 15, 21..31` | Linux `airoha_eth` | 启用 | 现网正常流量与 PPE 未绑定流量 |
| `QDMA0/1 RX16` | **OAF 审计（Core 5）** | 全 4 Bank 屏蔽为 `0` | PPE `CRSN=0x1b` PCE 副本复制（`CDM1/2_CRSN_QSEL[6]`） |
| **`QDMA0 RX17`** | **隧道拆包（Core 6）** | 全 4 Bank 屏蔽为 `0` | WAN 侧进来的 VXLAN（按配置动态下发任意自定义 UDP 目的端口，不写死 4789）、IPIP（IP/4）、GRE（IP/47）独占重定向 |
| **`QDMA0 RX18`** | **隧道封包（Core 6）** | 全 4 Bank 屏蔽为 `0` | LAN 侧发往隧道对端的单播流量重定向 |
| **`QDMA1 TX31`** | **隧道直发（Core 6）** | Linux 驱动不初始化/不触碰 | 跨 PSE Crossbar 直发 `GDM1`（带 DSA `SP_TAG`）、`GDM4`（WAN 2.5G）、`GDM2`（PON，带 GEM 元数据）或回注 `CDM1` 给 ARM64 |
| `QDMA Ingress Meter group0 32..126` | **`sqm-npu`** | N/A | 隧道直发 `desc.msg1` 填 `meter=0x7f` 即零冲突绕过；若需限速则可填入 `sqm-npu` 分配的 meter/channel 联动 |

---

## 3. 双固件并存与热加载 AMP Stub 实施规范

### 3.1 双独立固件 3 条隔离铁律
无论静态加载还是 AMP Stub 热加载，自定义 NPU 固件必须遵守：
1. **内存硬隔离**：绝不读写 `0x84000000..0x8423FFFF`、`npu-pkt@94000000`、`npu-ba@95000000` 及 NPU Local SRAM `0x1e900000` 原厂数据区；所有与 ARM64 交互的数据一律通过 `0x44xxxxxx` uncached 别名访问，并保证无隐式 `.data/.bss` 落入 cached 共享区。
2. **外设硬隔离**：绝不触碰 `NPU_MBOX`（`0x1ec0c000`）、`NPU_WLAN`（`0x1ec0d000`）、PCIe/MT7916 寄存器以及 Linux 正在使用的 QDMA Ring；仅读写内核正式摘出预留的独占环（`RX17/RX18/TX31`）。
3. **中断与看门狗隔离**：自定义核入口立即关闭本地机器中断（`csrci mstatus, 8` + `csrw mie, zero`），全程纯轮询执行，不开启本核 WDT（避免误触发 Linux `airoha-npu-wdt`）。

### 3.2 为什么必须从 Stage-0 静态加载升级到热加载 AMP Stub？
Stage-0 实机验证中发现两条决定性的硬件与启动时序事实：
1. **硬件不支持运行期单核热复位**：翻转 `REG_CR_BOOT_CONFIG`（`0x1ec06004`）单 bit 不会复位已启动的核心，`REG_CR_BOOT_BASE(n)` 仅在集群 `REG_CR_BOOT_TRIGGER` 0→1 时锁存。
2. **内核加载早于 `/overlay` 挂载**：`airoha-npu` 在开机 `t ≈ 4s` 完成 probe 并读取 `/rom` 只读 squashfs 中的 `.bin`，而 OpenWrt `/overlay` 在 `t ≈ 11s` 才挂载。静态加载模式下每次修改自定义固件都必须重新打包刷机。

### 3.3 热加载 AMP Stub 工作原理（对齐 `Enceka/ponwrt` `999-01`）
在内核 `airoha_npu_probe()` 中：
1. 仅在 `npu->mt7916_rx_only && res.start == 0x84000000` 且保留内存足够时启用 `aux_mask = BIT(4) | BIT(5) | BIT(6) | BIT(7)`（`aux_cores_mask=0xf0`）；
2. 将一段极小（< 512 字节）、位置无关的 **AMP Stub 跳板机器码**写入 `0x84400000`，清零控制槽 `0x84401000`（每核独立 64 字节槽位，通过 uncached `0x44401000` 通信）；
3. 启动集群前把 `REG_CR_BOOT_BASE(4/5/6/7)` 指向 `0x84400000`（Core `0/1/2/3` 指向主固件 `0x84000000`）；
4. Core 4/5/6/7 启动后进入 AMP Stub 空闲循环：
   - 轮询本核控制槽的 `cmd` 字段（经 `0x44401000 + slot_off`）；
   - 收到 `CMD_RUN` 后：执行 `fence.i` + `fence` 刷新指令缓存，初始化本核专属 16 KiB 栈指针 `sp`（`0x84408000..0x84418000`），跳转到控制槽指定的 `entry` 地址（例如 Core 6 跳至 `0x84700000`）；
   - 业务固件主循环每次迭代顺手检查控制槽 `cmd == CMD_STOP`，收到停机指令则做收尾（排空在途 TX、停止取 RX），`ret` 返回 AMP Stub 等待下次热加载。
5. 内核在 `/sys/kernel/debug/airoha_npu_aux/` 暴露：
   - `status`：实时打印 Core 4/5/6/7 的 `BOOT_BASE`、`PC`、`state`、`heartbeat`、`entry`；
   - `core6_payload`（或通用 `payload` 切片写入）：用户态直接写入新编译的 `.bin`；
   - `ctrl`：向单核下发 `stop <core>` / `run <core> <entry_addr>`。

**收益**：内核只需一次改动；后续所有 VXLAN / GRE / IPIP 固件迭代，直接在 `ponwrt` 运行期秒级热替换 Core 6 固件，**零重启、零断网、零影响 Wi-Fi**。

---

## 4. Core 6 通用无加密隧道引擎设计（VXLAN + GRE/GRETAP + IPIP）

### 4.1 统一数据面流水线（纯 C 编译为 RV32IMC `.text`-only）
```text
Core 6 while (1):
  if (amp_slot->cmd == CMD_STOP) break;

  // 1. Decap 方向（每次最多批处理 32 帧，防饿死）
  poll QDMA0 RX17 (uncached 0x4484xxxx):
    parse outer Eth + IPv4 (若分片/非 IPv4/非目标协议 → fallback 回注 CDM1)
    switch (outer_ip.proto):
      UDP && dport in configured_vxlan_ports:
                           VXLAN (L2, 校验 flags.I==1, strip 50B → addr+50, 查 (outer_dport, VNI, inner_dmac))
      GRE(47) && 0x6558:   GRETAP (L2, strip 38B/42B → addr+38/42, 查 Key+inner_dmac)
      GRE(47) && 0x0800:   L3 GRE (strip 24B/28B, 原地覆写 14B 目标 Eth 头, inner_ttl--)
      IPIP(4):             IPIP (strip 20B, 原地覆写 14B 目标 Eth 头, inner_ttl--)
    查表命中 → 写 QDMA1 TX31 描述符（含 fport + DSA SP_TAG + meter=0x7f 或 SQM meter）→ 敲 doorbell
    查表 miss / 广播 / 组播 / 非注册 UDP 端口 / GRE 带异常选项 → 原样回注 CDM1 交给 ARM64 内核兜底

  // 2. Encap 方向（每次最多批处理 32 帧）
  poll QDMA0 RX18:
    查 SHM 封包快表（L2 按 inner_dmac，L3 按 inner_dip）
    命中 → 在 64B headroom 前插预拼外层模板（VXLAN 50B / GRETAP 38~42B / GRE 38~42B / IPIP 34B）
         → 更新外层 IP tot_len / id / 20B 头校验和（VXLAN 补 udp.len，udp.csum=0；L3 做 inner_ttl--）
         → 经 QDMA1 TX31 直发 WAN（GDM4 或 GDM2）
    miss / 超 MTU（需发 ICMP Fragmentation Needed）→ 回注 CDM1 给 ARM64

  // 3. 回收 QDMA1 TX31 已完成（DONE=1）的缓冲区归还 RX17/RX18
```

### 4.2 关键硬件约束与规避措施（来自 PoC 实测教训）
1. **独占环必须在 `airoha_eth` 初始化期摘出**：绝不能在 `TX_DMA_EN=1` 时动态覆盖 Linux 正在管理的 Ring 基址或制造 `cpu != dma` 误触发；内核补丁必须在 `airoha_qdma_init_rx()` / `airoha_qdma_init_tx()` 中跳过 `QDMA0 RX17/RX18` 与 `QDMA1 TX31` 的 Linux NAPI/`page_pool` 绑定，直接将其描述符环与 2048B 报文缓冲区（带 ≥64B headroom）初始化在 `0x84840000` 保留区。
2. **DSA 交换机口（`GDM1`，即 `lan2/3/4`）必须填写 `SP_TAG`**：PoC-4 证实未带 DSA Tag 向 `GDM1` 发 60B 帧会计入 `GDM1_TX_RUNT`；Core 6 发往 `GDM1` 时必须在 `desc.msg0` 的 `QDMA_ETH_TXMSG_SP_TAG_MASK`（bits 29:14）填入与 `airoha_dev_xmit()` 一致的 MTK DSA 端口掩码（而直连 2.5G 口 `GDM4/lan1` 填 `0`）。
3. **VXLAN 自定义 UDP 端口与外层引流隔离（严禁硬编码 4789）**：
   - 生产环境中 VXLAN 的 UDP 端口可能是 `4789`、`8472` 或任意自定义端口，且多个 VXLAN 实例可能使用不同端口（本端监听端口与远端 VTEP 目的端口也可不同）。
   - **硬件引流侧**：控制面从 Linux `vxlan` netdev（`dstport`）动态读取当前生效的 UDP 目的端口集合，写入空闲的 FE `VIP` 槽位（24 槽中尚余 12 槽）或 FE **IFC（`0x1fb50200`）** 规则；隧道删除时自动释放对应硬件槽位。
   - **Core 6 数据面**：SHM 隧道表每条 VXLAN 记录显式携带 `outer_udp_dport`（拆包匹配键为 `(outer_udp_dport, VNI, inner_dmac)`，封包外层模板自带对端 `remote_udp_dport`），不写死 `4789`。
   - **与 DHCP/PPPoE 隔离**：PoC-3 使用 `VIP[0]` + `CDM_VIP_QSEL` 虽然立刻可行，但 `CDM_VIP_QSEL` 会把所有 VIP（DHCP/PPPoE/LLDP）一并导入目标环。正式方案二选一：
     - **保守立即可用**：把 `CDM_VIP_QSEL` 指到 `RX17`，Core 6 对非已注册隧道端口/非隧道包（DHCP/PPPoE/LLDP）零拷贝直通回注 `CDM1` 交回 ARM64；
     - **更优长期方案**：验证并启用 FE **IFC（`0x1fb50200`）** 独立流分类规则，按动态注册的 VXLAN UDP 端口列表、`IP/4`、`IP/47` 精准路由至 `RX17`，完全不碰 `CDM_VIP_QSEL`（保持 `RX04` 专供 DHCP/PPPoE）。
4. **回退与异常兜底**：所有 BUM（广播/未知单播/组播）、ARP/ND、分片包、超 MTU 包、GRE 异常标志位、以及隧道配置刚变更尚未刷新的流，统一原封不动回注 `CDM1` 由原生 Linux `vxlan.ko` / `ip_gre.ko` / `ipip.ko` 处理，确保协议 100% 兼容不黑洞。

---

## 5. 分阶段实施路线与验收门禁

| 阶段 | 内容 | 验收门禁 | 状态 |
|---|---|---|---|
| **Stage-0** | 静态双独立 NPU 固件（`998` 补丁 + Core 5 160B RV32I 心跳/PEEK32 + `verify-npu-core5.sh`） | 保留配置刷机成功；原厂 Wi-Fi 正常；Core 5 `PC` 位于 `0x8450xxxx`；uncached SHM `0x44600000` 心跳正常；Core 5 直读 QDMA0/QDMA1/FE 与 ARM64 一致 | **✅ 已实机通过（`96e7f49dfb`）** |
| **Stage-1** | 引入/移植 AMP Stub 热加载框架（对齐 `999-01`）+ 内核正式预留 `QDMA0 RX17/RX18` 与 `QDMA1 TX31` 于 `0x84700000..0x849FFFFF` | 运行期通过 `debugfs` 热停止/热加载 Core 6 固件成功（不重启路由器）；预留环 `IE` 全屏蔽且 Linux 零报错；Core 6 独立经 `TX31` 发包验证通过 | 待实施 |
| **Stage-2** | Core 6 单向 **VXLAN Decap** 闭环（零拷贝 `+50` + `GDM1` DSA `SP_TAG` + 非 VXLAN 包回注 `CDM1`）+ ARM64 控制面表下发 | 真实 VXLAN 流（如 `vxlan1100`）下 ARM64 CPU 明显下降；`lan4` 实抓到完整解封装内层包且 `GDM1_TX_RUNT` 不增长；DHCP/ARP/广播回退正常 | 待实施 |
| **Stage-3** | 补齐 **Encap** 方向（`RX18`）并扩展统一隧道表支持 **GRE / GRETAP / IPIP** | 双向 `iperf3`（大包 + 小包 UDP）实测吞吐与 ARM64 占用对比基线；长时间拷机零内存泄漏/零环卡死 | 待实施 |
| **Stage-4** | 四套共存联合集成（与 `Enceka/ponwrt` `sqm-npu` 及压缩至 Core 4+5 的 OAF 审计联合验证） | 四套子系统同时开启 24h 稳定运行；`sqm-npu` 限速与 OAF 识别准确；VXLAN/GRE/IPIP 延迟无抖动 | 待实施 |

---

## 6. 回滚与安全保障

- **Stage-0 快速回滚**：保留配置刷回 `master` 成品（`output/hg5585f-ct-6143fbec53/`），或临时不加载自定义固件（AMP Stub 默认开机 Core 4/5/6/7 空闲待命，不写 `debugfs` 即不影响数据面）。
- **分支同步约束**：所有开发提交严格走 `local -> GitHub -> CCS` 同一分支（当前 `exp/npu-custom-fw`），禁止在 CCS 直接改源码，刷机前必做 `/etc/backup.tar.gz` 备份与 `sysupgrade -T` 检验，仅允许保留配置参数 `sysupgrade -c -v`。
