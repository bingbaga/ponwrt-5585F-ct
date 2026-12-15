# NPU / PPe Policy Review

## 生产架构结论（2026-12-12 实机验收通过）

- **PPe-first 单向 FOE（`option engine 'ppe'`，补丁 `999-02-net-airoha-ppe-policy-flow.patch`）已成为生产策略分流路径**：
  - **零 CN 列表灌入 NPU Core 6**：4,137 条 CN IPv4 CIDR 完全留在 Linux `nftables`（`flags interval; auto-merge` 命名集合，ARM64 加载 4 秒），`FE_IFC_EN=0`、`rx17_dma` 全程不动。
  - **CN 直连零干扰**：`action='direct'` 在 `raw` 与 `mangle` 链均仅执行 `return`（不加 `notrack`），成熟直连流保持 conntrack 并享受双向 PPE flowtable 硬件卸载。
  - **不对称同 LAN 旁路由硬件单向卸载**：仅 `action='route'` 的精确 32-bit mark（最多 8 条策略路由，注册至 `/sys/kernel/debug/ppe/policy_marks` 并绑定网关 IP）在发包路径登记预分配软件候选（上限 512 并发槽位），经 PPE1 正常 miss 仲裁绑定同五元组无 NAT 单向 `IPV4_HNAPT` FOE（支持 DSA `lan2..4` 与直连 `lan1`）。
  - **实机数据面验收（详见 `custom/hg5585f-ct/npu-policy/evidence/ppe-first-acceptance.md`）**：10 客户端双 mark（5 UDP `0x100` + 5 TCP `0x101`）10/10 并发绑定、10,302/10,302 UDP + 5,300/5,300 TCP 零丢包转发、CN 直连 0/10 泄露；1G `lan4` 物理链路 1500B 实测 **997.9 Mbps（82.1 kpps，0 丢包，整机 ARM64 CPU 0.31%）**、64B 实测 **179.6 kpps（router 零丢包，整机 CPU 0.88%）**；日常同 MAC ARP 刷新零误清，网关 MAC 变更秒级精准清硬件表项。
- **旧版 ABI v8 FE IFC / NPU Core 6 策略路径（`option engine 'npu'`）转为研究路径**：因 Probe 2 已证伪 `FE IFC` 先于 PPE 查表（`PPE_FOE_FIRST_VERIFIED=0`），`engine='ppe'` 激活时会强制校验 `ifc_active=0` 并拒绝与重叠 NPU 隧道 IFC 共存。

---

## 历史研究记录：NPU Core 6 mangle-mark / stateless policy PoC review

### 旧版 Core 6 路径结论

FE IFC 已通过 `192.168.199.0/24` 正例和相邻 `192.168.198.0/24` 反例验证目标 IPv4 前缀可以精准引流到独占 `QDMA0 RX17`。在这个边界成立的前提下，Core 6 可以对一个受限的无状态 IPv4 子集完成 ingress/source/destination/protocol/dport 判断、TTL 递减、L2 重写、逻辑 mark 和 TX31 直发。

这还不能称为通用的 nftables mangle 硬件卸载：NPU 快速路径没有产生 Linux `skb->mark`，也不执行任意 nft 表达式、conntrack、NAT、QoS 或后续路由查询。当前能力适用于“命中同一单规则并直接送旁路由，其他流量回 Linux 走等价 nft mark + table 100”的场景。

ABI v8 已加入 `Direct (PPe preferred)`、`Direct (Linux only)` 和
`Policy route` 三种执行结果，以及每次 direct flow-cache hit 都重新检查的
runtime/injection capability。PPe 分支使用未修改报文、action-zero TX31
metadata 和独立计数器；PPe 不可用或探针未验证时在入队前退回 CDM1。
PPe descriptor 已被 TX31 接受后若完成超时，只记录
`ppe_direct_tx_timeout`，不会再次回注 CDM1。

本轮实机 Probe 2 已失败：成熟 PPe FOE 存在时，LAN 侧上行包仍逐包进入
RX17，Core 6 的 `rx_pkts` 和 `cdm_fallback` 同步增长；关闭 IFC 后 RX17
停止增长而同一流继续传输。因此 `PPE_FOE_FIRST_VERIFIED=0`。当前实现在
`0.0.0.0/0` 捕获下只解决 Linux CPU 成本，不能宣称 CN 直连流量完全绕过
NPU。PoC 必须用 source/ingress 或更窄的目标 capture 隔离代理候选；不能
为了少数代理流量让全部直连 ACK 都经过 Core 6。

## 会话 257 的关键实机证据

- FE IFC DIPv4 使用 page 2，IPv4-valid 使用 page 8；前缀 key/mask 为 host-order `0xc0a8c700/0xffffff00`。
- 正例使 RX17 DMA index 前进并取到 `CRSN=0x1e` 的报文；把前缀改成相邻网段后 RX17 不前进。
- 恢复后 `FE_IFC_CFG=0x00ffbb1e`，RX16 未触碰，RX17 CPU/DMA index 追平。
- 在线权威 rule 50 已被此前的精确前缀试验证明可用；rule 40 被原厂规则占用。当前实现保留 rule 50 给 policy，Core 6 隧道规则使用 51..79。
- Core 6 零拷贝隧道基线约为 1,251 cycles/packet；增加策略表查找后仍需单独压测，不能直接引用此前的隧道吞吐作为 mark 分流吞吐。

## Core 6 策略热路径性能预估

策略描述符本地缓存后，每包不再复制 112 B。按优化前后 RV32 汇编，旧路径约 140 条 copy loop 指令被移除，其中包含 28 次 UNCACHED SHM word load 和 28 次本地 store；新路径只增加约 2–3 条本地 `cfg_seq` 比较指令。区间/状态表查询本身不变。

ABI v7 在上述本地表基础上增加 512 项、两路 set-associative 的 Core-local
flow cache。命中时只需计算完整 flow hash、校验 key、规则 `prefix_epoch` 与
`cfg_seq`，然后直接执行缓存动作；未命中才按最多 8 条规则做 first-match，并
写入缓存。缓存项为 28 B，总计 14 KiB，条目中的 32-bit LRU age 避免 16-bit
计数快速回绕。当前没有设备可达性，因此不把静态路径缩短换算成新的实机 PPS。

下表是基于已实测纯隧道基线 `1,251 cycles/packet` 和静态指令路径的工程预估，不是当前策略固件的实测值：

| 被引流包的策略路径 | 预估总 cycles/packet | 880 MHz 单核上限 | 1500 B 理论上限 |
| --- | ---: | ---: | ---: |
| `/16 none` 或 `all`，CN `not in` 的主要命中流量 | 1,350–1,700 | 约 518–652 Kpps | 约 6.2–7.8 Gbps |
| `mixed` 后做 `/8` 区间二分 | 1,550–2,100 | 约 419–568 Kpps | 约 5.0–6.8 Gbps |
| 旧版逐包复制描述符的 state-only 估算 | 1,450–1,900 | 约 463–607 Kpps | 约 5.6–7.3 Gbps |

对 `not in CN`，真正送往旁路由的绝大多数目标是 CN 正集之外的 `none` block，因此优先看 state-only 行。`in CN` 中命中范围覆盖完整 `/16` 的流量走 `all`，同样是一次状态读取；只有落在 894 个 `mixed /16` 的流量进入二分。

在常用线速下：

- 1 Gbps、1500 B 约 83 Kpps：state-only 约占 Core 6 的 13%–16%，mixed 约占 15%–20%。
- 2.5 Gbps、1500 B 约 208 Kpps：state-only 约占 32%–40%，mixed 约占 37%–50%。
- 64 B 小包：预计 state-heavy 为 300–380 Kpps，mixed-heavy 为 240–330 Kpps；这仍需上板压力测试确认。
- 每次配置重载仍会执行一次 112 B 复制，但不再进入逐包固定成本。

实际值会受 payload SHM 延迟、QDMA 环占用、TTL/L2 rewrite、traffic 的 mixed 占比以及旁路由回程影响。上表是旧 Core 6 研究路径的静态工程估算，不是当前 PPe-first 生产路径的实测值，也不应作为 SLA。

## `not in CN` 的取反设计

当前实现保留 CN 正集，只对一次精确成员查询取反。CN 快照的最小显式 IPv4 反集需要 9,412 个 prefix，而正集只要 2,807 个规范区间；生成反集既占更多 SHM，也要在每次导入后重新求补。

查表先看 `/16` 状态：`none` 和 `all` 都不做区间搜索，覆盖 98.64% 的地址空间；只有 894 个 `mixed` `/16` 进入所属 `/8` 桶二分，中位 7 次、95% 分位 10 次比较。对取反规则，`none` 会直接接受，`all` 会直接拒绝，`mixed` 先精确查正集再取反，因此没有引入反集或逐 prefix 扫描。

继续加 Bloom filter 会把哈希和误判带入约 1.36% 的 `mixed` 空间，当前收益理由不足。下一步若实机 profile 证明 `mixed` 是热点，可做一个稀疏 `mixed /16` 子索引，以额外 SHM 和发布复杂度换取更少二分；现有 `/8` 桶加 `/16` 状态已经是更稳妥的默认选择。

## 数据结构 double review

Cursor 与主 review 给出一致结论：保留当前 `/16` 2-bit 状态、`/8` bucket 和桶内有序区间二分。Radix trie 会增加 uncached SHM 指针追逐；全位图和 Roaring 对完整 IPv4 过大；Bloom/XOR filter 需要哈希、误判和二次精确查询；双状态表只会省一次布尔运算却增加 16 KiB/方向。Eytzinger 对 RV32IMC 的 in-order 执行收益没有证据，而 sparse `mixed /16` 子索引只有在实机采样显示 mixed 查询超过约 15% PPS，或让单包 cycle 明显偏离现有预算时才值得升级。

ABI v7 flow cache 修复后的第二轮 Cursor 复审逐项确认：跨 clear epoch 单调、逐规则 prefix epoch 不回退、零共享列表合法、cache miss 仅在稳定 `cfg_seq` 内写入，四项均为 PASS；这四处修复未引入新的 blocker/high、越界、空解引用或无界自旋。

## 已发现并处理的死机 / 断网风险

1. **已发生的启动 panic**：generic-netlink family 名原为 `airoha_npu_policy`，占 17 字节，超过 `GENL_NAMSIZ=16`（含 NUL）。严格 op 校验修复后，family 注册成功并进入 `genl_ctrl_event()`，触发 `CONFIG_FORTIFY_SOURCE` 的 `fortify_panic("strlen")`。现已改为 `airoha_policy`，并同时加入用户态 `_Static_assert` 和内核 `BUILD_BUG_ON`。
2. **已处理的 IFC 吸入后无人处理风险**：Core 6 `RUN` 后，旧代码等待 50 ms 即无条件设置 `core_running=true` 并开启 IFC。若固件状态为 `DEAD*`，策略流量会被吸到 RX17 却没有消费者。现在必须观察到 `magic=TUN3` 且 `state=2` 才开启 IFC；失败时停止 Core、保持 Linux/nftables 回退。
3. **停止超时不再伪装成功**：约 100–150 ms 的停止等待超时后保留 `core_running=true`，允许后续重试，避免控制面认为已经停止并尝试热加载。
4. **netlink 属性校验**：SET 使用显式 `nla_policy`，字符串长度、端口和地址在进入动作前校验；SET/CLEAR 要求 admin 权限。
5. **npuctl 配置注入边界**：接口名限制为 15 字节和合法字符集；CIDR、下一跳、协议和端口范围均校验；`any` 协议不得叠加端口过滤。
6. **回退路径不再被误删**：NPU 安装成功后仍保留 `notrack + meta mark set` 与 table 100 策略路由。核心回注、Wi-Fi、分片和未覆盖流量仍会得到真实 Linux mark。
7. **capture netlink 协议曾会在运行时失效**：用户态发送完整 CIDR，内核却只按普通 IPv4 地址校验；同时原 containment 判断是把 FE IFC 参数与自身比较。现已让内核解析完整 CIDR，要求地址/前缀与 FE IFC 参数一致，并逐项验证目标列表是否全部被 capture 覆盖。
8. **短包/非法 IPv4 头部误命中**：Core 6 现在先校验 IHL 和 IP total length；无法读取 TCP/UDP 目标端口时，带端口范围的条件不会被当成 `dport=0` 命中。
9. **大列表线性扫描已移除**：ABI v6 在保存时把 CIDR 合并为有序、互不重叠的区间，按 `/8` 切开，并在内核重新验证后生成 `/16` 2-bit 状态表和 `/8` 桶索引。`not in` 对精确成员结果取反，不生成反集；当前 CN 快照的 4,137 个 IPv4 CIDR 规范化为 2,807 个区间。
10. **只在目标方向配置列表时的空洞已修复**：审计发现 source count 为 0、destination count 非 0 时，内核虽解析了目标区间却没有复制到共享池。现已补上目标区间复制，并增加 shell 回归测试和 patch 契约检查，覆盖典型 `daddr not in CN` 配置。
11. **控制面等待有上界**：netlink 客户端增加 5 秒 `SO_RCVTIMEO`，异常内核状态返回错误给 reload，不再让 LuCI 保存流程无限等待。
12. **TTL 过期导致的 RX17 描述符停滞已修复**：双审发现策略命中且 TTL<=1 时原代码 `break` 整个 burst，跳过 refill 与 head/tail 前进，会让同一 done descriptor 被反复处理。现改为跳到 CDM1 Linux 回退标签，仍完成 refill，并由 Linux 处理 TTL 过期或 ICMP。
13. **持久 odd `cfg_seq` 的 Core 6 忙等已加上界**：表重载等待最多 88M cycles（约 100 ms）；超时后清除本核的 `policy_rule_count` 并保留旧隧道快照，策略包回退，heartbeat 不再永久停住。
14. **112 B 策略描述符不再逐包复制**：Core 6 本地表现在保存 `cfg_seq` 和策略描述符，只在稳定 even sequence 的表 reload 中复制。每包先确认真实 SHM sequence 与本地快照一致，动作前再校验一次；配置变化或 odd sequence 会跳过旧快照。优化移除了热路径上的 28 次 UNCACHED word load 和 28 次本地 store。
15. **ABI v7 多规则和 flow cache 已实现**：最多 8 条 UCI 顺序规则、8 个动作对象、10 个共享列表、512 项两路缓存均已接入 LuCI、快照编译器、netlink、内核 SHM 和 Core 6；未支持规则从第一条开始截断 NPU 前缀，后续规则继续由 nftables/Linux 处理。
16. **大对象不再用 `kzalloc()`**：加入 ABI v7 列表状态后，`airoha_npu_tunnel` 约 240 KiB，连续页分配可能失败。初始化及错误/卸载路径已改为 `kvzalloc()` / `kvfree()`，并有补丁契约测试。
17. **固定宽度 netlink 字符串不再越界解析**：capture 使用 `strnlen()` 有界检查，gateway/egress/ingress 先 `strscpy()` 到 NUL 结尾缓冲并检查返回值；无终止或超长字符串返回 `-EINVAL`，不会继续发布半成品动作。
18. **跨 `/8` 规范区间已修复**：区间合并可能跨高字节边界。内核现在为区间覆盖的每个 `/8` bucket 写入 start/end 索引，并允许 `/16` 状态覆盖完整区间；这保证 CN 等导入列表不会因跨 bucket 被整体拒绝。
19. **共享列表上限在用户态截断**：第 11 个共享列表会停止 NPU 前缀，而不是上传一个必然被内核拒绝的超限快照；完整 nftables 规则不受影响。
20. **缓存 epoch 选择性失效**：列表内容 generation、动作/MAC/mark 和规则引用共同参与 `rule_equal()`；改动第 i 条规则只推进 i 及之后的 `prefix_epoch`。此前规则的缓存项保持有效，陈旧项通过 epoch miss 和两路 LRU 自然替换。
21. **Cursor 双审发现的跨 apply 复活已修复**：`clear` 现在保留并递增 `policy.epoch`；逐规则 epoch 使用 `max(running, changed ? new : old[i])`，不会再折叠中间历史代次。缓存 miss 的写入也延后到 `cfg_seq` 稳定检查之后。
22. **无地址列表的合法规则不再被误拒**：仅按 ingress/protocol/dport 匹配的快照允许 `list_count=0`，同时仍校验不超过 10 个共享列表。
23. **PPe 直接路径默认关闭**：ABI v8 只在 runtime ready 与注入验证同时存在时选择 PPe；Probe 2 已失败，因此 FOE-first 位固定为 0。debugfs arm 只供隔离探针使用，正常启动不会自动设置。
24. **PPe 入队与回退边界**：所有 capability 检查发生在 TX31 描述符入队前；描述符被接受后发生完成超时不会重传 CDM1，避免同一报文两份。
25. **destination not-in 必须限定来源**：仅按目标 `not in CN` 且没有 source list 的规则会拒绝 NPU 发布，完整 nftables/Linux 规则仍可继续承载。

## 仍存在但不能等同于系统死机的风险

- 控制面只能在策略安装时解析旁路由 ARP/DSA 元数据。之后若旁路由 MAC 或 egress 映射变化，policy 动作不会像隧道表那样自动重新解析，需要 `npu-policyctl apply` 重载；否则可能短期转发到旧 MAC。
- FE IFC 写入的寄存器轮询只有 1 ms 上限且当前忽略超时返回；硬件异常时最坏表现为规则写入不完整和流量回退，不是 CPU 永久卡死，但应补错误返回与回滚。
- Core 6 TX31 完成轮询有约 8.8M cycle 上限（880 MHz 下约 10 ms），属于有界自旋；持续超时只会让该核丢包并增加 `tx_err`，不会永久卡住 ARM64。
- `core_ready` 失败时已停止 Core 且不启用 IFC；模块卸载遇到 stop timeout 的长期 DMA/环回收仍需在上板热卸载测试中验证。PoC 不应在运行中反复 unbind 驱动。
- ABI v8 镜像仍需重新刷入后完成 Probe 1；在探针通过前，生产 capability 保持关闭，当前构建通过不等于 PPe 注入数据面通过。
- NPU hit 直接从 Core 6 经 TX31 发往旁路由，因而跳过命中包的后续 Linux netfilter、NAT、QoS 和转发统计；需要这些能力的流量应保持 nftables/Linux 回退，或明确接受快路径语义。
- `not in CN + 0.0.0.0/0` 当前不会自动把私有、回环、链路本地、组播和保留 IPv4 并入排除集合。纯 CN geoip 会把私网目标也判成“非 CN”，因此使用前必须把这些保留网段并入同一地址列表；下一版应增加显式 UI 开关，并把同一个有效集合同时用于 nftables 和 NPU。
- CN 级 fallback 当前把 4,137 个 CIDR 生成匿名 nft set 并写入 batch 文件。实机已验证可在约 4 秒内加载；后续仍可改用共享的 named/interval set，减少重复解析。

## 功能完成度

| 能力 | 当前状态 |
| --- | --- |
| PPe-first 生产控制面（`engine=ppe`） | **实机 PASS**：Linux 完成 CN 判断与首包 mark，Core 6/IFC 不参与 |
| 大规模 CN `in`/`not in` | **实机 PASS**：4,137 个 IPv4 CIDR 在 Linux interval set 中约 4 秒加载；IPv6 忽略 |
| 多规则、拖拽排序、最多 8 条 NPU 等价前缀 | 已实现并通过主机与 LuCI 契约测试 |
| 精确 mark、最多 8 条策略路由、网关 IP 绑定 | **实机 PASS**：双 mark 并发注册和清理正常 |
| 首包后软件候选与 PPe miss 仲裁 | **实机 PASS**：10 个多客户端流 10/10 绑定，0 collision、0 commit error。绑定只在 miss 路径按硬件上报的索引提交。曾试验首包按软件哈希直接提交，结果写入 DRAM 区而硬件只查 SRAM 索引，形成永不老化的孤儿表项，已撤回；现由周期扫描清理无属主 BND 表项，释放时写 INVALID 后读回校验 |
| PPe 单向 FOE、TTL 递减、IPv4 checksum、L2 重写 | **实机 PASS**：同 LAN 非对称旁路由路径由独立 wire sink 验证 |
| 非 CN UDP/TCP 多流转发 | **实机 PASS**：UDP 10,302/10,302、TCP 5,300/5,300，零丢包/重复 |
| CN 直连保持 Linux/conntrack 路径 | **实机 PASS**：CN 侧路由泄露 0/10，raw/mangle 均不 `notrack` |
| FOE 生命周期、短流 GC、硬件老化、MAC 精确失效 | **实机 PASS** |
| 动态 ARP/egress 刷新 | 部分完成：同 MAC 刷新不误清，网关 MAC 变化会清理 FOE；变化后的自动重新解析仍需 `npu-policyctl apply` |
| 1G `lan4` 持续转发性能 | **实机 PASS**：1500B 997.9 Mbps / 82.1 kpps / 0 丢包 / ARM64 CPU 0.31% |
| 2.5G 物理链路性能 | 未实测；当前 2.5G 数据不宣称 |
| LuCI 地址 CIDR 编辑/文件上传、路由标记规则、策略路由三页 | 已实现中文摘要与详情弹窗，并通过契约测试 |
| 失败开放与干净恢复 | **实机 PASS**：stop/clear 后无 nft 表、无 policy `ip rule`、marks/bound/pending 归零 |
| 旧 Core 6 FE IFC 精准引流 | 研究路径正反例已验证；因 PPe-first 不依赖 Core 6，未用于当前生产路径 |
| 旧 ABI v8 Core 6 TX31 `Direct (PPe preferred)` | 代码和能力门禁已完成，仍为研究路径；`PPE_FOE_FIRST_VERIFIED=0`，生产关闭 |
| 通用 nftables 表达式、ct mark、NAT、QoS、任意 Linux `skb->mark` 下沉 | 未实现；PPe-first 只下沉已声明规则的首包分类结果 |
| `not in CN + 0.0.0.0/0` 保留网段排除 | 需在列表中显式加入私网、回环、链路本地、组播和保留地址；尚无自动 UI 开关 |

面向单一旁路由、CN 直连的 **PPe-first 生产策略路径已经完成实机验收**，可用 `engine='ppe'` 启用；仓库默认仍保持关闭，清理后的实机状态为无 mark、无 bound/pending、无 nft policy 表或 policy `ip rule`，`ifc_enabled=0`、`rx17_dma=2`。

剩余重点是 2.5G 物理链路实测、网关 MAC/egress 变化后的自动重新解析，以及通用 nftables 语义扩展。旧 ABI v8 Core 6 direct/IFC 路径仍作为研究能力保留，不代表当前生产数据面。

## 用户态配置

LuCI 菜单为 **Network → NPU Policy**，包含 **Address Lists**、**Mangle Rules**、**Policy Routes** 三页。列表页保存命名前缀；规则页支持拖拽排序、源/目标列表和 `in`/`not in`；动作选择直连或具体策略路由；策略路由页配置 gateway、可选 device、mark 和 table。

`device` 可留空，Linux `ip route` 回退仍会工作；当前 Core 6 TX31 快路径需要具体 egress device 才能解析邻居和出口元数据，因此留空时该规则只走 nftables/Linux 回退。

等价 UCI 示例：

```uci
config settings 'settings'
	option enabled '1'
	option npu_capture '192.168.0.0/16'

config address_list 'lan_clients'
	option name 'LAN Clients'
	list entry '192.168.99.0/24'
	list entry '192.168.100.0/24'

config address_list 'remote_targets'
	option name 'Remote Targets'
	list entry '192.168.199.0/24'
	list entry '192.168.200.0/24'

config policy_route 'side_router'
	option name 'Side Router'
	option gateway '192.168.1.155'
	option device 'br-lan'
	option mark '0x100'
	option table '100'

config rule 'rule_1'
	option enabled '1'
	option name 'LAN clients to side router'
	option ingress 'br-lan'
	option src_list 'lan_clients'
	option src_invert '0'
	option dst_list 'remote_targets'
	option dst_invert '0'
	option protocol 'udp'
	option dport_min '20000'
	option dport_max '30000'
	option action 'route'
	option route 'side_router'
	option npu_capture '192.168.192.0/18'
	option dec_ttl '1'
```

```sh
uci set npu_policy.main.enabled='1'
uci commit npu_policy
/etc/init.d/npu-policy enable
/etc/init.d/npu-policy reload
/usr/sbin/npu-policyctl status
```

排障：

```sh
nft list table inet npu_policy
ip rule show
ip route show table 100
cat /sys/kernel/debug/airoha_npu_tunnel/status
cat /sys/kernel/debug/airoha_npu_tunnel/table
```

停止并恢复普通 Linux 路由：

```sh
uci set npu_policy.main.enabled='0'
uci commit npu_policy
/etc/init.d/npu-policy reload
```

配置中的 `mark` 在 Linux 回退路径上是真实 `skb->mark`，在 NPU 快速路径上是内部逻辑 ID。旁路由本身不会从以太网帧看到这个 mark。

## 当前构建验证

- `python3 -m unittest discover -v custom/hg5585f-ct/npu-policy/tests`：当前 **112/112 通过**。覆盖 PPe-first 单流/多流生命周期、mark 注册、MAC/FDB 精确失效、DSA tag/user-port 解析、中文 LuCI 摘要/详情弹窗契约、8 条顺序规则、action 0、`not in`、跨 `/8` 区间、两路 LRU、选择性 epoch、跨 clear 单调 epoch、零共享列表、稳定 `cfg_seq` 插入、10 列表上限、无终止 netlink 字符串和大对象分配器契约。
- CN fixture：5,424 行、4,137 个 IPv4 CIDR、1,287 个忽略的 IPv6 项；规范化为 2,807 个 `/8` 区间。`/16` 状态为 60,484 `none`、4,158 `all`、894 `mixed`，98.64% 的 `/16` 查询无需二分。
- 本地 LuCI JavaScript `node --check`、shell `sh -n` 和 `git diff --check` 通过。
- CCS 删除目标 Linux build dir 后，从全新 Linux 6.18.60 解包开始成功应用 998-92 与 998-93；最终 `vmlinux` 和 `airoha_npu_tunnel.o` 都包含 `airoha_policy_set/get/clear` 与隧道 init/deinit 符号。
- RV32 Core 6：8,450 B，SHA256 `490fb1f999a43ab261d6409ca3207a2300fe8219d04f469b39548ee609279322`；仅有 `.text`，无未解析符号；`-fstack-usage` 最大静态帧 20,320 B，构建脚本硬限制 32,768 B。
- rootfs 与 manifest 包含 `npu-policy - 1`、`luci-app-airoha-npu - 1.4.0-r1`、`luci-i18n-airoha-npu-zh-cn`、三页 LuCI、RPCD、CLI、netlink 客户端、`/etc/npu-policy/lists` 和两份同一份 8,450 B Core 6 固件。
- initramfs recovery SHA256：`2cc4786593e252ce03622686a20f66a8ab590dcae532e31cceaf729a4969acaf`。
- squashfs sysupgrade SHA256：`758e93fa41791755133e4ff363319354d6440bfaad3d6913ed378bd92ab9db12`。
- manifest SHA256：`b6bb1321a42c936da2acde507f0b6ba6e6c58ce523111701058b856f78164b6a`。
- 本次构建时 `key-build` / `key-build.ucert` 不存在，因此镜像没有嵌入签名；不应把 SHA256 当作签名校验结果。
- 镜像 revision 仍为 `r43460-ae39e00a9c`；本次修正位于工作树的后续提交范围，镜像版本字符串不会反映最新提交哈希。
