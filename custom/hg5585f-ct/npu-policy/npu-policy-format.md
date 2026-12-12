# NPU Policy 配置格式

`/etc/config/npu_policy` 使用地址列表、策略路由和有序 mangle 规则三个层次。LuCI 的 **Network → NPU Policy** 页面编辑同一份配置。

```uci
config settings 'settings'
	option enabled '1'
	option engine 'ppe'
	# npu_capture 仅在旧版 engine='npu' 调试路径使用；engine='ppe' 下已弃用且不下发
	option npu_capture '192.168.0.0/16'

config address_list 'lan_clients'
	option name 'LAN Clients'
	list entry '192.168.99.0/24'

config address_list 'targets'
	option name 'Targets'
	list entry '192.168.199.0/24'
	# LuCI FileUpload 可写入此选项；path 必须位于 /etc/npu-policy/lists
	option source_file '/etc/npu-policy/lists/cn-ipv4.txt'

config policy_route 'side_router'
	option name 'Side Router'
	option mark '0x100'
	option table '100'
	option gateway '192.168.99.254'
	option device 'br-lan'

config rule 'rule_1'
	option enabled '1'
	option name 'LAN to side-router targets'
	option ingress 'br-lan'
	option src_list 'lan_clients'
	option src_invert '0'
	option dst_list 'targets'
	option dst_invert '0'
	option protocol 'udp'
	option dport_min '20000'
	option dport_max '30000'
	option action 'route'
	option route 'side_router'
	option npu_capture '192.168.192.0/18'
	option dec_ttl '1'
```

规则按 UCI 顺序执行 first-match。`src_list`/`dst_list` 可以是空；`invert=1` 表示 `not in`。`action` 为：

- `direct`：不设置 mark，退出 mangle 链并走 Linux 主路由。
- `route`：设置关联 `policy_route` 的 mark，命中所选 `ip rule` 并走对应路由表。

`policy_route.device` 可省略。`gateway`、`mark`、`table` 必须分别唯一且有效。`npu_capture` 是 FE IFC 的正向引流范围，可覆盖地址列表范围；Core 6 仍会精确检查列表，被宽范围吸入但不匹配的包回注 Linux。

## PPe-first 模式（默认 `option engine 'ppe'`）

- **FE IFC 保持关闭（`FE_IFC_EN=0`）**：`apply` 会先调用 `npu-policy-netlink clear` 并校验 `ifc_active=0` / `ifc_enabled=0`；若 NPU 隧道占用了重叠的 FE IFC 规则，则拒绝启用 PPe-first 策略引擎并保持 Linux nftables/ip-rule 回退生效。
- **零 CN 列表灌入 NPU Core 6**：CN 地址集完全留在 Linux `nftables`（超过 16 条 CIDR 自动生成 `flags interval; auto-merge` 命名集合），不上传任何规则快照到 Core 6。
- **raw / mangle 链分离**：`action='direct'` 规则在 `raw` 和 `mangle` 链中均仅执行 `return`（**绝不加 `notrack`**），保证 CN 直连流量保留 conntrack 并正常享受双向 PPE flowtable 硬件卸载；仅 `action='route'` 规则执行 `notrack return` 与 `meta mark set`。
- **单向 PPE FOE 绑定**：被标记的路由流经 `airoha_dev_xmit_common` 时向内核 `/sys/kernel/debug/ppe/policy_marks` 注册的精确 mark（最多 8 条策略路由）匹配后登记软件候选，由 PPE1 正常 miss 仲裁绑定同元组单向 `IPV4_HNAPT` FOE；不对称旁路由回包无需经过主路由。
- `action='linux'` 在 `engine='ppe'` 下不支持并会被校验拒绝；`npu-policyctl ppe-flush` 可立即清空所有单向策略候选与硬件 FOE。

## 旧版 NPU Core 6 研究边界（`option engine 'npu'`）

当前只允许第一条启用的 `route` 规则下沉 Core 6。以下情况自动留在 nftables：

- 第一条启用规则是 `direct`；
- 单个 source/destination 列表合并后超过 4,096 个区间，或两个列表合计超过 6,144 个区间；
- policy route 没有指定 `device`，或 ARP/端口暂时无法解析；
- `npu_capture` 缺失，或不能满足目标列表的条件；
- 报文未命中、分片、非首片、Wi-Fi、非 IPv4 或协议范围受支持性不足。

同一规则里的多个 IPv4 CIDR 在保存时合并成有序、互不重叠的连续区间，并按 `/8` 边界拆分。每个方向带一张 2-bit `/16` 状态表和 257 项以内的 `/8` 索引。Core 6 先查 `/16` 状态：`none`/`all` 一次判断，只有 `mixed` 才在该 `/8` 桶内二分。`not in` 直接对精确成员结果取反，不生成反集。

Core 6 在共享内存的 range pool 上查询，不把大型数组复制到 RV32 栈。逐包查询由 `cfg_seq` 前后校验保护；控制面更新期间自动回注 Linux。大型导入文件只接受 IPv4，每行一个 CIDR；空行、`#` 注释和 IPv6 行会被忽略，非法 IPv4 行会拒绝整个 reload。

完整 IPv4 的 `not in CN` 需要 `npu_capture '0.0.0.0/0'`。仅排除 CN 会把私网、回环、链路本地、组播和本机地址也送入旁路由，因此逻辑排除列表应同时包含 CN 与这些保留网段。

NPU 命中时不会产生可被 Linux 观察的 `skb->mark`；它直接执行 route 所解析出的 L2/TX31 动作。nftables 的 `notrack + meta mark set` 和 `ip rule/table` 始终保留给回注及不支持路径。

修改配置后：

```sh
uci commit npu_policy
/etc/init.d/npu-policy reload
/usr/sbin/npu-policyctl status
nft list table inet npu_policy
ip rule show
ip route show table 100
```

旧的单 `policy 'main'` 配置仍可读取兼容，但新界面会使用上述 section 模型。
