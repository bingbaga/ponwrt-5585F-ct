# NPU Policy 配置格式

`/etc/config/npu_policy` 使用地址列表、策略路由和有序 mangle 规则三个层次。LuCI 的 **Network → NPU Policy** 页面编辑同一份配置。

```uci
config settings 'settings'
	option enabled '1'
	option npu_capture '192.168.0.0/16'

config address_list 'lan_clients'
	option name 'LAN Clients'
	list entry '192.168.99.0/24'

config address_list 'targets'
	option name 'Targets'
	list entry '192.168.199.0/24'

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

## NPU 边界

当前只允许第一条启用的 `route` 规则下沉 Core 6。以下情况自动留在 nftables：

- 第一条启用规则是 `direct`；
- source/destination 列表超过 64 个 IPv4 CIDR；
- policy route 没有指定 `device`，或 ARP/端口暂时无法解析；
- `npu_capture` 缺失，或不能满足目标列表的条件；
- 报文未命中、分片、非首片、Wi-Fi、非 IPv4 或协议范围受支持性不足。

同一规则里的多个 IPv4 前缀被压成固定数组。Core 6 在共享内存的本地副本上执行成员判断；`in` 在首个命中时返回，`not in` 需要完整扫描以确认不存在。最多 64 项，且不调用 Linux、nft、UCI 或用户态。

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
