# NPU policy PoC 配置

The PoC accepts one declarative IPv4 rule. The runtime UCI driver maps its
`npu_policy` section into this model; the Python reference compiler is used by
host tests and fixture generation.

| Field | Required | Meaning |
| --- | --- | --- |
| `enabled` | no | Must be `true` for the PoC. |
| `ingress` | yes | Linux ingress interface, limited to `IFNAMSIZ`. |
| `source` | yes | IPv4 CIDR. |
| `destination` | yes | IPv4 CIDR, also programmed into FE IFC page 2. |
| `protocol` | no | `any`, `tcp`, or `udp`. |
| `dst_port_min`, `dst_port_max` | no | Inclusive destination-port range. |
| `mark` | yes | Non-zero logical policy ID; it is not a Linux `skb->mark`. |
| `egress` | yes | Resolved output interface. |
| `next_hop` | yes | IPv4 neighbor used to resolve the destination MAC. |
| `dec_ttl` | no | Defaults to `true` for L3 forwarding. |

建议在 `/etc/config/npu_policy` 中只保留一个 `policy 'main'` 段：

```uci
config policy 'main'
	option enabled '1'
	option ingress 'br-lan'
	option source '192.168.99.0/24'
	option destination '192.168.199.0/24'
	option protocol 'udp'
	option dst_port_min '20000'
	option dst_port_max '30000'
	option mark '0x100'
	option egress 'lan4'
	option next_hop '192.168.99.254'
	option dec_ttl '1'
```

- `ingress` 和 `egress` 必须已经 up。`ingress` 可以是桥，例如 `br-lan`；控制面会记录该桥下所有 AN7581 GDM 端口的 RX `SPORT`，Core 6 只卸载这些入口。Wi-Fi 仍由 Linux 回退处理。
- `destination` 是 FE IFC 的候选前缀；Core 6 再检查 `ingress + source + destination + protocol + dport`。负匹配、分片、非首包和格式不支持的数据包会经 `CDM1` 回注 Linux。
- `egress` 是实际连接旁路由的接口。若它是桥，控制面会按下一跳 MAC 查 FDB，得到物理 GDM 口、DSA tag 和 NBQ。
- `next_hop` 在安装时必须已处于 `NUD_VALID`。启动脚本会重试最多五次，等待 LAN/ARP 就绪。
- `mark` 是策略 ID，也是 Linux `skb->mark` 的回退值；它不是随硬件报文额外携带的字段。NPU 命中时在 Core 6 内部执行同值 mark 和直接转发，Linux 看不到该包。
- `dec_ttl` 默认为 `1`。直接 L3 转发通常必须开启；关闭后会保留原 TTL。

应用和排障：

```sh
/etc/init.d/npu-policy enable
uci set npu_policy.main.enabled='1'
uci commit npu_policy
/etc/init.d/npu-policy reload
/usr/sbin/npu-policyctl status
nft list table inet npu_policy
ip rule show
ip route show table 100
cat /sys/kernel/debug/airoha_npu_tunnel/status
```

`npu-policyctl apply` 先安装等价的 nftables mark 和 table 100 策略路由，再通过 generic netlink 发布 NPU 规则。NPU 安装成功后 nftables 规则仍会保留，因为 `CDM1` 回注、Wi-Fi、分片和异常路径都必须继续经过同一套 Linux mark/route。只有 `clear` 或禁用策略时才会删除两者。

PoC 当前限制：

- 只支持一个 IPv4 五元组子集规则，不支持 `!=`、IPv6、NAT、连接跟踪或按 `ct mark` 分流。
- 快速路径是无状态、单向的，不依赖旁路由回包；回程由旁路由直接发给客户机，主网关不参与。
- FE IFC 只使用目标前缀作为收缩条件。rule 50 保留给 policy，Core 6 隧道规则使用 51–79；rule 40 在实机被原厂占用，不能复用。
