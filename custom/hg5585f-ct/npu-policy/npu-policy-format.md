# NPU policy PoC format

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

The fast path is unidirectional and does not use conntrack. The nftables
fallback emits an equivalent stateless match and calls `notrack` before the
mangle chain sets the logical mark.
