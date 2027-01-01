#!/bin/sh
# Honk (eBPF) 与 Airoha AN7581 硬件 PPE 共存精确门控脚本（保持 PPE 默认 bind_rate）
MODE="${1:-sync}"
FLAG_FILE="/var/run/honk-ppe-gate"
if [ "$MODE" = "sync" ]; then
    if pidof honk-core >/dev/null 2>&1; then
        MODE="enable"
    else
        MODE="disable"
    fi
fi
if [ "$MODE" = "enable" ]; then
    touch "$FLAG_FILE"
else
    rm -f "$FLAG_FILE"
fi
nft list chain inet fw4 offload_ft >/dev/null 2>&1 || exit 0
if [ "$MODE" = "enable" ]; then
    nft -f - <<'NFT'
flush chain inet fw4 offload_ft
add rule inet fw4 offload_ft meta l4proto != { tcp, udp } return
add rule inet fw4 offload_ft ct state != established return
add rule inet fw4 offload_ft meta l4proto { tcp, udp } th dport { 53, 853 } return
add rule inet fw4 offload_ft meta l4proto { tcp, udp } th sport { 53, 853 } return
add rule inet fw4 offload_ft meta mark & 0xc8000000 != 0x40000000 return
add rule inet fw4 offload_ft counter comment "honk-ppe-offload-hits"
add rule inet fw4 offload_ft flow add @ft comment "honk-ppe-gate"
NFT
else
    nft -f - <<'NFT'
flush chain inet fw4 offload_ft
add rule inet fw4 offload_ft meta l4proto != { tcp, udp } return
add rule inet fw4 offload_ft ct state != established return
add rule inet fw4 offload_ft meta l4proto { tcp, udp } th dport { 53, 853 } return
add rule inet fw4 offload_ft meta l4proto { tcp, udp } th sport { 53, 853 } return
add rule inet fw4 offload_ft counter comment "default-ppe-offload-hits"
add rule inet fw4 offload_ft flow add @ft comment "default-ppe-gate"
NFT
fi

# 加速 daens 透明代理命名空间 LAST_ACK 孤儿连接回收（Linux per-netns sysctl 不继承宿主）
if [ "$MODE" = "enable" ]; then
    (
        i=0
        while [ $i -lt 10 ]; do
            if ip netns list 2>/dev/null | grep -qw daens; then
                ip netns exec daens sysctl -wq net.ipv4.tcp_orphan_retries=2 2>/dev/null || true
                break
            fi
            sleep 1
            i=$((i + 1))
        done
    ) >/dev/null 2>&1 &
fi
