#!/bin/sh
# AN7581 原生硬件 QoS（借鉴 pbs05/ponwrt#164 思路，但只用主线接口，零自研内核模块）
#   - 整形：pon0 root HTB offload -> QDMA 通道 TRTCM（即 T-CONT 上行整形，PPE 硬转发流同样受控）
#   - 调度：HTB 叶子下挂 ETS offload -> 该通道 8 队列 2SP+6WRR
#   - 分类：独立 nft 表在 "flow add" 之前设置 meta priority（708 + 999-05 写入 PPE FOE QID）
# 只做"提权"不做"降级"：LAN 侧通道默认 SP，若引入低于默认的 bulk 档会在下行方向发生优先级反转。
# 默认关闭；stop 完全还原（删除 root qdisc + nft 表）。
. /lib/functions.sh

DEV=pon0
TABLE=airoha_hwqos
DP=/sys/kernel/debug/airoha-xpon-pon0/datapath
LOCK=/var/lock/airoha-hwqos.lock

log() { logger -t airoha-hwqos "$*"; echo "airoha-hwqos: $*"; }

detect_channel() {
	# T-CONT 通道 = 上行实际有包的 QDMA 通道（channel_N_tx_packets > 0，取最大者）；冷启动/重拨时最多退避等待 3s
	local attempt=0 ch
	[ -r "$DP" ] || return 1
	while [ "$attempt" -lt 4 ]; do
		ch=$(awk -F'[_: ]+' '/^channel_[0-9]+_tx_packets/ { if ($5 + 0 > max) { max = $5 + 0; c = $2 } }
			END { if (max > 0) print c }' "$DP")
		if [ -n "$ch" ]; then
			echo "$ch"
			return 0
		fi
		attempt=$((attempt + 1))
		[ "$attempt" -lt 4 ] && sleep 1
	done
	return 1
}

ports_set() {
	# "53 123 27015-27050" -> "53, 123, 27015-27050"
	echo "$*" | awk '{ for (i = 1; i <= NF; i++) printf "%s%s", (i > 1 ? ", " : ""), $i }'
}

nft_apply() {
	local p7="$1" p5="$2" p3="$3" rules=""
	[ -n "$p7" ] && rules="$rules
		meta l4proto { tcp, udp } ct original proto-dst { $(ports_set $p7) } meta priority set 7 return"
	[ -n "$p5" ] && rules="$rules
		meta l4proto { tcp, udp } ct original proto-dst { $(ports_set $p5) } meta priority set 5 return"
	[ -n "$p3" ] && rules="$rules
		meta l4proto { tcp, udp } ct original proto-dst { $(ports_set $p3) } meta priority set 3 return"
	nft delete table inet "$TABLE" 2>/dev/null
	# 独立表：不受 fw4 reload / honk-ppe-gate.sh 重写 offload_ft 影响；优先级 -5 早于 fw4 filter(0) 的 flow add
	# 用 ct original proto-dst 双向匹配：触发 flow add 的常是回复方向的 SYN-ACK，必须同样带上优先级
	nft -f - <<EOF
table inet $TABLE {
	chain classify {
		meta l4proto { icmp, ipv6-icmp } meta priority set 7 return$rules
	}
	chain forward {
		type filter hook forward priority filter - 5; policy accept;
		iifname "br-iptv" return
		oifname "br-iptv" return
		jump classify
	}
	chain output {
		type filter hook output priority filter - 5; policy accept;
		jump classify
	}
}
EOF
}

do_stop() {
	nft delete table inet "$TABLE" 2>/dev/null
	tc qdisc show dev "$DEV" 2>/dev/null | grep -q "qdisc htb 10: root" &&
		tc qdisc del dev "$DEV" root 2>/dev/null
	log "stopped (pon0 root qdisc and nft table removed)"
}

do_start() {
	local enabled up ch minor p7 p5 p3 q
	config_load airoha_hwqos
	config_get_bool enabled main enabled 0
	[ "$enabled" = 1 ] || { do_stop >/dev/null; return 0; }
	command -v tc >/dev/null || { log "tc not installed"; return 1; }
	config_get up main upload_mbit 0
	case "$up" in ''|*[!0-9]*|0) log "upload_mbit must be > 0"; return 1;; esac
	config_get ch main channel auto
	[ "$ch" = auto ] && ch=$(detect_channel)
	case "$ch" in [0-3]) ;; *) log "cannot detect T-CONT channel (PON not registered?)"; return 1;; esac
	# 通道 0 与 OMCI/OAM 控制帧共享 QDMA 通道，默认拒绝整形，需显式 force_channel0=1
	if [ "$ch" = 0 ]; then
		config_get_bool f0 main force_channel0 0
		[ "$f0" = 1 ] || { log "T-CONT on channel 0 shares OMCI path; set force_channel0=1 to override"; return 1; }
	fi
	minor=$ch; [ "$ch" = 0 ] && minor=4   # 驱动: HTB channel = classid minor % 4, ETS channel = handle major % 4
	config_get q main quanta "4000 1000 1500 1500 2000 3000"
	config_get p7 main prio7_dport "53 123 853"
	config_get p5 main prio5_dport "22 3389 41641"
	config_get p3 main prio3_dport ""

	modprobe sch_htb 2>/dev/null; modprobe sch_ets 2>/dev/null
	tc qdisc del dev "$DEV" root 2>/dev/null
	tc qdisc replace dev "$DEV" root handle 10: htb offload || { log "htb offload rejected"; do_stop; return 1; }
	tc class add dev "$DEV" parent 10: classid "10:$minor" htb rate "${up}mbit" ceil "${up}mbit" ||
		{ log "htb class rejected"; do_stop; return 1; }
	# 8 band：band0/1 = 队列 7/6 严格优先；band2..7 = 队列 0..5 WRR（AN7581 offload 要求的 priomap 布局）
	tc qdisc replace dev "$DEV" parent "10:$minor" handle "$minor:" ets bands 8 strict 2 \
		quanta $q priomap 2 3 4 5 6 7 1 0 2 3 4 5 6 7 1 0 ||
		log "ets offload rejected, keeping HTB shaper only (queues stay SP)"
	nft_apply "$p7" "$p5" "$p3" || log "nft classify table failed"
	log "started: channel=$ch rate=${up}mbit"
}

do_status() {
	local ch
	ch=$(detect_channel 2>/dev/null || echo "unknown")
	printf 'TCONT_CHANNEL=%s\n' "$ch"
	printf 'QDMA1_CHAN_QOS_MODE=%s\n' "$(devmem 0x1fb57040 2>/dev/null)"
	printf 'QDMA1_TXQ_CNGST=%s\n' "$(devmem 0x1fb570a0 2>/dev/null)"
	printf 'QDMA1_DYN_QUEUE_THR=%s\n' "$(devmem 0x1fb570ac 2>/dev/null)"
	echo "--- qdisc (offload summary) ---"
	tc -s qdisc show dev "$DEV" 2>/dev/null | awk '/^qdisc (htb|ets|mq) /{print; show=1; next} show && /Sent /{print; show=0}'
	echo "--- classes ---"
	tc class show dev "$DEV" 2>/dev/null
	echo "--- nftables ---"
	nft list table inet "$TABLE" 2>/dev/null || echo "(table inet $TABLE not loaded)"
	[ -r "$DP" ] && { echo "--- xpon datapath ---"; grep -E "^(tx_packets_|channel_[0-3]_tx_packets:)" "$DP"; }
}

exec 9>"$LOCK"
flock 9
case "$1" in
	start|reload|restart) do_start ;;
	stop) do_stop ;;
	status) do_status ;;
	*) echo "usage: $0 start|stop|reload|status"; exit 1 ;;
esac
