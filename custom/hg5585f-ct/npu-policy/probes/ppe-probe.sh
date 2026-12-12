#!/bin/sh
set -u

COUNTER_FILE=${NPU_PPE_COUNTER_FILE:-/sys/kernel/debug/airoha_npu_tunnel/ppe_probe}
TRAFFIC_HELPER=${NPU_PPE_TRAFFIC_HELPER:-}
RESTORE_HELPER=${NPU_PPE_RESTORE_HELPER:-}
EVIDENCE_FILE=${NPU_PPE_EVIDENCE_FILE:-/var/run/npu-policy/ppe-probe.json}

usage() {
	echo "usage: ppe-probe.sh {ppe-inject|foe-first} --dst IP --proto {tcp|udp} --dport PORT --count N" >&2
	exit 2
}

valid_ipv4() {
	printf '%s\n' "$1" | awk -F. '
		NF != 4 { exit 1 }
		{
			for (i = 1; i <= 4; i++)
				if ($i !~ /^[0-9]+$/ || $i < 0 || $i > 255)
					exit 1
		}'
}

read_counter() {
	[ -f "$COUNTER_FILE" ] || return 1
	awk -F= -v key="$1" '$1 == key { print $2; found = 1; exit } END { exit !found }' \
		"$COUNTER_FILE"
}

snapshot() {
	prefix=$1
	for key in ppe_hits ppe_bytes wan_packets linux_cpu_packets \
		linux_cpu_duplicates rx17_dma tx_timeout; do
		value=$(read_counter "$key") || return 1
		case "$value" in
			''|*[!0-9]*) return 1 ;;
		esac
		eval "${prefix}_${key}=\$value"
	done
}

json_counter_object() {
	prefix=$1
	eval "hits=\${${prefix}_ppe_hits}"
	eval "bytes=\${${prefix}_ppe_bytes}"
	eval "wan=\${${prefix}_wan_packets}"
	eval "cpu=\${${prefix}_linux_cpu_packets}"
	eval "dups=\${${prefix}_linux_cpu_duplicates}"
	eval "rx17=\${${prefix}_rx17_dma}"
	eval "timeouts=\${${prefix}_tx_timeout}"
	printf '{"ppe_hits":%s,"ppe_bytes":%s,"wan_packets":%s,"linux_cpu_packets":%s,"linux_cpu_duplicates":%s,"rx17_dma":%s,"tx_timeout":%s}' \
		"$hits" "$bytes" "$wan" "$cpu" "$dups" "$rx17" "$timeouts"
}

TRAFFIC_OK=true
RESTORE_OK=true
FAILURES=''
PROBE=${1:-}
case "$PROBE" in
	ppe-inject|foe-first) shift ;;
	*) usage ;;
esac

DST=''
PROTO=''
DPORT=''
COUNT=''
while [ "$#" -gt 0 ]; do
	case "$1" in
		--dst) [ "$#" -ge 2 ] || usage; DST=$2; shift 2 ;;
		--proto) [ "$#" -ge 2 ] || usage; PROTO=$2; shift 2 ;;
		--dport) [ "$#" -ge 2 ] || usage; DPORT=$2; shift 2 ;;
		--count) [ "$#" -ge 2 ] || usage; COUNT=$2; shift 2 ;;
		*) usage ;;
	esac
done

valid_ipv4 "$DST" || usage
case "$PROTO" in tcp|udp) ;; *) usage ;; esac
case "$DPORT" in ''|*[!0-9]*) usage ;; esac
[ "$DPORT" -ge 1 ] && [ "$DPORT" -le 65535 ] || usage
case "$COUNT" in ''|*[!0-9]*) usage ;; esac
[ "$COUNT" -gt 0 ] || usage

if snapshot before; then
	BEFORE_OK=true
else
	BEFORE_OK=false
	FAILURES="$FAILURES,\"counter_snapshot_before_failed\""
fi

if [ "$BEFORE_OK" = true ]; then
	if [ -z "$TRAFFIC_HELPER" ] || [ ! -x "$TRAFFIC_HELPER" ]; then
		TRAFFIC_OK=false
		FAILURES="$FAILURES,\"traffic_helper_unavailable\""
	elif ! "$TRAFFIC_HELPER" "$PROBE" "$DST" "$PROTO" "$DPORT" "$COUNT"; then
		TRAFFIC_OK=false
		FAILURES="$FAILURES,\"traffic_generation_failed\""
	fi
fi

if [ -n "$RESTORE_HELPER" ] && [ -x "$RESTORE_HELPER" ]; then
	if ! "$RESTORE_HELPER" "$PROBE"; then
		RESTORE_OK=false
		FAILURES="$FAILURES,\"restore_failed\""
	fi
fi

if [ "$BEFORE_OK" = true ] && snapshot after; then
	AFTER_OK=true
	delta_ppe_hits=$((after_ppe_hits - before_ppe_hits))
	delta_ppe_bytes=$((after_ppe_bytes - before_ppe_bytes))
	delta_wan=$((after_wan_packets - before_wan_packets))
	delta_cpu=$((after_linux_cpu_packets - before_linux_cpu_packets))
	delta_dups=$((after_linux_cpu_duplicates - before_linux_cpu_duplicates))
	delta_rx17=$((after_rx17_dma - before_rx17_dma))
	delta_timeouts=$((after_tx_timeout - before_tx_timeout))
	[ "$delta_ppe_hits" -eq "$COUNT" ] ||
		FAILURES="$FAILURES,\"ppe_hit_mismatch\""
	[ "$delta_rx17" -eq 0 ] ||
		FAILURES="$FAILURES,\"rx17_reentry\""
	[ "$delta_timeouts" -eq 0 ] ||
		FAILURES="$FAILURES,\"tx_timeout\""
	if [ "$PROBE" = ppe-inject ]; then
		[ "$delta_wan" -eq "$COUNT" ] ||
			FAILURES="$FAILURES,\"wan_packet_mismatch\""
		[ "$delta_dups" -eq 0 ] ||
			FAILURES="$FAILURES,\"cpu_duplicate\""
	fi
else
	AFTER_OK=false
	[ "$BEFORE_OK" = true ] &&
		FAILURES="$FAILURES,\"counter_snapshot_after_failed\""
	# Emit non-zero, well-formed values for absent snapshots.
	for prefix in before after; do
		for key in ppe_hits ppe_bytes wan_packets linux_cpu_packets \
			linux_cpu_duplicates rx17_dma tx_timeout; do
			eval "${prefix}_${key}=0"
		done
	done
	delta_ppe_hits=0 delta_ppe_bytes=0 delta_wan=0 delta_cpu=0
	delta_dups=0 delta_rx17=0 delta_timeouts=0
fi

if [ "$TRAFFIC_OK" != true ]; then
	PASSED=false
elif [ -n "$FAILURES" ]; then
	PASSED=false
else
	PASSED=true
fi

evidence_dir=${EVIDENCE_FILE%/*}
[ "$evidence_dir" = "$EVIDENCE_FILE" ] || mkdir -p "$evidence_dir"
BEFORE_JSON=$(json_counter_object before)
AFTER_JSON=$(json_counter_object after)
cat > "$EVIDENCE_FILE" <<EOF
{
  "probe": "$PROBE",
  "flow": {"dst": "$DST", "proto": "$PROTO", "dport": $DPORT},
  "requested_packets": $COUNT,
  "before": $BEFORE_JSON,
  "after": $AFTER_JSON,
  "delta": {"ppe_hits": $delta_ppe_hits, "ppe_bytes": $delta_ppe_bytes, "wan_packets": $delta_wan, "linux_cpu_packets": $delta_cpu, "linux_cpu_duplicates": $delta_dups, "rx17_dma": $delta_rx17, "tx_timeout": $delta_timeouts},
  "traffic_ok": $TRAFFIC_OK,
  "restore_ok": $RESTORE_OK,
  "failures": [${FAILURES#,}],
  "pass": $PASSED
}
EOF

[ "$PASSED" = true ]
