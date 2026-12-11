#!/bin/sh
set -u

COUNTER_FILE=${NPU_PPE_COUNTER_FILE:-/sys/kernel/debug/ppe/policy_probe}
SINK_COUNTER_FILE=${NPU_PPE_SINK_COUNTER_FILE:-/var/run/npu-policy/ppe-one-way-sink}
CONTROL_FILE=${NPU_PPE_CONTROL_FILE:-$COUNTER_FILE}
CONTROL_LOG=${NPU_PPE_CONTROL_LOG:-}
TRAFFIC_HELPER=${NPU_PPE_TRAFFIC_HELPER:-}
RESTORE_HELPER=${NPU_PPE_RESTORE_HELPER:-}
EVIDENCE_FILE=${NPU_PPE_EVIDENCE_FILE:-/var/run/npu-policy/ppe-one-way-probe.json}
BIND_TIMEOUT=${NPU_PPE_BIND_TIMEOUT:-100}
POLL_INTERVAL=${NPU_PPE_POLL_INTERVAL:-1}

usage() {
	echo "usage: ppe-one-way-probe.sh --mark HEX --proto {tcp|udp} --dst IP --sport N --dport N --settle-count N --count N" >&2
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

valid_port() {
	case "$1" in
		''|*[!0-9]*) return 1 ;;
	esac
	[ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

valid_count() {
	case "$1" in
		''|*[!0-9]*) return 1 ;;
	esac
	[ "$1" -gt 0 ]
}

read_counter() {
	case "$1" in
		sink_packets|sink_duplicates) file=$SINK_COUNTER_FILE ;;
		*) file=$COUNTER_FILE ;;
	esac
	[ -f "$file" ] || return 1
	awk -v key="$1" '
		{
			for (i = 1; i <= NF; i++) {
				split($i, pair, "=")
				if (pair[1] == key) {
					print pair[2]
					found = 1
					exit
				}
			}
		}
		END { exit !found }' "$file"
}

write_control() {
	command=$1
	if [ -n "$CONTROL_LOG" ]; then
		printf '%s\n' "$command" >> "$CONTROL_LOG" || return 1
	fi
	printf '%s\n' "$command" > "$CONTROL_FILE"
}

snapshot() {
	prefix=$1
	for key in armed mark candidates bound tuple_matches collisions \
		tuple_mismatch sink_packets sink_duplicates foe_packets \
		ifc_enabled rx17_dma; do
		value=$(read_counter "$key") || return 1
		case "$value" in
			''|*[!0-9]*) return 1 ;;
		esac
		eval "${prefix}_${key}=\$value"
	done
}

counter_json() {
	prefix=$1
	eval "armed=\${${prefix}_armed}"
	eval "mark=\${${prefix}_mark}"
	eval "candidates=\${${prefix}_candidates}"
	eval "bound=\${${prefix}_bound}"
	eval "matches=\${${prefix}_tuple_matches}"
	eval "collisions=\${${prefix}_collisions}"
	eval "mismatch=\${${prefix}_tuple_mismatch}"
	eval "sink=\${${prefix}_sink_packets}"
	eval "dups=\${${prefix}_sink_duplicates}"
	eval "foe=\${${prefix}_foe_packets}"
	eval "ifc=\${${prefix}_ifc_enabled}"
	eval "rx17=\${${prefix}_rx17_dma}"
	printf '{"armed":%s,"mark":%s,"candidates":%s,"bound":%s,"tuple_matches":%s,"collisions":%s,"tuple_mismatch":%s,"sink_packets":%s,"sink_duplicates":%s,"foe_packets":%s,"ifc_enabled":%s,"rx17_dma":%s}' \
		"$armed" "$mark" "$candidates" "$bound" "$matches" \
		"$collisions" "$mismatch" "$sink" "$dups" "$foe" "$ifc" \
		"$rx17"
}

add_failure() {
	case ",$FAILURES," in
		*,"$1",*) ;;
		*) FAILURES="$FAILURES${FAILURES:+,}$1" ;;
	esac
}

cleanup() {
	[ "$CLEANUP_DONE" = 0 ] || return "$CLEANUP_RESULT"
	CLEANUP_DONE=1
	CLEAR_OK=true
	RESTORE_OK=true
	if ! write_control clear; then
		state_armed=$(read_counter armed 2>/dev/null || echo 1)
		[ "$state_armed" = 0 ] || CLEAR_OK=false
	fi
	if [ -n "$RESTORE_HELPER" ]; then
		if [ ! -x "$RESTORE_HELPER" ] ||
		   ! "$RESTORE_HELPER" ppe-one-way "$MARK"; then
			RESTORE_OK=false
		fi
	fi
	if [ "$CLEAR_OK" = true ] && [ "$RESTORE_OK" = true ]; then
		CLEANUP_RESULT=0
	else
		CLEANUP_RESULT=1
	fi
	return "$CLEANUP_RESULT"
}

trapped() {
	trap - EXIT INT TERM HUP
	cleanup >/dev/null 2>&1 || true
	exit "$1"
}

MARK=''
DST=''
PROTO=''
SPORT=''
DPORT=''
SETTLE_COUNT=''
COUNT=''
while [ "$#" -gt 0 ]; do
	case "$1" in
		--mark) [ "$#" -ge 2 ] || usage; [ -z "$MARK" ] || usage; MARK=$2; shift 2 ;;
		--dst) [ "$#" -ge 2 ] || usage; [ -z "$DST" ] || usage; DST=$2; shift 2 ;;
		--proto) [ "$#" -ge 2 ] || usage; [ -z "$PROTO" ] || usage; PROTO=$2; shift 2 ;;
		--sport) [ "$#" -ge 2 ] || usage; [ -z "$SPORT" ] || usage; SPORT=$2; shift 2 ;;
		--dport) [ "$#" -ge 2 ] || usage; [ -z "$DPORT" ] || usage; DPORT=$2; shift 2 ;;
		--settle-count) [ "$#" -ge 2 ] || usage; [ -z "$SETTLE_COUNT" ] || usage; SETTLE_COUNT=$2; shift 2 ;;
		--count) [ "$#" -ge 2 ] || usage; [ -z "$COUNT" ] || usage; COUNT=$2; shift 2 ;;
		*) usage ;;
	esac
done

printf '%s\n' "$MARK" | grep -Eq '^0[xX][0-9a-fA-F]{1,8}$' || usage
MARK_NUM=$((MARK))
[ "$MARK_NUM" -gt 0 ] || usage
valid_ipv4 "$DST" || usage
case "$PROTO" in tcp|udp) ;; *) usage ;; esac
valid_port "$SPORT" && valid_port "$DPORT" || usage
valid_count "$SETTLE_COUNT" && valid_count "$COUNT" || usage
case "$BIND_TIMEOUT" in ''|*[!0-9]*) BIND_TIMEOUT=100 ;; esac
[ "$BIND_TIMEOUT" -gt 0 ] || BIND_TIMEOUT=100
case "$POLL_INTERVAL" in ''|*[!0-9.]*|.|*.*.*|*.) POLL_INTERVAL=1 ;; esac

FAILURES=''
CLEANUP_DONE=0
CLEANUP_RESULT=1
CLEAR_OK=true
RESTORE_OK=true
MEASURED=false
trap 'trapped 130' INT TERM HUP
trap cleanup EXIT

if ! snapshot before; then
	for key in armed mark candidates bound tuple_matches collisions tuple_mismatch \
		sink_packets sink_duplicates foe_packets ifc_enabled rx17_dma; do
		eval "before_${key}=0"
	done
	add_failure counter_snapshot_before_failed
fi

if [ "${before_ifc_enabled:-0}" != 0 ]; then
	add_failure ifc_enabled
fi
if [ -n "$TRAFFIC_HELPER" ] && [ ! -x "$TRAFFIC_HELPER" ]; then
	add_failure traffic_helper_unavailable
fi
if [ -z "$FAILURES" ] && ! write_control "arm $MARK"; then
	state_armed=$(read_counter armed 2>/dev/null || echo 0)
	state_mark=$(read_counter mark 2>/dev/null || echo 0)
	[ "$state_armed" = 1 ] && [ "$state_mark" = "$MARK_NUM" ] || add_failure arm_failed
fi

if [ -z "$FAILURES" ]; then
	if ! "$TRAFFIC_HELPER" bind "$MARK" "$DST" "$PROTO" \
		"$SPORT" "$DPORT" "$SETTLE_COUNT"; then
		add_failure bind_helper_failed
	fi
fi

if [ -z "$FAILURES" ]; then
	attempt=0
	while :; do
		if snapshot bind; then
			if [ "$bind_ifc_enabled" != 0 ]; then
				add_failure ifc_enabled
			fi
			if [ "$bind_rx17_dma" -ne "$before_rx17_dma" ]; then
				add_failure rx17_movement
			fi
			if [ "$bind_collisions" -gt "$before_collisions" ]; then
				add_failure collision
			fi
			if [ "$bind_tuple_mismatch" -gt "$before_tuple_mismatch" ]; then
				add_failure tuple_mismatch
			fi
			if [ "$bind_candidates" -gt 1 ]; then
				add_failure candidate_excess
			fi
			if [ "$bind_bound" -gt 1 ]; then
				add_failure bound_excess
			fi
			[ -z "$FAILURES" ] && [ "$bind_bound" -eq 1 ] && break
		else
			add_failure counter_snapshot_bind_failed
		fi
		[ -z "$FAILURES" ] || break
		attempt=$((attempt + 1))
		[ "$attempt" -lt "$BIND_TIMEOUT" ] || { add_failure bind_missing; break; }
		sleep "$POLL_INTERVAL"
	done
fi

if [ -z "$FAILURES" ]; then
	if [ "$bind_candidates" -ne 1 ] || [ "$bind_tuple_matches" -ne 1 ]; then
		[ "$bind_candidates" -eq 1 ] || add_failure bind_missing
		add_failure tuple_mismatch
	fi
	if [ "$bind_armed" != 1 ] || [ "$bind_mark" -ne "$MARK_NUM" ]; then
		add_failure arm_not_exact
	fi
fi

if [ -z "$FAILURES" ]; then
	if ! "$TRAFFIC_HELPER" measure "$MARK" "$DST" "$PROTO" \
		"$SPORT" "$DPORT" "$COUNT"; then
		add_failure measure_helper_failed
	else
		MEASURED=true
	fi
fi

if [ "$MEASURED" = true ]; then
	if snapshot after; then
		delta_candidates=$((after_candidates - bind_candidates))
		delta_bound=$((after_bound - bind_bound))
		delta_matches=$((after_tuple_matches - bind_tuple_matches))
		delta_sink=$((after_sink_packets - bind_sink_packets))
		delta_duplicates=$((after_sink_duplicates - bind_sink_duplicates))
		delta_foe=$((after_foe_packets - bind_foe_packets))
		delta_rx17=$((after_rx17_dma - bind_rx17_dma))
		[ "$delta_candidates" -eq 0 ] || add_failure candidate_changed
		[ "$delta_bound" -eq 0 ] || add_failure bound_changed
		[ "$delta_matches" -eq 0 ] || add_failure tuple_match_changed
		[ "$delta_sink" -eq "$COUNT" ] || add_failure sink_packet_mismatch
		[ "$delta_foe" -eq "$COUNT" ] || add_failure foe_packet_mismatch
		[ "$delta_duplicates" -eq 0 ] || add_failure duplicate
		[ "$delta_rx17" -eq 0 ] || add_failure rx17_movement
		[ "$after_ifc_enabled" = 0 ] || add_failure ifc_enabled
	else
		for key in armed mark candidates bound tuple_matches collisions \
			tuple_mismatch sink_packets sink_duplicates foe_packets \
			ifc_enabled rx17_dma; do
			eval "after_${key}=0"
		done
		delta_candidates=0 delta_bound=0 delta_matches=0 delta_sink=0
		delta_duplicates=0 delta_foe=0 delta_rx17=0
		add_failure counter_snapshot_after_failed
	fi
else
	if [ ! -f "$COUNTER_FILE" ] || ! snapshot after; then
		for key in armed mark candidates bound tuple_matches collisions \
			tuple_mismatch sink_packets sink_duplicates foe_packets \
			ifc_enabled rx17_dma; do
			eval "after_${key}=0"
		done
	fi
	delta_candidates=0 delta_bound=0 delta_matches=0 delta_sink=0
	delta_duplicates=0 delta_foe=0 delta_rx17=0
fi

if [ ! -f "${COUNTER_FILE}" ] || ! snapshot bind; then
	for key in armed mark candidates bound tuple_matches collisions tuple_mismatch \
		sink_packets sink_duplicates foe_packets ifc_enabled rx17_dma; do
		eval "bind_${key}=0"
	done
fi
evidence_candidates=$((bind_candidates - before_candidates))
evidence_bound=$((bind_bound - before_bound))
evidence_matches=$((bind_tuple_matches - before_tuple_matches))

trap - EXIT INT TERM HUP
if ! cleanup; then
	add_failure restore_failed
fi

evidence_dir=${EVIDENCE_FILE%/*}
[ "$evidence_dir" = "$EVIDENCE_FILE" ] || mkdir -p "$evidence_dir"
cat > "$EVIDENCE_FILE" <<EOF
{
  "probe": "ppe-one-way",
  "flow": {"mark": "$MARK", "dst": "$DST", "proto": "$PROTO", "sport": $SPORT, "dport": $DPORT},
  "requested_packets": $COUNT,
  "settle_count": $SETTLE_COUNT,
  "before": $(counter_json before),
  "bound": $(counter_json bind),
  "after": $(counter_json after),
  "delta": {"candidates": $evidence_candidates, "bound": $evidence_bound, "tuple_matches": $evidence_matches, "sink_packets": $delta_sink, "sink_duplicates": $delta_duplicates, "foe_packets": $delta_foe, "rx17_dma": $delta_rx17},
  "ifc_enabled": ${after_ifc_enabled:-0},
  "measured": $MEASURED,
  "clear_ok": $CLEAR_OK,
  "restore_ok": $RESTORE_OK,
  "failures": [$(printf '%s' "$FAILURES" | sed 's/\([^,]*\)/"\1"/g')],
  "pass": false
}
EOF

if [ -z "$FAILURES" ]; then
	sed 's/"pass": false/"pass": true/' "$EVIDENCE_FILE" > "$EVIDENCE_FILE.tmp" &&
		mv "$EVIDENCE_FILE.tmp" "$EVIDENCE_FILE"
	[ "$MEASURED" = true ]
	if [ "$?" -eq 0 ]; then PASSED=true; else PASSED=false; fi
else
	PASSED=false
fi

[ "$PASSED" = true ]
