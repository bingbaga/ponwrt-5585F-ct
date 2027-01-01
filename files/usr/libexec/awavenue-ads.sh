#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# AWAvenue 秋风广告规则（Dnsmasq 轻量整合）
# 特性：零新增常驻进程、白名单剔除、正则防污染、dnsmasq --test 原子校验、失败零中断回滚

set -eu

VARIANT="${AWAVENUE_VARIANT:-no-unwelcome}"
BASELINE_FILE="/usr/share/awavenue/AWAvenue-Ads-Rule-Dnsmasq-No.Unwelcome.conf"
WHITELIST_FILE="/etc/awavenue-whitelist.txt"
DISABLE_FLAG="/etc/awavenue-ads.disabled"
RULE_BASENAME="90-awavenue-ads.conf"
MIN_RULES=300

get_confdir() {
	local dir
	dir="$(uci -q get dhcp.@dnsmasq[0].confdir 2>/dev/null || true)"
	dir="${dir%%,*}"
	[ -n "$dir" ] && [ "${dir#/}" != "$dir" ] || dir="/etc/dnsmasq.d"
	printf '%s\n' "$dir"
}

get_rule_file() {
	printf '%s/%s\n' "$(get_confdir)" "$RULE_BASENAME"
}

ensure_confdir_uci() {
	local cur
	cur="$(uci -q get dhcp.@dnsmasq[0].confdir 2>/dev/null || true)"
	if [ -z "$cur" ]; then
		uci -q set dhcp.@dnsmasq[0].confdir='/etc/dnsmasq.d'
		uci -q commit dhcp
	fi
	mkdir -p "$(get_confdir)"
}

variant_filename() {
	case "$1" in
	full|all)
		echo "AWAvenue-Ads-Rule-Dnsmasq.conf"
		;;
	no-unwelcome|default)
		echo "AWAvenue-Ads-Rule-Dnsmasq-No.Unwelcome.conf"
		;;
	no-privacy)
		echo "AWAvenue-Ads-Rule-Dnsmasq-No.Privacy.conf"
		;;
	only-ads|ads)
		echo "AWAvenue-Ads-Rule-Dnsmasq-Only.Ads.conf"
		;;
	*)
		echo "Unsupported variant: $1 (use: no-unwelcome | full | no-privacy | only-ads)" >&2
		return 1
		;;
	esac
}

fetch_url() {
	local url="$1" out="$2"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --connect-timeout 8 --max-time 25 -A "PonWrt-AWAvenue/1.0" "$url" -o "$out"
	elif command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -q -T 25 -O "$out" "$url"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -T 25 -O "$out" "$url"
	else
		return 127
	fi
}

# 严格白名单过滤：仅保留安全注释与 dnsmasq 标准 address=/domain/# 条目，
# 并剔除用户本地白名单中的域名，杜绝异常响应污染 dnsmasq 配置。
sanitize_and_filter() {
	local src="$1" dst="$2"
	local wl_tmp=""

	if [ -s "$WHITELIST_FILE" ]; then
		wl_tmp="$(mktemp /tmp/awavenue-wl.XXXXXX)"
		awk '
			{
				sub(/\r$/, "")
				sub(/#.*/, "")
				gsub(/^[ \t]+|[ \t]+$/, "")
				if (length($0) > 0) print tolower($0)
			}
		' "$WHITELIST_FILE" > "$wl_tmp"
	fi

	awk -v wl="$wl_tmp" '
		BEGIN {
			if (wl != "") {
				while ((getline line < wl) > 0) {
					skip[line] = 1
				}
				close(wl)
			}
		}
		{
			sub(/\r$/, "")
			if ($0 ~ /^#(Title|Version|Update time|Homepage|License|Total lines):/) {
				print $0
				next
			}
			if ($0 ~ /^address=\/[A-Za-z0-9._-]+\/#$/) {
				dom = tolower(substr($0, 10, length($0) - 11))
				if (!(dom in skip)) {
					print $0
				}
			}
		}
	' "$src" > "$dst"

	[ -n "$wl_tmp" ] && rm -f "$wl_tmp"
}

validate_and_install() {
	local raw_file="$1"
	local reload="${2:-1}"
	local target clean_tmp test_tmp count

	ensure_confdir_uci
	target="$(get_rule_file)"
	clean_tmp="$(mktemp /tmp/awavenue-clean.XXXXXX)"
	test_tmp="$(mktemp /tmp/awavenue-test.XXXXXX)"

	sanitize_and_filter "$raw_file" "$clean_tmp"
	count="$(grep -c '^address=/' "$clean_tmp" || true)"

	if [ "$count" -lt "$MIN_RULES" ]; then
		echo "awavenue-ads: rule count too low ($count < $MIN_RULES), keeping existing rules" >&2
		rm -f "$clean_tmp" "$test_tmp"
		return 1
	fi

	printf 'conf-file=%s\n' "$clean_tmp" > "$test_tmp"
	if ! dnsmasq --test -C "$test_tmp" >/dev/null 2>&1; then
		echo "awavenue-ads: dnsmasq syntax check failed, aborting update" >&2
		rm -f "$clean_tmp" "$test_tmp"
		return 1
	fi

	chmod 0644 "$clean_tmp"
	mv -f "$clean_tmp" "$target"
	rm -f "$test_tmp" "$DISABLE_FLAG"

	if [ "$reload" = "1" ] && [ -x /etc/init.d/dnsmasq ]; then
		/etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
	fi

	echo "awavenue-ads: installed $count rules -> $target"
}

cmd_apply_baseline() {
	local reload="${1:-1}"
	if [ ! -s "$BASELINE_FILE" ]; then
		echo "awavenue-ads: baseline file missing: $BASELINE_FILE" >&2
		return 1
	fi
	validate_and_install "$BASELINE_FILE" "$reload"
}

cmd_update() {
	local variant="${1:-$VARIANT}"
	local fname raw_tmp ok=0 url

	if [ -f "$DISABLE_FLAG" ]; then
		echo "awavenue-ads: disabled via $DISABLE_FLAG, skipping update"
		return 0
	fi

	fname="$(variant_filename "$variant")"
	raw_tmp="$(mktemp /tmp/awavenue-raw.XXXXXX)"

	for url in \
		"https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/${fname}" \
		"https://gcore.jsdelivr.net/gh/TG-Twilight/AWAvenue-Ads-Rule@main/Filters/${fname}" \
		"https://github.boki.moe/https://raw.githubusercontent.com/TG-Twilight/AWAvenue-Ads-Rule/main/Filters/${fname}"
	do
		if fetch_url "$url" "$raw_tmp" && [ -s "$raw_tmp" ]; then
			if validate_and_install "$raw_tmp" 1; then
				ok=1
				break
			fi
		fi
	done

	rm -f "$raw_tmp"
	[ "$ok" = "1" ] && return 0
	echo "awavenue-ads: all mirrors failed, existing rules unchanged" >&2
	return 1
}

cmd_disable() {
	local target
	target="$(get_rule_file)"
	touch "$DISABLE_FLAG"
	rm -f "$target"
	if [ -x /etc/init.d/dnsmasq ]; then
		/etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
	fi
	echo "awavenue-ads: disabled"
}

cmd_enable() {
	local variant="${1:-$VARIANT}"
	rm -f "$DISABLE_FLAG"
	if ! cmd_update "$variant"; then
		cmd_apply_baseline 1
	fi
}

cmd_status() {
	local target count ver updated wl_count
	target="$(get_rule_file)"
	if [ -f "$DISABLE_FLAG" ] || [ ! -s "$target" ]; then
		echo "status: disabled"
		echo "target: $target"
		return 0
	fi
	count="$(grep -c '^address=/' "$target" || true)"
	ver="$(sed -n 's/^#Version:[[:space:]]*//p' "$target" | head -n1)"
	updated="$(sed -n 's/^#Update time:[[:space:]]*//p' "$target" | head -n1)"
	wl_count=0
	if [ -s "$WHITELIST_FILE" ]; then
		wl_count="$(grep -cvE '^[[:space:]]*(#|$)' "$WHITELIST_FILE" || true)"
	fi
	echo "status: enabled"
	echo "target: $target"
	echo "rules: $count"
	echo "version: ${ver:-unknown}"
	echo "updated: ${updated:-unknown}"
	echo "whitelist: $wl_count"
}

case "${1:-status}" in
update)
	shift
	cmd_update "${1:-$VARIANT}"
	;;
apply-baseline)
	shift
	cmd_apply_baseline "${1:-1}"
	;;
enable)
	shift
	cmd_enable "${1:-$VARIANT}"
	;;
disable)
	cmd_disable
	;;
status)
	cmd_status
	;;
*)
	echo "Usage: $0 {update [variant]|apply-baseline [0|1]|enable [variant]|disable|status}" >&2
	exit 1
	;;
esac
