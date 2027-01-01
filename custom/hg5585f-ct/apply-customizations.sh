#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BUILD_ROOT=${1:-$(pwd)}
PATCH_FILE="$SCRIPT_DIR/config-patches/hg5585f-ct.config"
FULLCONE_PATCH_SRC="$SCRIPT_DIR/patches/fullconenat-nft"
FULLCONE_DIR=package/network/utils/fullconenat-nft
PPE_BIND_PATCH=target/linux/airoha/patches-6.18/991-net-airoha-ppe-direct-cpu-programming-for-AN7581.patch
PPE_BIND_FINAL_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-10-net-airoha-ppe-an7581-bind-rate.patch"
PPE_BIND_FINAL_PATCH_DST=target/linux/airoha/patches-6.18/999-30-net-airoha-ppe-an7581-bind-rate.patch
NPU_AUX_PATCH_SRC="$SCRIPT_DIR/patches/airoha/998-90-net-airoha-npu-amp-idle-cores.patch"
NPU_AUX_PATCH_DST=target/linux/airoha/patches-6.18/998-90-net-airoha-npu-amp-idle-cores.patch
NPU_TUNNEL_RING_PATCH_SRC="$SCRIPT_DIR/patches/airoha/998-91-net-airoha-npu-exclusive-tunnel-rx17.patch"
NPU_TUNNEL_RING_PATCH_DST=target/linux/airoha/patches-6.18/999-19-net-airoha-npu-exclusive-tunnel-rx17.patch
NPU_TUNNEL_CTRL_PATCH_SRC="$SCRIPT_DIR/patches/airoha/998-92-net-airoha-npu-tunnel-ctrl.patch"
NPU_TUNNEL_CTRL_PATCH_DST=target/linux/airoha/patches-6.18/999-20-net-airoha-npu-tunnel-ctrl.patch
NPU_PPE_POLICY_PROBE_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-01-net-airoha-ppe-policy-probe.patch"
NPU_PPE_POLICY_PROBE_PATCH_DST=target/linux/airoha/patches-6.18/999-21-net-airoha-ppe-policy-probe.patch
NPU_PPE_POLICY_FLOW_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-02-net-airoha-ppe-policy-flow.patch"
NPU_PPE_POLICY_FLOW_PATCH_DST=target/linux/airoha/patches-6.18/999-22-net-airoha-ppe-policy-flow.patch
NPU_AUDIT_RX16_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-03-net-airoha-npu-exclusive-rx16.patch"
NPU_AUDIT_RX16_PATCH_DST=target/linux/airoha/patches-6.18/999-23-net-airoha-npu-exclusive-rx16.patch
NPU_PPE_AUDIT_DPI_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-04-net-airoha-ppe-audit-dpi-mark.patch"
NPU_PPE_AUDIT_DPI_PATCH_DST=target/linux/airoha/patches-6.18/999-24-net-airoha-ppe-audit-dpi-mark.patch
NPU_PPE_AUDIT_LOCK_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-05-net-airoha-ppe-audit-lock-gate.patch"
NPU_PPE_AUDIT_LOCK_PATCH_DST=target/linux/airoha/patches-6.18/999-25-net-airoha-ppe-audit-lock-gate.patch
NPU_PPE_AUDIT_PUNT_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-06-net-airoha-ppe-audit-dpi-punt-bound.patch"
NPU_PPE_AUDIT_PUNT_PATCH_DST=target/linux/airoha/patches-6.18/999-26-net-airoha-ppe-audit-dpi-punt-bound.patch
NPU_PPE_WIFI_DPI_FIX_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-07-net-airoha-ppe-wifi-dpi-skip-mark.patch"
NPU_PPE_WIFI_DPI_FIX_PATCH_DST=target/linux/airoha/patches-6.18/999-27-net-airoha-ppe-wifi-dpi-skip-mark.patch
NPU_PPE_POLICY_PAIR_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-08-net-airoha-ppe-policy-pair-lookup.patch"
NPU_PPE_POLICY_PAIR_PATCH_DST=target/linux/airoha/patches-6.18/999-28-net-airoha-ppe-policy-pair-lookup.patch
NPU_SHM_WORD_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-09-net-airoha-npu-shm-word-write.patch"
NPU_SHM_WORD_PATCH_DST=target/linux/airoha/patches-6.18/999-29-net-airoha-npu-shm-word-write.patch
NPU_SQM_QDMA_FIXES_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-11-net-airoha-sqm-qdma-fixes.patch"
NPU_SQM_QDMA_FIXES_PATCH_DST=target/linux/airoha/patches-6.18/999-31-net-airoha-sqm-qdma-fixes.patch
NPU_SQM_HOOKS_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-12-net-airoha-npu-sqm-qos-hooks.patch"
NPU_SQM_HOOKS_PATCH_DST=target/linux/airoha/patches-6.18/999-32-net-airoha-npu-sqm-qos-hooks.patch
NPU_SQM_PREBIND_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-13-net-airoha-npu-prebind-sample.patch"
NPU_SQM_PREBIND_PATCH_DST=target/linux/airoha/patches-6.18/999-33-net-airoha-npu-prebind-sample.patch
NPU_SQM_RETIRE_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-14-net-airoha-ct-sqm-retire.patch"
NPU_SQM_RETIRE_PATCH_DST=target/linux/airoha/patches-6.18/999-34-net-airoha-ct-sqm-retire.patch
NPU_SQM_POLICY_COMPAT_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-15-net-airoha-ppe-policy-qos-compat.patch"
NPU_SQM_POLICY_COMPAT_PATCH_DST=target/linux/airoha/patches-6.18/999-35-net-airoha-ppe-policy-qos-compat.patch
NPU_SQM_IFC_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-16-net-airoha-sqm-ifc-auto.patch"
NPU_SQM_IFC_PATCH_DST=target/linux/airoha/patches-6.18/999-36-net-airoha-sqm-ifc-auto.patch
NPU_WED_TID0_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-17-net-airoha-wed-tid0-dscp.patch"
NPU_WED_TID0_PATCH_DST=target/linux/airoha/patches-6.18/999-37-net-airoha-wed-tid0-dscp.patch
NPU_DBG_YIELD_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-18-net-airoha-debugfs-stream-yield.patch"
NPU_DBG_YIELD_PATCH_DST=target/linux/airoha/patches-6.18/999-38-net-airoha-debugfs-stream-yield.patch
NPU_FT_DRAIN_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-19-netfilter-drain-flow-rules-before-unbind.patch"
NPU_FT_DRAIN_PATCH_DST=target/linux/airoha/patches-6.18/999-39-netfilter-drain-flow-rules-before-unbind.patch
NPU_ECN_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-20-net-airoha-preserve-tcp-ecn.patch"
NPU_ECN_PATCH_DST=target/linux/airoha/patches-6.18/999-40-net-airoha-preserve-tcp-ecn.patch
NPU_WIFI_WIN_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-21-net-airoha-sqm-wifi-window-ready.patch"
NPU_WIFI_WIN_PATCH_DST=target/linux/airoha/patches-6.18/999-41-net-airoha-sqm-wifi-window-ready.patch
NPU_CLIENT_IFC_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-22-net-airoha-client-ifc-mib.patch"
NPU_CLIENT_IFC_PATCH_DST=target/linux/airoha/patches-6.18/999-42-net-airoha-client-ifc-mib.patch
NPU_TUNNEL_Q1_PATCH_SRC="$SCRIPT_DIR/patches/airoha/999-23-net-airoha-npu-exclusive-tunnel-q1-rx17.patch"
NPU_TUNNEL_Q1_PATCH_DST=target/linux/airoha/patches-6.18/999-43-net-airoha-npu-exclusive-tunnel-q1-rx17.patch
NPU_PPE_POLICY_DSA_SRC="$SCRIPT_DIR/npu-policy/airoha_policy_dsa.h"
NPU_PPE_POLICY_DSA_DST=target/linux/airoha/files-6.18/drivers/net/ethernet/airoha/airoha_policy_dsa.h
NPU_POLICY_PACKAGE_SRC="$SCRIPT_DIR/npu-policy"
NPU_POLICY_PACKAGE_DST=package/npu-policy
NPU_AUDIT_PACKAGE_SRC="$SCRIPT_DIR/airoha-npu-audit"
NPU_AUDIT_PACKAGE_DST=package/network/utils/airoha-npu-audit
NPU_AUDIT_FW_SRC="$SCRIPT_DIR/npu-fw/audit"
NPU_AUDIT_BUILD="$NPU_AUDIT_FW_SRC/npu_audit_build.sh"
NPU_AUDIT_KMOD_SRC="$SCRIPT_DIR/npu-fw/audit/acct"
NPU_AUDIT_KMOD_DST=package/kernel/airoha-npu-audit-acct
NPU_LUCI_SRC="$SCRIPT_DIR/luci-app-airoha-npu"
NPU_AUX_FW_GEN="$SCRIPT_DIR/npu-fw/gen_amp_tunnel_poc.py"
NPU_AUX_FW_SRC="$SCRIPT_DIR/npu-fw/tunnel_poc_rv32.bin"
NPU_AUX_FW_DST=files/usr/share/airoha-npu-poc/tunnel_poc_rv32.bin
NPU_TUNNEL_BUILD="$SCRIPT_DIR/npu-fw/tunnel/build_tunnel_core6.sh"
NPU_TUNNEL_FW_DST=files/usr/share/airoha-npu-poc/tunnel_core6.bin
NPU_TUNNEL_FW_LIB_DST=files/lib/firmware/airoha/tunnel_core6.bin
NPU_AUX_VERIFY_SRC="$SCRIPT_DIR/npu-fw/verify-npu-amp.sh"
NPU_AUX_VERIFY_DST=files/usr/libexec/verify-npu-amp.sh
NPU_MAIN_FW_SRC="$SCRIPT_DIR/npu-fw/clanker-98k"
NPU_MAIN_FW_PKG_DIR=package/firmware/airoha-en7581-mt7916-npu-firmware

SUPERVISOR_REPO=${SUPERVISOR_REPO:-https://git.routeros.cc/david/supervisor-go.git}
SUPERVISOR_BRANCH=${SUPERVISOR_BRANCH:-main}
SUPERVISOR_DIR=package/supervisor-go

die() { echo "error: $*" >&2; exit 1; }
log() { echo "[hg5585f-ct] $*"; }

for required in configs/an7581.config configs/release.config scripts/kconfig.pl; do
    [ -f "$BUILD_ROOT/$required" ] || die "missing $required under $BUILD_ROOT"
done
[ -f "$PATCH_FILE" ] || die "missing patch file $PATCH_FILE"

cd "$BUILD_ROOT"
log "building in $PWD"

./scripts/kconfig.pl + configs/an7581.config configs/release.config > .config
sed -i '/^CONFIG_KERNEL_DEBUG_INFO_REDUCED=/d' .config
cat >> .config <<'KCONFIG_EOF'
CONFIG_KERNEL_DEBUG_INFO=y
# CONFIG_KERNEL_DEBUG_INFO_REDUCED is not set
CONFIG_KERNEL_DEBUG_INFO_BTF=y
CONFIG_KERNEL_DEBUG_INFO_BTF_MODULES=y
CONFIG_KERNEL_MODULE_ALLOW_BTF_MISMATCH=y
CONFIG_KERNEL_KPROBES=y
CONFIG_KERNEL_BPF_EVENTS=y
CONFIG_DEVEL=y
CONFIG_CCACHE=y
KCONFIG_EOF

while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
        ''|'#'*) continue ;;
    esac
    key=${line%%=*}
    sed -i "/^#\?${key}=/d" .config
    printf "%s\n" "$line" >> .config
done < "$PATCH_FILE"

sed -i '/^CONFIG_TARGET_DEVICE_airoha_an7581_DEVICE_/s/=y$/=n/' .config
sed -i 's/^CONFIG_TARGET_DEVICE_airoha_an7581_DEVICE_fiberhome_hg5585f-ct=n$/CONFIG_TARGET_DEVICE_airoha_an7581_DEVICE_fiberhome_hg5585f-ct=y/' .config
printf '%s\n' 'CONFIG_TARGET_DEVICE_PACKAGES_airoha_an7581_DEVICE_fiberhome_hg5585f-ct=""' >> .config

if [ ! -f ./scripts/customize.sh ]; then
    die "scripts/customize.sh is required to import Maofan packages"
fi
bash ./scripts/customize.sh

# Import the private supervisor-go package. Credentials are supplied via
# SUPERVISOR_GIT_USER / SUPERVISOR_GIT_PASSWORD environment variables and
# are never written into the repository or build logs.
supervisor_prestaged=0
if [ -f "$SUPERVISOR_DIR/Makefile" ]; then
    log "using pre-staged supervisor-go package; credentials not required"
    supervisor_prestaged=1
elif [ -z "${SUPERVISOR_GIT_USER:-}" ] || [ -z "${SUPERVISOR_GIT_PASSWORD:-}" ]; then
    die "SUPERVISOR_GIT_USER and SUPERVISOR_GIT_PASSWORD must be set when supervisor-go is not pre-staged"
fi
if [ "$supervisor_prestaged" -eq 0 ]; then
    if [ "${SUPERVISOR_REPO#https://}" = "$SUPERVISOR_REPO" ]; then
        die "SUPERVISOR_REPO must use https://"
    fi
    supervisor_tmp=$(mktemp -d "${TMPDIR:-/data/tmp}/ponwrt-hg5585f-ct/supervisor-clone.XXXXXX")
    cred_helper=$(mktemp "${TMPDIR:-/data/tmp}/ponwrt-hg5585f-ct/supervisor-cred.XXXXXX")
    chmod 0700 -- "$supervisor_tmp" "$cred_helper"
    cat > "$cred_helper" <<'CRED_EOF'
#!/bin/sh
case "$1" in
  get)
    case "$2" in
      username) printf "%s\n" "$SUPERVISOR_GIT_USER" ;;
      password) printf "%s\n" "$SUPERVISOR_GIT_PASSWORD" ;;
      *) exit 1 ;;
    esac
    ;;
  store|erase) ;;
  *) exit 1 ;;
esac
CRED_EOF
    GIT_TERMINAL_PROMPT=0 GIT_ASKPASS="$cred_helper" git clone --depth 1 -b "$SUPERVISOR_BRANCH" "$SUPERVISOR_REPO" "$supervisor_tmp/src"
    [ -f "$supervisor_tmp/src/Makefile" ] || die "supervisor-go Makefile not found"
    grep -q 'PKG_NAME:=supervisord' "$supervisor_tmp/src/Makefile" || die "unexpected supervisor-go package"
    rm -rf -- "$SUPERVISOR_DIR"
    mkdir -p "$SUPERVISOR_DIR"
    cp -a "$supervisor_tmp/src"/. "$SUPERVISOR_DIR"/
    rm -rf -- "$supervisor_tmp" "$cred_helper"
    log "installed supervisor-go from $SUPERVISOR_REPO ($SUPERVISOR_BRANCH)"
fi

if [ ! -d .git ]; then
    die "build root is not a Git checkout; refusing to modify package sources"
fi
# 2) Luci app: our own copy of Enceka luci-app-airoha-npu (commit 6bfd3877 plus
# the HG5585F-CT policy and audit pages) replaces the upstream download.
[ -f "$NPU_LUCI_SRC/Makefile" ] || die "missing custom luci-app-airoha-npu package"
grep -q 'LUCI_NAME:=luci-app-airoha-npu' "$NPU_LUCI_SRC/Makefile" || die "unexpected custom luci-app-airoha-npu"
rm -rf package/luci-app-airoha-npu
mkdir -p package/luci-app-airoha-npu
cp -a "$NPU_LUCI_SRC/." package/luci-app-airoha-npu/
sed -i '/^LUCI_DEPENDS:=/s/$/ +npu-policy +airoha-npu-audit/' package/luci-app-airoha-npu/Makefile
log "installed custom luci-app-airoha-npu from $NPU_LUCI_SRC"

# Replace the feed's luci-proto-openvpn with the simplified client-only form.
rm -rf package/feeds/luci/luci-proto-openvpn
cp -a "$SCRIPT_DIR/luci-proto-openvpn" package/feeds/luci/luci-proto-openvpn
grep -q 'Vendored replacement' package/feeds/luci/luci-proto-openvpn/Makefile || die "custom luci-proto-openvpn replacement failed"
grep -q 'call BuildPackage,luci-proto-openvpn' package/feeds/luci/luci-proto-openvpn/Makefile || die "luci-proto-openvpn BuildPackage line missing"
[ -x package/feeds/luci/luci-proto-openvpn/root/etc/hotplug.d/openvpn/90-ovpn-default-route ] || die "openvpn default-route hotplug hook missing"
# cp -a keeps the source mtimes, and the package-metadata scan only looks at
# files newer than its stamp, so touch the Makefiles to force a rescan and
# drop the cached metadata of the replaced package.
touch package/feeds/luci/luci-proto-openvpn/Makefile package/luci-app-airoha-npu/Makefile
if [ -d tmp/info ]; then
    rm -f tmp/info/.packageinfo-feeds_luci_luci-proto-openvpn tmp/.packageinfo
fi
log "installed custom luci-proto-openvpn from $SCRIPT_DIR/luci-proto-openvpn"

for path in \
    files/etc/init.d/tailscale \
    files/etc/config/vantage \
    files/etc/config/vantage_theme \
    files/etc/hotplug.d/iface/98-ponwrt-tuning \
    files/etc/sysupgrade.conf \
    files/etc/uci-defaults/99-custom-settings \
    files/usr/libexec/ponwrt-net-tuning.sh \
    files/usr/share/luci/menu.d/luci-app-vantage.json \
    files/usr/share/rpcd/acl.d/luci-app-vantage.json \
    files/usr/share/rpcd/acl.d/luci-theme-vantage.json \
    files/usr/share/rpcd/ucode/luci.vantage \
    files/usr/share/ucode/luci/template/themes/vantage \
    files/www/luci-static/resources/view/vantage \
    files/www/luci-static/resources/vantage \
    files/www/luci-static/resources/menu-vantage.js \
    files/www/luci-static/vantage \
    files/usr/libexec/honk-ppe-gate.sh \
    files/usr/bin/sb-honk \
    package/network/config/firewall4/patches/002-firewall4-add-honk-ppe-offload-gate.patch; do
    rm -rf -- "$path"
done
mkdir -p files/etc/hotplug.d/iface files/etc/uci-defaults files/usr/libexec files/usr/share/luci/menu.d files/usr/share/rpcd/acl.d files/www/luci-static/resources
cat > files/etc/hotplug.d/iface/98-ponwrt-tuning <<'HOTPLUG_EOF'
#!/bin/sh
# HG5585F-CT: re-apply SMP/IRQ/RPS/GRO tuning on interface up/update (without Tailscale).
[ "$ACTION" = "ifup" -o "$ACTION" = "ifupdate" ] || exit 0
case "$INTERFACE" in
    lan|wan|pon0|lan1|lan2|lan3|lan4)
        [ -x /usr/libexec/ponwrt-net-tuning.sh ] && /usr/libexec/ponwrt-net-tuning.sh >/dev/null 2>&1 || true
        ;;
esac
HOTPLUG_EOF
chmod 0755 files/etc/hotplug.d/iface/98-ponwrt-tuning
printf '/etc/config/pon\n' > files/etc/sysupgrade.conf
cat > files/etc/uci-defaults/99-custom-settings <<'UCI_EOF'
#!/bin/sh
# HG5585F-CT defaults: hardware flow offloading + packet_steering=0 + br-lan mDNS/snooping.
# Removed Vantage, Tailscale, CPUFreq and TTYD; preserve Maofan theme per BUILD_CONSTRAINTS.md.
uci -q batch <<'UCIEOF'
set network.globals.packet_steering='0'
set network.@device[0].igmp_snooping='0'
set network.wan.sourcefilter='0'
commit network
UCIEOF
if [ -f /etc/init.d/packet_steering ]; then
    /etc/init.d/packet_steering disable 2>/dev/null || true
    /etc/init.d/packet_steering stop 2>/dev/null || true
fi
/etc/init.d/airoha-irq-affinity disable 2>/dev/null || true
/etc/init.d/ponwrt-net-tune disable 2>/dev/null || true

uci -q batch <<'UCIEOF'
set firewall.@defaults[0].flow_offloading='1'
set firewall.@defaults[0].flow_offloading_hw='1'
set firewall.@defaults[0].fullcone='0'
commit firewall
set system.@system[0].zonename='Asia/Shanghai'
commit system
UCIEOF

# honk is no longer built: drop the stale include that pointed at the removed gate script
uci -q delete firewall.honk_ppe_gate 2>/dev/null || true
uci -q commit firewall

# UPnP IGD ships enabled; the WAN of this model is normally a private address,
# which miniupnpd refuses to forward for unless explicitly allowed.
if [ -f /etc/config/upnpd ]; then
    uci -q batch <<'UCIEOF'
set upnpd.config.enabled='1'
set upnpd.config.ext_allow_private_ipv4='1'
commit upnpd
UCIEOF
fi

if [ -z "$(uci -q get firewall.upnp_ssdp_notrack)" ]; then
    uci -q batch <<'UCIEOF'
set firewall.upnp_ssdp_notrack=rule
set firewall.upnp_ssdp_notrack.name='UPnP SSDP multicast discovery'
set firewall.upnp_ssdp_notrack.src='lan'
set firewall.upnp_ssdp_notrack.family='ipv4'
set firewall.upnp_ssdp_notrack.proto='udp'
set firewall.upnp_ssdp_notrack.dest_ip='239.255.255.250'
set firewall.upnp_ssdp_notrack.dest_port='1900'
set firewall.upnp_ssdp_notrack.target='NOTRACK'
commit firewall
UCIEOF
fi
if [ -z "$(uci -q get firewall.wsd_ipv4_notrack)" ]; then
    uci -q batch <<'UCIEOF'
set firewall.wsd_ipv4_notrack=rule
set firewall.wsd_ipv4_notrack.name='WSD IPv4 multicast discovery'
set firewall.wsd_ipv4_notrack.src='lan'
set firewall.wsd_ipv4_notrack.family='ipv4'
set firewall.wsd_ipv4_notrack.proto='udp'
set firewall.wsd_ipv4_notrack.dest_ip='239.255.255.250'
set firewall.wsd_ipv4_notrack.dest_port='3702'
set firewall.wsd_ipv4_notrack.target='NOTRACK'
commit firewall
UCIEOF
fi
if [ -z "$(uci -q get firewall.wsd_ipv6_notrack)" ]; then
    uci -q batch <<'UCIEOF'
set firewall.wsd_ipv6_notrack=rule
set firewall.wsd_ipv6_notrack.name='WSD IPv6 multicast discovery'
set firewall.wsd_ipv6_notrack.src='lan'
set firewall.wsd_ipv6_notrack.family='ipv6'
set firewall.wsd_ipv6_notrack.proto='udp'
set firewall.wsd_ipv6_notrack.dest_ip='ff02::c'
set firewall.wsd_ipv6_notrack.dest_port='3702'
set firewall.wsd_ipv6_notrack.target='NOTRACK'
commit firewall
UCIEOF
fi

if [ -f /etc/config/maofan ]; then
    mf_int="$(uci -q get maofan.main.interval)"
    if [ -z "$mf_int" ] || [ "$mf_int" = "3" ]; then
        uci -q set maofan.main.interval='10'
        uci -q commit maofan
    fi
fi

if [ -f /etc/config/cpufreq ] && [ -z "$(uci -q get cpufreq.cpufreq.governor0)" ]; then
    uci -q batch <<'UCIEOF'
set cpufreq.cpufreq=settings
set cpufreq.cpufreq.governor0='ondemand'
set cpufreq.cpufreq.minfreq0='500000'
set cpufreq.cpufreq.maxfreq0='1200000'
set cpufreq.global=settings
commit cpufreq
UCIEOF
fi

chmod +x /usr/libexec/mt7916-cpu-affinity.sh /etc/hotplug.d/net/99-mt7916-cpu-affinity /etc/hotplug.d/net/50-fw4-bridge-reload /usr/libexec/ponwrt-net-tuning.sh /etc/hotplug.d/net/98-ponwrt-net /etc/hotplug.d/iface/98-ponwrt-tuning 2>/dev/null || true
exit 0
UCI_EOF
chmod 0755 files/etc/uci-defaults/99-custom-settings
cat > files/usr/libexec/ponwrt-net-tuning.sh <<'TUNE_EOF'
#!/bin/sh
# HG5585F-CT: four-core IRQ affinity + light RPS on phy1-ap0 + pon0 GRO off (rx-gro-list off) + br-lan mDNS tuning.
# Excludes Tailscale and Vantage management; defaults CPU governor to ondemand when unset.

tune_wlan_brport() {
    local dev="$1" brif iso_sysfs iso_hostapd
    brif="/sys/devices/virtual/net/br-lan/brif/$dev"
    [ -d "$brif" ] || return 0
    iso_sysfs=$(cat "$brif/isolated" 2>/dev/null || echo 0)
    [ "$iso_sysfs" = "1" ] && return 0
    iso_hostapd=$(awk -v bss="$dev" '
        $0 ~ "^(interface|bss)=" bss "$" { found=1; next }
        /^(interface|bss)=/ { found=0 }
        found && /^(ap_isolate|multicast_to_unicast|proxy_arp)=1$/ { print "1"; exit }
    ' /var/run/hostapd-*.conf 2>/dev/null)
    [ "$iso_hostapd" = "1" ] && return 0
    [ -w "$brif/multicast_to_unicast" ] && echo 0 > "$brif/multicast_to_unicast" 2>/dev/null || true
    [ -w "$brif/hairpin_mode" ] && echo 0 > "$brif/hairpin_mode" 2>/dev/null || true
}

tune_netdev() {
    local dev="$1" q eth_port wlan_port
    [ -n "$dev" ] && [ -d "/sys/class/net/$dev" ] || return 0

    case "$dev" in
        eth0|pon0|lan1|lan2|lan3|lan4|phy0-ap0|pppoe-wan|dae0|pon0.*|br-iptv|br-lan)
            for q in /sys/class/net/"$dev"/queues/rx-*; do
                [ -f "$q/rps_cpus" ] && echo "0" > "$q/rps_cpus" 2>/dev/null || true
                [ -f "$q/rps_flow_cnt" ] && echo 0 > "$q/rps_flow_cnt" 2>/dev/null || true
            done
            ;;
        phy1-ap0)
            # Keep light RPS/RFS on 5GHz AP so un-offloaded software packets spread to CPU0/CPU1.
            for q in /sys/class/net/"$dev"/queues/rx-*; do
                [ -f "$q/rps_cpus" ] && echo "3" > "$q/rps_cpus" 2>/dev/null || true
                [ -f "$q/rps_flow_cnt" ] && echo 4096 > "$q/rps_flow_cnt" 2>/dev/null || true
            done
            ;;
    esac

    case "$dev" in
        eth0|pon0|lan1|lan2|lan3|lan4)
            [ -w "/sys/devices/virtual/net/br-lan/brif/$dev/multicast_router" ] && \
                echo 1 > "/sys/devices/virtual/net/br-lan/brif/$dev/multicast_router" 2>/dev/null || true
            if [ "$dev" = "pon0" ]; then
                ethtool -K pon0 gro off rx-gro-list off 2>/dev/null || true
            elif [ "$dev" = "eth0" ]; then
                ethtool -K eth0 rx off 2>/dev/null || true
            fi
            ;;
        phy*-ap*)
            tune_wlan_brport "$dev"
            ;;
        br-lan)
            echo 0x4000 > /sys/devices/virtual/net/br-lan/bridge/group_fwd_mask 2>/dev/null || true
            echo 0 > /sys/devices/virtual/net/br-lan/bridge/multicast_snooping 2>/dev/null || true
            echo 0 > /sys/devices/virtual/net/br-lan/bridge/multicast_querier 2>/dev/null || true
            for eth_port in /sys/devices/virtual/net/br-lan/brif/lan* /sys/devices/virtual/net/br-lan/brif/eth*; do
                [ -w "$eth_port/multicast_router" ] && echo 1 > "$eth_port/multicast_router" 2>/dev/null || true
            done
            for wlan_port in /sys/devices/virtual/net/br-lan/brif/phy*-ap*; do
                [ -d "$wlan_port" ] && tune_wlan_brport "$(basename "$wlan_port")"
            done
            ;;
    esac
}

pin_irq_regex() {
    local pattern="$1" cpu="$2" irq_num
    for irq_num in $(awk -v pat="$pattern" '$0 ~ pat { sub(/:/, "", $1); print $1 }' /proc/interrupts 2>/dev/null); do
        [ -w "/proc/irq/$irq_num/smp_affinity_list" ] && \
            echo "$cpu" > "/proc/irq/$irq_num/smp_affinity_list" 2>/dev/null || true
    done
}

apply_irq_affinity() {
    local npu_idx irq_num
    # Four-core zero-conflict IRQ layout for HG5585F-CT (AN7581 + MT7916):
    # CPU0: mt7915e(WED1) + 2.4G NPU RX + PON; CPU1: airoha_eth.[0-7] (QDMA0/QDMA1);
    # CPU2: 5G NPU RX;                         CPU3: xhci-hcd + mt76-tx (mt7916-cpu-affinity.sh).
    pin_irq_regex "airoha_eth\.[0-3]$" 1
    pin_irq_regex "airoha_eth\.[4-7]$" 1
    pin_irq_regex "mt7915e$" 0
    pin_irq_regex "1fb64000\.ethernet$" 0
    pin_irq_regex "airoha-xpon-phy$" 0
    pin_irq_regex "xhci-hcd" 3

    npu_idx=0
    for irq_num in $(awk '$NF == "mt7915-npu-rx" { sub(/:/, "", $1); print $1 }' /proc/interrupts 2>/dev/null); do
        if [ "$npu_idx" -eq 0 ]; then
            [ -w "/proc/irq/$irq_num/smp_affinity_list" ] && echo 0 > "/proc/irq/$irq_num/smp_affinity_list" 2>/dev/null || true
        elif [ "$npu_idx" -eq 1 ]; then
            [ -w "/proc/irq/$irq_num/smp_affinity_list" ] && echo 2 > "/proc/irq/$irq_num/smp_affinity_list" 2>/dev/null || true
        fi
        npu_idx=$((npu_idx + 1))
    done

    [ -x /usr/libexec/mt7916-cpu-affinity.sh ] && /usr/libexec/mt7916-cpu-affinity.sh || true
}

if [ "$1" = "netdev" ] && [ -n "$2" ]; then
    sysctl -w net.core.rps_sock_flow_entries=4096 >/dev/null 2>&1 || true
    tune_netdev "$2"
    case "$2" in
        phy*-ap*|pon0|lan*) apply_irq_affinity ;;
    esac
    exit 0
fi

apply_irq_affinity

sysctl -p /etc/sysctl.d/99-ponwrt-optimized.conf >/dev/null 2>&1 || true
sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
# Dynamic memory-tiered socket/TCP buffers (256M->2M, 512M->4M, 1G+->8M)
mem_kb=$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo 2>/dev/null || echo 460000)
if [ "$mem_kb" -lt 358400 ]; then
    buf_max=2097152; rmem_def=87380; backlog=2048
elif [ "$mem_kb" -lt 786432 ]; then
    buf_max=4194304; rmem_def=87380; backlog=4096
else
    buf_max=8388608; rmem_def=131072; backlog=8192
fi
sysctl -qw "net.core.netdev_max_backlog=$backlog" "net.core.rmem_max=$buf_max" "net.core.wmem_max=$buf_max" "net.ipv4.tcp_rmem=4096 $rmem_def $buf_max" "net.ipv4.tcp_wmem=4096 16384 $buf_max" "net.core.rps_sock_flow_entries=4096" 2>/dev/null || true
for d in /sys/class/net/*; do
    tune_netdev "$(basename "$d")"
done

cpu_gov=$(uci -q get cpufreq.cpufreq.governor0 2>/dev/null || true)
if [ -z "$cpu_gov" ]; then
    for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
        [ -w "$g" ] && echo ondemand > "$g" 2>/dev/null || true
    done
fi

for p in $(pgrep airoha-pond 2>/dev/null); do
    echo -1000 > "/proc/$p/oom_score_adj" 2>/dev/null || true
done
for p in $(pgrep hostapd 2>/dev/null); do
    echo -500 > "/proc/$p/oom_score_adj" 2>/dev/null || true
done
if [ -d /sys/fs/cgroup/services/honk ]; then
    echo max > /sys/fs/cgroup/services/honk/memory.high 2>/dev/null || true
    echo 301989888 > /sys/fs/cgroup/services/honk/memory.max 2>/dev/null || true
    if [ -d /sys/fs/cgroup/services/honk/honk ]; then
        echo max > /sys/fs/cgroup/services/honk/honk/memory.high 2>/dev/null || true
        echo 301989888 > /sys/fs/cgroup/services/honk/honk/memory.max 2>/dev/null || true
    fi
fi
exit 0
TUNE_EOF
chmod 0755 files/usr/libexec/ponwrt-net-tuning.sh
printf '{}\n' > files/usr/share/luci/menu.d/luci-app-vantage.json
printf '{}\n' > files/usr/share/rpcd/acl.d/luci-app-vantage.json
printf '{}\n' > files/usr/share/rpcd/acl.d/luci-theme-vantage.json

# Worktree-only patches cherry-picked from czghzh/ponwrt@63e46786:
# 1) fullconenat-nft port range/flags fix and O(1) hash tuple cleanup (011 + 012)
[ -f "$FULLCONE_DIR/Makefile" ] || die "missing $FULLCONE_DIR/Makefile"
mkdir -p "$FULLCONE_DIR/patches"
for p in 011-honour-port-range-and-flags.patch 012-avoid-quadratic-tuple-scans-and-lock-stalls.patch; do
    [ -f "$FULLCONE_PATCH_SRC/$p" ] || die "missing $FULLCONE_PATCH_SRC/$p"
    cp -f "$FULLCONE_PATCH_SRC/$p" "$FULLCONE_DIR/patches/$p"
done
sed -i 's/^PKG_RELEASE:=.*/PKG_RELEASE:=5/' "$FULLCONE_DIR/Makefile"
log "injected fullconenat-nft patches (011, 012) and bumped PKG_RELEASE=5"

# 2) Set AN7581's bind rate in both early CPU setup and the final common init.
[ -f "$PPE_BIND_PATCH" ] || die "missing $PPE_BIND_PATCH"
[ -f "$PPE_BIND_FINAL_PATCH_SRC" ] || die "missing $PPE_BIND_FINAL_PATCH_SRC"
sed -i 's/airoha_fe_wr(eth, REG_PPE_BIND_RATE(i), 0x001e001e);/airoha_fe_wr(eth, REG_PPE_BIND_RATE(i), 0x00050005);/' "$PPE_BIND_PATCH"
cp -f "$PPE_BIND_FINAL_PATCH_SRC" "$PPE_BIND_FINAL_PATCH_DST"
log "patched worktree AN7581 PPE bind_rate to 5 pps in early and final initialization"

# 3) Hot-loadable NPU AMP Stub on idle Cores 4/5/6/7 (0x84400000) + Core 6 Tunnel slice, exclusive RX17/TX31 rings, automatic tunnel control plane, and PPe-first policy flow manager
[ -f "$NPU_AUX_PATCH_SRC" ] || die "missing $NPU_AUX_PATCH_SRC"
[ -f "$NPU_TUNNEL_RING_PATCH_SRC" ] || die "missing $NPU_TUNNEL_RING_PATCH_SRC"
[ -f "$NPU_TUNNEL_CTRL_PATCH_SRC" ] || die "missing $NPU_TUNNEL_CTRL_PATCH_SRC"
[ -f "$NPU_PPE_POLICY_PROBE_PATCH_SRC" ] || die "missing $NPU_PPE_POLICY_PROBE_PATCH_SRC"
[ -f "$NPU_PPE_POLICY_FLOW_PATCH_SRC" ] || die "missing $NPU_PPE_POLICY_FLOW_PATCH_SRC"
[ -f "$NPU_AUDIT_RX16_PATCH_SRC" ] || die "missing $NPU_AUDIT_RX16_PATCH_SRC"
[ -f "$NPU_PPE_AUDIT_DPI_PATCH_SRC" ] || die "missing $NPU_PPE_AUDIT_DPI_PATCH_SRC"
[ -f "$NPU_PPE_AUDIT_LOCK_PATCH_SRC" ] || die "missing $NPU_PPE_AUDIT_LOCK_PATCH_SRC"
[ -f "$NPU_PPE_AUDIT_PUNT_PATCH_SRC" ] || die "missing $NPU_PPE_AUDIT_PUNT_PATCH_SRC"
[ -f "$NPU_PPE_WIFI_DPI_FIX_PATCH_SRC" ] || die "missing $NPU_PPE_WIFI_DPI_FIX_PATCH_SRC"
[ -f "$NPU_PPE_POLICY_PAIR_PATCH_SRC" ] || die "missing $NPU_PPE_POLICY_PAIR_PATCH_SRC"
[ -f "$NPU_SHM_WORD_PATCH_SRC" ] || die "missing $NPU_SHM_WORD_PATCH_SRC"
[ -f "$NPU_SQM_QDMA_FIXES_PATCH_SRC" ] || die "missing $NPU_SQM_QDMA_FIXES_PATCH_SRC"
[ -f "$NPU_SQM_HOOKS_PATCH_SRC" ] || die "missing $NPU_SQM_HOOKS_PATCH_SRC"
[ -f "$NPU_SQM_PREBIND_PATCH_SRC" ] || die "missing $NPU_SQM_PREBIND_PATCH_SRC"
[ -f "$NPU_SQM_RETIRE_PATCH_SRC" ] || die "missing $NPU_SQM_RETIRE_PATCH_SRC"
[ -f "$NPU_SQM_POLICY_COMPAT_PATCH_SRC" ] || die "missing $NPU_SQM_POLICY_COMPAT_PATCH_SRC"
[ -f "$NPU_SQM_IFC_PATCH_SRC" ] || die "missing $NPU_SQM_IFC_PATCH_SRC"
[ -f "$NPU_WED_TID0_PATCH_SRC" ] || die "missing $NPU_WED_TID0_PATCH_SRC"
[ -f "$NPU_DBG_YIELD_PATCH_SRC" ] || die "missing $NPU_DBG_YIELD_PATCH_SRC"
[ -f "$NPU_FT_DRAIN_PATCH_SRC" ] || die "missing $NPU_FT_DRAIN_PATCH_SRC"
[ -f "$NPU_ECN_PATCH_SRC" ] || die "missing $NPU_ECN_PATCH_SRC"
[ -f "$NPU_WIFI_WIN_PATCH_SRC" ] || die "missing $NPU_WIFI_WIN_PATCH_SRC"
[ -f "$NPU_CLIENT_IFC_PATCH_SRC" ] || die "missing $NPU_CLIENT_IFC_PATCH_SRC"
[ -f "$NPU_TUNNEL_Q1_PATCH_SRC" ] || die "missing $NPU_TUNNEL_Q1_PATCH_SRC"
[ -f "$NPU_PPE_POLICY_DSA_SRC" ] || die "missing $NPU_PPE_POLICY_DSA_SRC"
[ -f "$NPU_AUX_FW_GEN" ] || die "missing $NPU_AUX_FW_GEN"
[ -f "$NPU_AUX_VERIFY_SRC" ] || die "missing $NPU_AUX_VERIFY_SRC"
rm -f target/linux/airoha/patches-6.18/998-net-airoha-npu-aux-core5-firmware.patch \
      target/linux/airoha/patches-6.18/998-91-net-airoha-npu-exclusive-tunnel-rx17.patch \
      target/linux/airoha/patches-6.18/998-92-net-airoha-npu-tunnel-ctrl.patch \
      target/linux/airoha/patches-6.18/998-93-net-airoha-npu-policy-netlink.patch \
      target/linux/airoha/patches-6.18/998-95-net-airoha-npu-ppe-direct-caps.patch \
      target/linux/airoha/patches-6.18/998-96-net-airoha-npu-ppe-probe.patch \
      target/linux/airoha/patches-6.18/998-97-net-airoha-npu-ppe-probe-arm.patch \
      target/linux/airoha/patches-6.18/998-98-net-airoha-npu-ppe-status.patch \
      target/linux/airoha/patches-6.18/999-05-net-airoha-ppe-audit-lock-gate.patch \
      target/linux/airoha/patches-6.18/999-06-net-airoha-ppe-audit-dpi-punt-bound.patch \
      target/linux/airoha/patches-6.18/999-07-net-airoha-ppe-wifi-dpi-skip-mark.patch \
      target/linux/airoha/patches-6.18/999-08-net-airoha-ppe-policy-pair-lookup.patch \
      target/linux/airoha/patches-6.18/999-09-net-airoha-npu-shm-word-write.patch \
      target/linux/airoha/patches-6.18/999-10-net-airoha-ppe-an7581-bind-rate.patch \
      files/lib/firmware/airoha/hg5585f_core5_rv32.bin \
      files/usr/libexec/verify-npu-core5.sh
cp -f "$NPU_AUX_PATCH_SRC" "$NPU_AUX_PATCH_DST"
cp -f "$NPU_TUNNEL_RING_PATCH_SRC" "$NPU_TUNNEL_RING_PATCH_DST"
cp -f "$NPU_TUNNEL_CTRL_PATCH_SRC" "$NPU_TUNNEL_CTRL_PATCH_DST"
cp -f "$NPU_PPE_POLICY_PROBE_PATCH_SRC" "$NPU_PPE_POLICY_PROBE_PATCH_DST"
cp -f "$NPU_PPE_POLICY_FLOW_PATCH_SRC" "$NPU_PPE_POLICY_FLOW_PATCH_DST"
cp -f "$NPU_AUDIT_RX16_PATCH_SRC" "$NPU_AUDIT_RX16_PATCH_DST"
cp -f "$NPU_PPE_AUDIT_DPI_PATCH_SRC" "$NPU_PPE_AUDIT_DPI_PATCH_DST"
cp -f "$NPU_PPE_AUDIT_LOCK_PATCH_SRC" "$NPU_PPE_AUDIT_LOCK_PATCH_DST"
cp -f "$NPU_PPE_AUDIT_PUNT_PATCH_SRC" "$NPU_PPE_AUDIT_PUNT_PATCH_DST"
cp -f "$NPU_PPE_WIFI_DPI_FIX_PATCH_SRC" "$NPU_PPE_WIFI_DPI_FIX_PATCH_DST"
cp -f "$NPU_PPE_POLICY_PAIR_PATCH_SRC" "$NPU_PPE_POLICY_PAIR_PATCH_DST"
cp -f "$NPU_SHM_WORD_PATCH_SRC" "$NPU_SHM_WORD_PATCH_DST"
cp -f "$NPU_SQM_QDMA_FIXES_PATCH_SRC" "$NPU_SQM_QDMA_FIXES_PATCH_DST"
cp -f "$NPU_SQM_HOOKS_PATCH_SRC" "$NPU_SQM_HOOKS_PATCH_DST"
cp -f "$NPU_SQM_PREBIND_PATCH_SRC" "$NPU_SQM_PREBIND_PATCH_DST"
cp -f "$NPU_SQM_RETIRE_PATCH_SRC" "$NPU_SQM_RETIRE_PATCH_DST"
cp -f "$NPU_SQM_POLICY_COMPAT_PATCH_SRC" "$NPU_SQM_POLICY_COMPAT_PATCH_DST"
cp -f "$NPU_SQM_IFC_PATCH_SRC" "$NPU_SQM_IFC_PATCH_DST"
cp -f "$NPU_WED_TID0_PATCH_SRC" "$NPU_WED_TID0_PATCH_DST"
cp -f "$NPU_DBG_YIELD_PATCH_SRC" "$NPU_DBG_YIELD_PATCH_DST"
cp -f "$NPU_FT_DRAIN_PATCH_SRC" "$NPU_FT_DRAIN_PATCH_DST"
cp -f "$NPU_ECN_PATCH_SRC" "$NPU_ECN_PATCH_DST"
cp -f "$NPU_WIFI_WIN_PATCH_SRC" "$NPU_WIFI_WIN_PATCH_DST"
cp -f "$NPU_CLIENT_IFC_PATCH_SRC" "$NPU_CLIENT_IFC_PATCH_DST"
cp -f "$NPU_TUNNEL_Q1_PATCH_SRC" "$NPU_TUNNEL_Q1_PATCH_DST"
mkdir -p "$(dirname "$NPU_PPE_POLICY_DSA_DST")"
cp -f "$NPU_PPE_POLICY_DSA_SRC" "$NPU_PPE_POLICY_DSA_DST"
mkdir -p files/usr/share/airoha-npu-poc files/lib/firmware/airoha files/usr/libexec
if command -v python3 >/dev/null 2>&1; then
    python3 "$NPU_AUX_FW_GEN" --self-test -o "$NPU_AUX_FW_DST"
else
    [ -f "$NPU_AUX_FW_SRC" ] || die "missing prebuilt $NPU_AUX_FW_SRC (and python3 unavailable)"
    cp -f "$NPU_AUX_FW_SRC" "$NPU_AUX_FW_DST"
fi
if [ -x "$NPU_TUNNEL_BUILD" ] && command -v clang >/dev/null 2>&1 && command -v ld.lld >/dev/null 2>&1 && command -v llvm-objcopy >/dev/null 2>&1; then
    tunnel_tmp=$(mktemp -d "${TMPDIR:-/data/tmp}/ponwrt-hg5585f-ct/tunnel-fw.XXXXXX")
    "$NPU_TUNNEL_BUILD" "$tunnel_tmp"
    cp -f "$tunnel_tmp/tunnel_core6.bin" "$NPU_TUNNEL_FW_DST"
    cp -f "$tunnel_tmp/tunnel_core6.bin" "$NPU_TUNNEL_FW_LIB_DST"
    rm -rf -- "$tunnel_tmp"
fi
cp -f "$NPU_AUX_VERIFY_SRC" "$NPU_AUX_VERIFY_DST"
chmod 0755 "$NPU_AUX_VERIFY_DST"
log "injected NPU AMP Stub (998-90), exclusive Tunnel RX17/TX31 rings (998-91), automatic tunnel control plane (998-92), audit RX16 (999-03), PPE DPI marking (999-04), Core 6 firmware, and verify-npu-amp.sh"

# 3b) Replace main NPU WiFi firmware in build working copy with ClankerNPU
# 98K-compatible open-source build (branch exp/clanker-npu-98k).
[ -f "$NPU_MAIN_FW_SRC/SHA256SUMS" ] || die "missing $NPU_MAIN_FW_SRC/SHA256SUMS"
[ -f "$NPU_MAIN_FW_PKG_DIR/Makefile" ] || die "missing $NPU_MAIN_FW_PKG_DIR/Makefile"
(cd "$NPU_MAIN_FW_SRC" && sha256sum -c SHA256SUMS) || die "ClankerNPU 98K firmware checksum mismatch"
mkdir -p "$NPU_MAIN_FW_PKG_DIR/files"
install -m 0644 "$NPU_MAIN_FW_SRC/en7581_MT7916_npu_rv32.bin" "$NPU_MAIN_FW_PKG_DIR/files/en7581_MT7916_npu_rv32.bin"
install -m 0644 "$NPU_MAIN_FW_SRC/en7581_MT7916_npu_data.bin" "$NPU_MAIN_FW_PKG_DIR/files/en7581_MT7916_npu_data.bin"
sed -i 's/^PKG_RELEASE:=5$/PKG_RELEASE:=7/' "$NPU_MAIN_FW_PKG_DIR/Makefile"
sed -i 's/^PKG_RELEASE:=7$/PKG_RELEASE:=8/' "$NPU_MAIN_FW_PKG_DIR/Makefile"
log "replaced main NPU firmware with ClankerNPU 98K-compatible build (PKG_RELEASE:=8)"

# 4) Declarative PPe-first policy routing: UCI service, nftables first-packet classification,
# and PPe one-way hardware FOE offload (zero NPU Core 6 policy logic).
rm -rf "$NPU_POLICY_PACKAGE_DST"
mkdir -p "$NPU_POLICY_PACKAGE_DST"
cp -f "$NPU_POLICY_PACKAGE_SRC/Makefile" "$NPU_POLICY_PACKAGE_DST/Makefile"
cp -a "$NPU_POLICY_PACKAGE_SRC/files" "$NPU_POLICY_PACKAGE_DST/files"
cp -a "$NPU_POLICY_PACKAGE_SRC/probes" "$NPU_POLICY_PACKAGE_DST/probes"
chmod 0755 "$NPU_POLICY_PACKAGE_DST/files/usr/sbin/npu-policyctl" \
	"$NPU_POLICY_PACKAGE_DST/files/etc/init.d/npu-policy" \
	"$NPU_POLICY_PACKAGE_DST/files/usr/libexec/rpcd/luci.npu_policy"
log "injected pure PPe-first npu-policy package (no Core 6 policy path)"
log "disabled honk, yq, btrfs-progs, kmod-fs-btrfs, v2ray-geoip and v2ray-geosite"

# 5) Native two-core NPU auditor. Core 4 merges the former Core 6 OAF,
# watchlist and risk workload; Core 5 owns RX16/L7 parsing; Core 6 remains
# exclusively managed by the tunnel control plane.
[ -f "$NPU_AUDIT_PACKAGE_SRC/Makefile" ] || die "missing $NPU_AUDIT_PACKAGE_SRC/Makefile"
[ -f "$NPU_AUDIT_BUILD" ] || die "missing $NPU_AUDIT_BUILD"
rm -rf -- "$NPU_AUDIT_PACKAGE_DST"
mkdir -p "$NPU_AUDIT_PACKAGE_DST/files"
cp -a "$NPU_AUDIT_PACKAGE_SRC"/. "$NPU_AUDIT_PACKAGE_DST"/
if command -v clang >/dev/null 2>&1 && command -v ld.lld >/dev/null 2>&1 &&
   command -v llvm-objcopy >/dev/null 2>&1; then
    command -v llvm-objdump >/dev/null 2>&1 || die "llvm-objdump is required to verify the NPU audit firmware"
    audit_tmp=$(mktemp -d "${TMPDIR:-/data/tmp}/ponwrt-hg5585f-ct/audit-fw.XXXXXX")
    sh "$NPU_AUDIT_BUILD" "$audit_tmp"
    cp -f "$audit_tmp/npu_audit.bin" "$NPU_AUDIT_PACKAGE_DST/files/npu_audit.bin"
    rm -rf -- "$audit_tmp"
elif command -v riscv64-unknown-elf-gcc >/dev/null 2>&1 ||
     command -v riscv32-unknown-elf-gcc >/dev/null 2>&1 ||
     command -v riscv64-linux-gnu-gcc >/dev/null 2>&1 ||
     command -v riscv32-linux-gnu-gcc >/dev/null 2>&1; then
    audit_tmp=$(mktemp -d "${TMPDIR:-/data/tmp}/ponwrt-hg5585f-ct/audit-fw.XXXXXX")
    sh "$NPU_AUDIT_BUILD" "$audit_tmp"
    cp -f "$audit_tmp/npu_audit.bin" "$NPU_AUDIT_PACKAGE_DST/files/npu_audit.bin"
    rm -rf -- "$audit_tmp"
elif [ -s "$NPU_AUDIT_PACKAGE_SRC/files/npu_audit.bin" ]; then
    cp -f "$NPU_AUDIT_PACKAGE_SRC/files/npu_audit.bin" "$NPU_AUDIT_PACKAGE_DST/files/npu_audit.bin"
else
    die "cannot build a two-core npu_audit.bin (clang/lld missing and no verified fallback binary)"
fi
chmod 0755 "$NPU_AUDIT_PACKAGE_DST/files/airoha-npu-audit.init"
rm -rf -- "$NPU_AUDIT_KMOD_DST"
mkdir -p "$NPU_AUDIT_KMOD_DST/src"
cp -f "$NPU_AUDIT_KMOD_SRC/Makefile" "$NPU_AUDIT_KMOD_DST/Makefile"
cp -f "$NPU_AUDIT_KMOD_SRC/src/Makefile" "$NPU_AUDIT_KMOD_SRC/src/airoha_npu_audit_acct.c" "$NPU_AUDIT_KMOD_DST/src/"
log "injected airoha-npu-audit package, two-core ABI v4 firmware and the flow accounting kmod"

stress_maofan() {
    grep -q 'CONFIG_PACKAGE_maofan-data=y' .config || die 'maofan-data is not enabled'
    grep -q 'CONFIG_PACKAGE_luci-theme-maofan=y' .config || die 'luci-theme-maofan is not enabled'
    grep -q 'CONFIG_PACKAGE_luci-app-maofan=y' .config || die 'luci-app-maofan is not enabled'
    [ -f package/maofan-data/Makefile ] || die 'maofan-data source was not imported'
    [ -f package/luci-theme-maofan/Makefile ] || die 'luci-theme-maofan source was not imported'
    [ -f package/luci-app-maofan/Makefile ] || die 'luci-app-maofan source was not imported'
}
stress_maofan

disable_pkg() {
    sed -i "/^# CONFIG_PACKAGE_$1 is not set$/d" .config
    sed -i "/^CONFIG_PACKAGE_$1=/d" .config
    grep -qx -- "# CONFIG_PACKAGE_$1 is not set" .config || printf "%s\n" "# CONFIG_PACKAGE_$1 is not set" >> .config
}
disable_config() {
    sed -i "/^# $1 is not set$/d" .config
    sed -i "/^$1=/d" .config
    grep -qx -- "# $1 is not set" .config || printf "%s\n" "# $1 is not set" >> .config
}

assert_config() {
    grep -qx -- "$1" .config || die "missing config: $1"
}
assert_disabled() {
    grep -qx -- "# CONFIG_PACKAGE_$1 is not set" .config || die "package is not disabled: $1"
}
assert_config_disabled() {
    ! grep -q "^$1=y$" .config || die "config is still enabled: $1"
    grep -qx -- "# $1 is not set" .config || die "config is not disabled: $1"
}
assert_config 'CONFIG_TARGET_DEVICE_airoha_an7581_DEVICE_fiberhome_hg5585f-ct=y'
assert_config 'CONFIG_PACKAGE_kmod-nft-tproxy=y'
assert_config 'CONFIG_PACKAGE_wireguard-tools=y'
assert_config 'CONFIG_PACKAGE_luci-proto-wireguard=y'
assert_config 'CONFIG_PACKAGE_xl2tpd=y'
assert_config 'CONFIG_PACKAGE_openvpn-openssl=y'
assert_config 'CONFIG_PACKAGE_luci-proto-openvpn=y'
assert_config 'CONFIG_PACKAGE_luci-i18n-openvpn-zh-cn=y'
assert_config 'CONFIG_PACKAGE_luci-app-airoha-npu=y'
assert_config 'CONFIG_PACKAGE_nano=y'
assert_config 'CONFIG_PACKAGE_supervisord=y'
assert_config 'CONFIG_PACKAGE_miniupnpd-nftables=y'
assert_config 'CONFIG_PACKAGE_luci-app-upnp=y'
assert_disabled 'miniupnpd-iptables'
assert_config 'CONFIG_PACKAGE_kmod-vxlan=y'
assert_config 'CONFIG_PACKAGE_kmod-gre=y'
assert_config 'CONFIG_PACKAGE_kmod-ipip=y'
assert_config 'CONFIG_PACKAGE_kmod-pstore=y'
assert_config 'CONFIG_PACKAGE_kmod-ramoops=y'
# Workaround for upstream 0f33de9f90 on warm feeds: when feeds/packages/lang/rust
# still exists, scripts/customize.sh skips migrating pon_userspace Makefiles, so
# RUST_ARCH_DEPENDS (@!USE_RUST_TOOLCHAIN) would silently drop luci-app-pon and
# airoha-pon* during defconfig. Keep lang/rust selected until it is removed.
if [ -f feeds/packages/lang/rust/rust-package.mk ] &&
   grep -qs 'feeds/packages/lang/rust/rust-package.mk' \
       feeds/pon_userspace/airoha-pon-daemons/Makefile \
       feeds/pon_userspace/airoha-ponctl/Makefile; then
    disable_config 'CONFIG_RUST_TOOLCHAINOPTS'
    disable_config 'CONFIG_RUST_TOOLCHAIN_PREBUILT'
    disable_config 'CONFIG_USE_RUST_TOOLCHAIN'
    log "disabled USE_RUST_TOOLCHAIN for warm lang/rust feed so luci-app-pon stays enabled"
fi
assert_config 'CONFIG_PACKAGE_luci-app-pon=y'
assert_config 'CONFIG_PACKAGE_airoha-ponctl=y'
assert_config 'CONFIG_PACKAGE_airoha-pond=y'
assert_config 'CONFIG_PACKAGE_airoha-pon-debug=y'
# Reserve 512 KiB right above npu-ba@95000000 (0x95000000..0x951fffff) for
# pstore/ramoops so warm reboots preserve panic/oops/console logs.
HG5585F_CT_DTS=target/linux/airoha/dts/an7581-fiberhome-hg5585f-ct.dts
if [ -f "$HG5585F_CT_DTS" ] && ! grep -q 'ramoops@95200000' "$HG5585F_CT_DTS"; then
    cat >> "$HG5585F_CT_DTS" <<'DTS_EOF'

&{/reserved-memory} {
	ramoops@95200000 {
		compatible = "ramoops";
		reg = <0x0 0x95200000 0x0 0x80000>;
		no-map;
		record-size = <0x10000>;
		console-size = <0x40000>;
		ftrace-size = <0x0>;
		pmsg-size = <0x0>;
		ecc-size = <0>;
	};
};
DTS_EOF
fi
grep -q 'ramoops@95200000' "$HG5585F_CT_DTS" || die 'ramoops reserved-memory node missing'

assert_config 'CONFIG_PACKAGE_npu-policy=y'
assert_config 'CONFIG_PACKAGE_airoha-npu-audit=y'
assert_config 'CONFIG_PACKAGE_kmod-airoha-npu-audit-acct=y'
[ -f "$NPU_AUDIT_KMOD_DST/src/airoha_npu_audit_acct.c" ] || die "flow accounting kmod source missing"
grep -q "define NPU_AUDIT_ABI_VERSION[[:space:]]*4U" "$NPU_AUDIT_FW_SRC/npu_audit_abi.h" || die "audit ABI is not v4"
[ -f package/supervisor-go/Makefile ] || die "supervisor-go source was not imported"
grep -q 'START=95' package/supervisor-go/files/supervisord.init || die "supervisord init script is missing"
for pkg in tailscale luci-app-tailscale-community luci-theme-vantage luci-app-vantage luci-app-cpufreq luci-i18n-cpufreq-zh-cn cpufreq luci-app-ttyd luci-i18n-ttyd-zh-cn ttyd honk luci-app-honk luci-i18n-honk-zh-cn yq btrfs-progs kmod-fs-btrfs luci-app-diskman_INCLUDE_btrfs_progs v2ray-geoip v2ray-geosite; do
    disable_pkg "$pkg"
done

for pkg in tailscale luci-app-tailscale-community luci-theme-vantage luci-app-vantage luci-app-cpufreq luci-i18n-cpufreq-zh-cn cpufreq luci-app-ttyd luci-i18n-ttyd-zh-cn ttyd honk luci-app-honk luci-i18n-honk-zh-cn yq btrfs-progs kmod-fs-btrfs luci-app-diskman_INCLUDE_btrfs_progs v2ray-geoip v2ray-geosite; do
    assert_disabled "$pkg"
done
for cfg in CONFIG_AIROHA_MT7916_TDMA_LENGTH_GUARD CONFIG_AIROHA_MT7916_PIPELINE_ORDER CONFIG_AIROHA_MT7916_TDMA_ENQUEUE_LOCK; do
    disable_config "$cfg"
    assert_config_disabled "$cfg"
done
[ ! -e files/usr/libexec/honk-ppe-gate.sh ] || die 'honk-ppe-gate.sh must not be shipped'
[ ! -e files/usr/bin/sb-honk ] || die 'sb-honk must not be shipped'
[ ! -e package/network/config/firewall4/patches/002-firewall4-add-honk-ppe-offload-gate.patch ] || die 'honk firewall4 gate patch must not be applied'
grep -q 'LUCI_URL:=https://github.com/Enceka/luci-app-airoha-npu' package/luci-app-airoha-npu/Makefile || die "plugin replacement failed"
grep -q '+npu-policy' package/luci-app-airoha-npu/Makefile || die 'npu-policy LuCI dependency missing'
grep -q '+airoha-npu-audit' package/luci-app-airoha-npu/Makefile || die 'airoha-npu-audit LuCI dependency missing'
grep -qx 'PKG_VERSION:=1.5.6' package/luci-app-airoha-npu/Makefile || die 'luci-app-airoha-npu PKG_VERSION update missing'
grep -qx 'PKG_RELEASE:=20' package/luci-app-airoha-npu/Makefile || die 'luci-app-airoha-npu PKG_RELEASE bump missing'
[ -f package/luci-app-airoha-npu/htdocs/luci-static/resources/view/airoha_npu/qos.js ] || die 'NPU QoS/SQM LuCI view missing'
grep -q '"path": "airoha_npu/qos"' package/luci-app-airoha-npu/root/usr/share/luci/menu.d/luci-app-airoha-npu.json || die 'NPU QoS/SQM LuCI menu missing'
grep -q '"luci.npu_policy"' package/luci-app-airoha-npu/root/usr/share/rpcd/acl.d/luci-app-airoha-npu.json || die 'luci.npu_policy ACL entry missing'
[ -f package/luci-app-airoha-npu/htdocs/luci-static/resources/view/airoha_npu/mangle_rules.js ] || die 'NPU mangle LuCI view missing'
[ -f package/luci-app-airoha-npu/htdocs/luci-static/resources/view/airoha_npu/audit.js ] || die 'NPU audit LuCI view missing'
grep -q '"path": "airoha_npu/audit"' package/luci-app-airoha-npu/root/usr/share/luci/menu.d/luci-app-airoha-npu.json || die 'NPU audit LuCI menu missing'
grep -q 'getAuditSnapshot' package/luci-app-airoha-npu/root/usr/libexec/rpcd/luci.airoha_npu || die 'NPU audit RPC methods missing'
[ -f "$NPU_AUDIT_PACKAGE_DST/Makefile" ] || die 'airoha-npu-audit Makefile missing'
[ -s "$NPU_AUDIT_PACKAGE_DST/files/npu_audit.bin" ] || die 'two-core npu_audit.bin missing'
grep -q 'hart_id == 6U' "$NPU_AUDIT_FW_SRC/npu_audit.c" || die 'NPU audit Core 6 dispatch guard missing'
grep -q 'return 0xdead0006U' "$NPU_AUDIT_FW_SRC/npu_audit.c" || die 'NPU audit Core 6 refusal missing'
grep -q 'c6_step(&c6' "$NPU_AUDIT_FW_SRC/npu_audit.c" || die 'Core 4 OAF/risk step missing'
! grep -Eq 'write_text.*(run|stop) 6' "$NPU_AUDIT_PACKAGE_DST/src/airoha-npu-audit.c" || die 'auditor must never control Core 6'
[ -f "$FULLCONE_DIR/patches/011-honour-port-range-and-flags.patch" ] || die "fullconenat-nft 011 patch missing"
[ -f "$FULLCONE_DIR/patches/012-avoid-quadratic-tuple-scans-and-lock-stalls.patch" ] || die "fullconenat-nft 012 patch missing"
grep -qx 'PKG_RELEASE:=5' "$FULLCONE_DIR/Makefile" || die "fullconenat-nft PKG_RELEASE was not bumped to 5"
grep -q 'airoha_fe_wr(eth, REG_PPE_BIND_RATE(i), 0x00050005);' "$PPE_BIND_PATCH" || die "PPE bind_rate patch (0x00050005) missing"
cmp -s "$PPE_BIND_FINAL_PATCH_SRC" "$PPE_BIND_FINAL_PATCH_DST" || die "PPE final bind_rate initialization patch missing or different"
[ -f "$NPU_AUX_PATCH_DST" ] || die "NPU AMP stub kernel patch missing"
[ -f "$NPU_TUNNEL_RING_PATCH_DST" ] || die "NPU exclusive tunnel RX17/TX31 kernel patch missing"
[ -f "$NPU_TUNNEL_CTRL_PATCH_DST" ] || die "NPU automatic tunnel control plane kernel patch missing"
[ ! -f target/linux/airoha/patches-6.18/998-93-net-airoha-npu-policy-netlink.patch ] || die "obsolete 998-93 policy patch still present"
[ -f "$NPU_PPE_POLICY_PROBE_PATCH_DST" ] || die "NPU one-way PPe policy probe patch missing"
[ -f "$NPU_PPE_POLICY_FLOW_PATCH_DST" ] || die "NPU production PPe policy flow patch missing"
[ -f "$NPU_AUDIT_RX16_PATCH_DST" ] || die "NPU audit RX16 patch missing"
[ -f "$NPU_PPE_AUDIT_DPI_PATCH_DST" ] || die "PPe audit DPI marking patch missing"
[ -f "$NPU_PPE_AUDIT_LOCK_PATCH_DST" ] || die "PPe audit SRAM lock gate patch missing"
[ -f "$NPU_PPE_AUDIT_PUNT_PATCH_DST" ] || die "PPe audit DPI punt bound patch missing"
[ -f "$NPU_PPE_WIFI_DPI_FIX_PATCH_DST" ] || die "PPe Wi-Fi DPI path fix patch missing"
[ -f "$NPU_PPE_POLICY_PAIR_PATCH_DST" ] || die "PPe policy pair lookup patch missing"
[ -f "$NPU_SHM_WORD_PATCH_DST" ] || die "NPU SHM word write patch missing"
[ -f "$NPU_SQM_QDMA_FIXES_PATCH_DST" ] || die "NPU SQM QDMA fixes patch missing"
[ -f "$NPU_SQM_HOOKS_PATCH_DST" ] || die "NPU SQM hooks patch missing"
[ -f "$NPU_SQM_PREBIND_PATCH_DST" ] || die "NPU SQM pre-bind sample patch missing"
[ -f "$NPU_SQM_RETIRE_PATCH_DST" ] || die "NPU SQM retire patch missing"
[ -f "$NPU_SQM_POLICY_COMPAT_PATCH_DST" ] || die "NPU SQM policy compat patch missing"
[ -f "$NPU_SQM_IFC_PATCH_DST" ] || die "NPU SQM IFC auto observer patch missing"
[ -f "$NPU_WED_TID0_PATCH_DST" ] || die "NPU WED TID0 DSCP patch missing"
[ -f "$NPU_DBG_YIELD_PATCH_DST" ] || die "NPU debugfs yield patch missing"
[ -f "$NPU_FT_DRAIN_PATCH_DST" ] || die "netfilter flowtable drain patch missing"
[ -f "$NPU_ECN_PATCH_DST" ] || die "NPU preserve_ecn patch missing"
[ -f "$NPU_WIFI_WIN_PATCH_DST" ] || die "NPU SQM Wi-Fi window ready patch missing"
[ -f "$NPU_CLIENT_IFC_PATCH_DST" ] || die "NPU client FE IFC MIB patch missing"
grep -q 'AIROHA_NPU_AUDIT_RX16_SIZE.*0xd0000' "$NPU_AUDIT_RX16_PATCH_DST" || die "NPU audit RX16 slice is not 0xd0000"
grep -q 'if (rx_wlan)' "$NPU_PPE_WIFI_DPI_FIX_PATCH_DST" || die "Wi-Fi DPI skip-on-wlan guard missing"
[ -f "$NPU_PPE_POLICY_DSA_DST" ] || die "NPU DSA tag parser header missing"
[ -s "$NPU_AUX_FW_DST" ] || die "NPU AMP Tunnel PoC RV32 binary missing"
if command -v clang >/dev/null 2>&1 && command -v ld.lld >/dev/null 2>&1; then
    [ -s "$NPU_TUNNEL_FW_DST" ] || die "NPU Core 6 tunnel firmware missing in /usr/share/airoha-npu-poc"
    [ -s "$NPU_TUNNEL_FW_LIB_DST" ] || die "NPU Core 6 tunnel firmware missing in /lib/firmware/airoha"
fi
[ -x "$NPU_AUX_VERIFY_DST" ] || die "verify-npu-amp.sh is not executable"
cmp -s "$NPU_MAIN_FW_SRC/en7581_MT7916_npu_rv32.bin" "$NPU_MAIN_FW_PKG_DIR/files/en7581_MT7916_npu_rv32.bin" || die "ClankerNPU rv32 binary mismatch in package working copy"
cmp -s "$NPU_MAIN_FW_SRC/en7581_MT7916_npu_data.bin" "$NPU_MAIN_FW_PKG_DIR/files/en7581_MT7916_npu_data.bin" || die "ClankerNPU data binary mismatch in package working copy"
grep -qx 'PKG_RELEASE:=8' "$NPU_MAIN_FW_PKG_DIR/Makefile" || die "airoha-en7581-mt7916-npu-firmware PKG_RELEASE was not bumped to 8"
npu_rv32_sha=$(sha256sum "$NPU_MAIN_FW_PKG_DIR/files/en7581_MT7916_npu_rv32.bin" | awk '{print $1}')
npu_data_sha=$(sha256sum "$NPU_MAIN_FW_PKG_DIR/files/en7581_MT7916_npu_data.bin" | awk '{print $1}')
[ "$npu_rv32_sha" != "c2ac0920cf8ba5cf9a3168335ab0557d04cf83afc5090b40afaff207c3140339" ] || die "refusing legacy vendor closed-source 98K rv32 NPU firmware"
[ "$npu_data_sha" != "11013d492120f406586413bad2689305f2713da2f0ebdde21feaf03fc93b0e3a" ] || die "refusing legacy vendor closed-source 98K data NPU firmware"
LC_ALL=C grep -a -q 'ClankerNOPU' "$NPU_MAIN_FW_PKG_DIR/files/en7581_MT7916_npu_rv32.bin" || die "main NPU firmware does not contain open-source ClankerNPU signature"
[ -x "$NPU_POLICY_PACKAGE_DST/files/usr/sbin/npu-policyctl" ] || die "npu-policyctl is not executable"
[ -x "$NPU_POLICY_PACKAGE_DST/probes/ppe-one-way-probe.sh" ] || die "ppe-one-way-probe.sh is not executable"
[ -x files/usr/libexec/ponwrt-net-tuning.sh ] || die "ponwrt-net-tuning.sh is not executable"
grep -q 'phy1-ap0' files/usr/libexec/ponwrt-net-tuning.sh || die "phy1-ap0 light RPS rule missing"
[ -f files/usr/share/luci/menu.d/luci-app-vantage.json ] || die "vantage menu file missing"
[ ! -d files/www/luci-static/resources/view/vantage ] || die "vantage views still present"
log "customizations applied and validated"
