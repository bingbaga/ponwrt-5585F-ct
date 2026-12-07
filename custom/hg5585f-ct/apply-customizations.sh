#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BUILD_ROOT=${1:-$(pwd)}
PATCH_FILE="$SCRIPT_DIR/config-patches/hg5585f-ct.config"
NPU_REPO=https://github.com/Enceka/luci-app-airoha-npu
NPU_COMMIT=${NPU_COMMIT:-5b8bc1fdc2b0ae03ebe6769a7eab6605b9d30389}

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
mkdir -p "${TMPDIR:-/data/tmp}/ponwrt-hg5585f-ct"
npu_clone=$(mktemp -d "${TMPDIR:-/data/tmp}/ponwrt-hg5585f-ct/npu-clone.XXXXXX")
git clone --no-checkout "$NPU_REPO" "$npu_clone"
git -C "$npu_clone" checkout --detach "$NPU_COMMIT"
[ -f "$npu_clone/Makefile" ] || die "Enceka NPU Makefile not found"
grep -q 'LUCI_NAME:=luci-app-airoha-npu' "$npu_clone/Makefile" || die "unexpected Enceka NPU Makefile"
rm -rf package/luci-app-airoha-npu
mkdir -p package/luci-app-airoha-npu
cp -a "$npu_clone"/. package/luci-app-airoha-npu/
rm -rf -- "$npu_clone"
printf "%s\n" "$NPU_COMMIT" > package/luci-app-airoha-npu/.hg5585f-source-commit
log "installed Enceka luci-app-airoha-npu at $NPU_COMMIT"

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
    files/www/luci-static/vantage; do
    rm -rf -- "$path"
done
mkdir -p files/etc/hotplug.d/iface files/etc/uci-defaults files/usr/libexec files/usr/share/luci/menu.d files/usr/share/rpcd/acl.d files/www/luci-static/resources
cat > files/etc/hotplug.d/iface/98-ponwrt-tuning <<'HOTPLUG_EOF'
#!/bin/sh
# HG5585F-CT: keep only PON and WAN interface tuning.
[ "$ACTION" = ifup ] || exit 0
case "$INTERFACE" in
    lan|wan|pon0|lan1|lan2|lan3|lan4) ;;
    *) exit 0 ;;
esac
sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
sysctl -w net.core.rmem_max=8388608 >/dev/null 2>&1 || true
sysctl -w net.core.wmem_max=8388608 >/dev/null 2>&1 || true
HOTPLUG_EOF
chmod 0755 files/etc/hotplug.d/iface/98-ponwrt-tuning
printf '/etc/config/pon\n' > files/etc/sysupgrade.conf
cat > files/etc/uci-defaults/99-custom-settings <<'UCI_EOF'
#!/bin/sh
# HG5585F-CT defaults. Removed Vantage, Tailscale, CPUFreq and TTYD settings.
uci -q batch <<EOF
set luci.themes.main='/luci-static/bootstrap'
commit luci
set system.@system[0].zonename='Asia/Shanghai'
commit system
EOF
exit 0
UCI_EOF
chmod 0755 files/etc/uci-defaults/99-custom-settings
cat > files/usr/libexec/ponwrt-net-tuning.sh <<'TUNE_EOF'
#!/bin/sh
# HG5585F-CT: network tuning without Tailscale or CPUFreq management.
sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null 2>&1 || true
sysctl -w net.core.rmem_max=8388608 >/dev/null 2>&1 || true
sysctl -w net.core.wmem_max=8388608 >/dev/null 2>&1 || true
TUNE_EOF
chmod 0755 files/usr/libexec/ponwrt-net-tuning.sh
printf '{}\n' > files/usr/share/luci/menu.d/luci-app-vantage.json
printf '{}\n' > files/usr/share/rpcd/acl.d/luci-app-vantage.json
printf '{}\n' > files/usr/share/rpcd/acl.d/luci-theme-vantage.json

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

assert_config() {
    grep -qx -- "$1" .config || die "missing config: $1"
}
assert_disabled() {
    grep -qx -- "# CONFIG_PACKAGE_$1 is not set" .config || die "package is not disabled: $1"
}
assert_config 'CONFIG_TARGET_DEVICE_airoha_an7581_DEVICE_fiberhome_hg5585f-ct=y'
assert_config 'CONFIG_PACKAGE_kmod-nft-tproxy=y'
assert_config 'CONFIG_PACKAGE_luci-app-airoha-npu=y'
assert_config 'CONFIG_PACKAGE_nano=y'
assert_config 'CONFIG_PACKAGE_supervisord=y'
[ -f package/supervisor-go/Makefile ] || die "supervisor-go source was not imported"
grep -q 'START=95' package/supervisor-go/files/supervisord.init || die "supervisord init script is missing"
for pkg in tailscale luci-app-tailscale-community luci-theme-vantage luci-app-vantage luci-app-cpufreq cpufreq luci-app-ttyd ttyd; do
    disable_pkg "$pkg"
done

for pkg in tailscale luci-app-tailscale-community luci-theme-vantage luci-app-vantage luci-app-cpufreq cpufreq luci-app-ttyd ttyd; do
    assert_disabled "$pkg"
done
grep -q 'LUCI_URL:=https://github.com/Enceka/luci-app-airoha-npu' package/luci-app-airoha-npu/Makefile || die "plugin replacement failed"
[ -f files/usr/share/luci/menu.d/luci-app-vantage.json ] || die "vantage menu file missing"
[ ! -d files/www/luci-static/resources/view/vantage ] || die "vantage views still present"
log "customizations applied and validated"
