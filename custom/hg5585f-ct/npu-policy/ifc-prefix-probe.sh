#!/bin/sh
set -eu

IFC_CFG=0x1fb50200
IFC_CMD=0x1fb50204
IFC_DATA0=0x1fb50210
IFC_DATA1=0x1fb50214
RX17_CPU=0x1fb54e28
RX17_DMA=0x1fb54e2c
RX17_DESC=0x84840000
RULE=${IFC_RULE:-50}
STATEDIR=/data/tmp/ponwrt-ifc-prefix
mkdir -p "$STATEDIR"

rd() {
    devmem "$1" 32
}

wr() {
    devmem "$1" 32 "$2"
}

wait_ifc() {
    i=0
    while [ "$i" -lt 1000 ]; do
        v=$(rd "$IFC_CMD")
        case "$(printf '%s' "$v" | cut -c3)" in
            8|9|a|b|c|d|e|f) return 0 ;;
        esac
        i=$((i + 1))
    done
    echo "IFC command timeout: $v" >&2
    return 1
}

ifc_write() {
    bank=$1
    page=$2
    shift 2
    slot=0
    for value in "$@"; do
        case "$slot" in
            0) wr "$IFC_DATA0" "$value" ;;
            1) wr "$IFC_DATA1" "$value" ;;
            2) wr 0x1fb50218 "$value" ;;
        esac
        slot=$((slot + 1))
    done
    cmd=$((1 | (bank << 4) | (page << 8) | (RULE << 16) | 2))
    wr "$IFC_CMD" "$cmd"
    wait_ifc
}

ifc_read() {
    bank=$1
    page=$2
    nwords=$3
    cmd=$((1 | (bank << 4) | (page << 8) | (RULE << 16)))
    wr "$IFC_CMD" "$cmd"
    wait_ifc
    slot=1
    while [ "$slot" -le "$nwords" ]; do
        case "$slot" in
            1) rd "$IFC_DATA0" ;;
            2) rd "$IFC_DATA1" ;;
            3) rd 0x1fb50218 ;;
        esac
        slot=$((slot + 1))
    done | tr '\n' ' '
}

snapshot() {
    : > "$STATEDIR/tcam"
    for bank in 0 1; do
        page=0
        while [ "$page" -lt 9 ]; do
            vals=$(ifc_read "$bank" "$page" 2)
            echo "$bank $page $vals" >> "$STATEDIR/tcam"
            page=$((page + 1))
        done
    done
    : > "$STATEDIR/action"
    for page in 0 1 2; do
        case "$page" in
            0) n=2 ;;
            1) n=3 ;;
            2) n=1 ;;
        esac
        vals=$(ifc_read 2 "$page" "$n")
        echo "$page $vals" >> "$STATEDIR/action"
    done
    rd "$IFC_CFG" > "$STATEDIR/ifc_cfg"
    rd "$RX17_CPU" > "$STATEDIR/rx17_cpu"
    rd "$RX17_DMA" > "$STATEDIR/rx17_dma"
}

restore() {
    set +e
    if [ -f "$STATEDIR/tcam" ]; then
        while read -r bank page v0 v1; do
            ifc_write "$bank" "$page" "$v0" "$v1"
        done < "$STATEDIR/tcam"
    fi
    if [ -f "$STATEDIR/action" ]; then
        while read -r page v0 v1 v2; do
            case "$page" in
                0) ifc_write 2 0 "$v0" "$v1" ;;
                1) ifc_write 2 1 "$v0" "$v1" "$v2" ;;
                2) ifc_write 2 2 "$v0" ;;
            esac
        done < "$STATEDIR/action"
    fi
    [ -f "$STATEDIR/ifc_cfg" ] && wr "$IFC_CFG" "$(cat "$STATEDIR/ifc_cfg")"
    if [ -f "$STATEDIR/rx17_dma" ]; then
        start_dma=$(cat "$STATEDIR/rx17_dma")
        final_dma=$(rd "$RX17_DMA")
        if [ "$final_dma" != "$start_dma" ]; then
            wr "$RX17_CPU" "$final_dma"
        fi
    fi
    return 0
}

trap restore EXIT INT TERM
snapshot

for page in 0 1 2 3 4 5 6 7 8; do
    ifc_write 0 "$page" 0 0
done
ifc_write 2 0 0 0
ifc_write 2 1 0 0 0
ifc_write 2 2 0

# DIP 192.168.199.0/24.
PREFIX_KEY=${1:-0xc0a8c700}
PREFIX_MASK=${2:-0xffffff00}
ifc_write 0 2 "$PREFIX_KEY" "$PREFIX_MASK"
ifc_write 0 8 0x00000042 0x000000c2

# forceCPU to QDMA0 RX17: action page 1 w1 has nbq=17.
ifc_write 2 1 0 0 0x00004400
ifc_write 2 2 0xd0000000

orig_cfg=$(cat "$STATEDIR/ifc_cfg")
wr "$IFC_CFG" "$((orig_cfg | 1))"

start_dma=$(cat "$STATEDIR/rx17_dma")
start_idx=$((start_dma & 0xffff))
start_desc=$((RX17_DESC + start_idx * 32))

echo "READY cfg=$(rd "$IFC_CFG") start_dma=$start_dma start_cpu=$(rd "$RX17_CPU")"
sleep 3

final_dma=$(rd "$RX17_DMA")
echo "RESULT start_dma=$start_dma final_dma=$final_dma delta=$((final_dma - start_dma))"
echo "DESCRIPTOR idx=$start_idx"
o=0
while [ "$o" -lt 32 ]; do
    printf '%08x ' "$(rd "$((start_desc + o))")"
    o=$((o + 4))
done
echo
echo "MATCHING_DESC_CTRL=$(rd "$((start_desc + 4))")"
echo "NONMATCH_EXPECTED_DELTA=1_ACTUAL_DELTA=$((final_dma - start_dma))"

restore
trap - EXIT INT TERM
echo "RESTORED cfg=$(rd "$IFC_CFG") dma=$(rd "$RX17_DMA") cpu=$(rd "$RX17_CPU")"


