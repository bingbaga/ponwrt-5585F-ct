#!/bin/sh
set -eu

cat >&2 <<'EOF'
REFUSED: ifc-prefix-probe.sh is retired.

The former probe wrote FE IFC/RX17 registers through ad-hoc devmem commands.
Those writes can remove the management path before the EXIT restore runs, and
recovery then depends on a manual power cycle. This violates LIVE_DEVICE_SAFETY.md.

Use a reviewed, default-disarmed kernel debugfs interface with a bounded owner,
old-state capture, timeout, automatic clear, readback assertions, and an
independent recovery path.
EOF

exit 78
