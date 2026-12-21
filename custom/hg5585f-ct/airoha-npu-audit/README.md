# Airoha NPU audit service

`airoha-npu-audit` controls the ABI v4 auditor on auxiliary cores 4 and 5.
Core 4 owns the merged OAF/watchlist/risk engine; Core 5 owns RX16/L7 parsing.
Core 6 is reserved for TUN3 tunnel offload and is never controlled by this
package.
The `telemetry` object in the status JSON (state, heartbeat, loops) is published
by the OAF/risk loop on Core 4, and the CLI only reads cores 4 and 5 from the
auxiliary core status.

Real LAN-host traffic is accounted by Core 4: `kmod-airoha-npu-audit-acct`
walks conntrack accounting every 200 ms, reports only flows whose byte
counters changed (at most 4096 records per walk) into the reserved NPU DRAM
window at `0x84700000`, and Core 4 aggregates upload/download per host, per
(proto, dport) and per OAF port-rule category. The module is enabled through
`/sys/kernel/debug/airoha_npu_audit_acct/enable` by `airoha-npu-audit start`.
Flows that bypass conntrack (PPe-first `notrack` policy routes) are not counted.
Per-host totals appear in every snapshot (`tx_bytes`, `rx_bytes`,
`tcp_bytes`, `udp_bytes`); `snapshot --json --client A.B.C.D` adds the
per-port table for one host.

The native CLI and packaged RV32 firmware share the header in
`custom/hg5585f-ct/npu-fw/audit/npu_audit_abi.h`.
The firmware requires the auxiliary NPU, reserved RX16 and PPE DPI kernel
patches. Status gracefully reports unavailable on kernels without them.

The service is disabled by default. Configure `/etc/config/airoha_npu_audit`,
set `global.enabled=1`, then enable/start `/etc/init.d/airoha-npu-audit`.
Reload hot-loads rules while cores keep running; changed thresholds or DPI
mode restart the session. Restart resets counters, events, rules and risk.
The package ships no OAF or watchlist rules and installs an empty
`/etc/airoha-npu-audit/` directory.

```sh
airoha-npu-audit start --dpi-mode 1
airoha-npu-audit status --json
airoha-npu-audit snapshot --json --limit 100
airoha-npu-audit rules-load /tmp/watchlist.rules
airoha-npu-audit stop
```

Text rules contain `type severity value`, with blank lines and `#` comments:

```text
suffix high *.audit.test
exact med login.audit.test
ip med 192.0.2.17/24
port low 8443
```

Types are `suffix`, `exact`, `ip`, `port`; severities are `low`, `med`, `high`
or `1` through `3`. At most 64 rules fit; domains contain at most 87 ASCII
bytes. CIDRs normalize to their network address. Invalid files leave the
active rules unchanged. An empty file clears the watchlist. Odd/even SHM
generation publication allows updates without restarting Core 4 or Core 5. CLI mutations
are serialized by a file lock. SHM snapshots are observations of live producers,
not atomic transactions across cores.

UCI rules use `config rule` sections with `enabled`, `type`, `severity`, `value`.
For example:

```uci
config rule
    option enabled '1'
    option type 'suffix'
    option severity 'high'
    option value 'audit.test'
```

`snapshot` emits compact JSON, including IPv4/IPv6 events, per-client risk,
newest-first event/alert/hit rings, watchlist counters and auxiliary fault
words. `--limit` defaults to 100 and accepts 0..512. Non-ASCII bytes in observed
hostnames are escaped as JSON Unicode byte values. QUIC SNI is observational:
the firmware strips Initial tags without authenticating them.

## First-Packet Channel

PPE binds a flow roughly half a second after its first packet, so the RX16
DPI copy cannot see the ClientHello, DNS query or QUIC Initial packet that
names the service. Those packets are delivered to the CPU anyway.
`airoha-npu-audit tap` listens on the bridge, the switch ports and the Wi-Fi AP interfaces, forwards the
raw frames of TCP/UDP payloads to ports 53, 80, 443, 8080 and 8443 into a
software ring in shared memory (48 slots, frames up to 2560 bytes so that a GRO-merged post-quantum ClientHello fits), and Core 5 parses them with the RX16
engine. The first payload segments of a TCP flow are stitched in sequence order, so a
post-quantum ClientHello that spans two segments is parsed as one frame.
The tap performs no protocol parsing, deduplicates the copies seen on
several interfaces and allows at most six payload frames per flow and window.
Each interface has its own packet socket with a classic BPF prefilter
(`tools/gen_tap_filter.py`) that keeps only payload-bearing packets to those
destination ports, so ICMP floods, pure ACKs and download data never reach the
tap process. Replies are captured only when they start a TLS handshake record
or an HTTP response, because the plaintext certificate of TLS 1.2 is there;
every other parser works on client requests.
The service starts and stops it together with the auditor, logs its exit
statistics with the tag airoha-npu-audit-tap and starts it again when it exits. `snapshot`
reports the ring as `sw`: injected, dropped, pending, parsed and events.
Core 5 discards frames left over from a previous run and zeroes these
counters whenever the auditor starts, including at boot.

## External OAF Database

```sh
airoha-npu-audit compile-db /tmp/custom_oaf.cfg /tmp/oaf.db
airoha-npu-audit oaf-load --db /tmp/oaf.db --cfg /etc/airoha-npu-audit/custom_oaf.cfg
airoha-npu-audit oaf-clear
```

`start` and service reload use `/etc/airoha-npu-audit/oaf.db` and
`/etc/airoha-npu-audit/custom_oaf.cfg` by default. Either can be absent. Text
rules extend the database, with text metadata taking priority for an app ID;
duplicate rules for the same app are merged. Missing or empty sources publish
an empty database. Invalid files leave the live database unchanged. `oaf-clear`
clears SHM only; it does not delete imported files. Add those files to
`/etc/sysupgrade.conf` if they should survive a sysupgrade.

The text importer accepts the OpenAppFilter v3 `feature.cfg` syntax: several
rules may share one bracket group when separated by commas, `00:73:01:00`
lists consecutive bytes, and the 7th and 8th fields may carry hex patterns.
Plain text search terms, negative offsets and bytes beyond the 16 byte
payload head are dropped. An application ID reused for another name keeps
its first definition.

`oaf/custom_oaf_merged.cfg` is the library installed by default. It is built
with `tools/merge_oaf.py` from the OAF 2026.11.11 base library plus the OAF
26.04.10 feature file, then extended with nDPI hosts by `tools/ndpi_to_oaf.py`.

The compiler reads `#class` sections and OAF 3.0 application records, including
continued app IDs, case-insensitive host suffixes and `*` wildcards, plaintext
HTTP request-target substrings, TCP/UDP port ranges, and up to four hex byte
checks within the first 16 payload bytes. It reports skipped empty rules and
rules beyond the capture limits. `oaf.db` is a little-endian, CRC-checked
OAFD v1 image with a 384 KiB cap.

### What a flow reveals without a name

A ClientHello also carries its ALPN and the cipher suites, extension types,
groups and point formats. Core 5 keeps the ALPN and a 16-bit fingerprint of
those lists in the event (`alpn`, `tls_fp`) and reports a handshake without a
server name as `TLS_NO_SNI` instead of nothing. A plain HTTP request adds the
family of its User-Agent (`user_agent`). The subjectAltName of a plaintext
TLS 1.2 server certificate is reported as `TLS_CERT`. The rule library ends
with generic by-port applications, so a flow whose name matched nothing is
still labelled TLS, QUIC or HTTP by port.

### nDPI host lists

The stock library names a few exact hosts per application and binds most of
them to TCP, so DNS answers and unknown sub-domains stay unclassified. nDPI
(`oaf/ndpi_content_match.c.inc`, LGPL-3.0, from
https://github.com/ntop/nDPI) keeps one host list per protocol that it
applies to every name a flow reveals. `tools/ndpi_to_oaf.py` appends those
lists to the stock library as suffix rules for any transport:

```sh
python3 tools/ndpi_to_oaf.py --match oaf/ndpi_content_match.c.inc \
    --base oaf/custom_oaf.cfg --out oaf/custom_oaf_ndpi.cfg
```

Protocols that are already applications of the base library (Google, Baidu,
YouTube, TikTok, Facebook, WhatsApp, Discord, github, Steam, Taobao) get the
hosts under their existing id, name and class. Every other protocol becomes a
new application from id 20001, named in Chinese where a translation is known.
nDPI categories map to the eleven existing classes; advertisement, system
update, cloud and network services are kept as they are, and the lists that
nDPI only tags by category (adult content, weapons, violence, drugs) are not
imported. The tool stops when the 4096-rule or 1024-application limit would
be exceeded. `oaf/custom_oaf_ndpi.cfg` is the current result.

Core 4 publishes per-event app/category labels and resets OAF counters at
each generation change. `categories`, `top_apps`, and `sankey_edges` count
captured events and their packet bytes, not whole-flow traffic. The top 64
apps are ranked by sample count and the first 128 IPv4 client/app pairs are
tracked, including unclassified traffic (`app_idx` and `cat_idx` are 65535).
Edge bytes saturate at 4 GiB minus one byte. Core 5 samples at most 63 packets
per flow; an early payload sample does not suppress a later hostname event.

Rebuild firmware with `custom/hg5585f-ct/npu-fw/audit/npu_audit_build.sh` and
replace `files/npu_audit.bin` only after its linker section checks and selftest
pass. Run host CLI regression tests from the repository root on Linux:

```sh
python3 -m unittest discover -v custom/hg5585f-ct/airoha-npu-audit/tests
```
