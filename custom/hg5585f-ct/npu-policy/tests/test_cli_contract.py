#!/usr/bin/env python3
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile
import textwrap
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
POLICYCTL = ROOT / "files" / "usr" / "sbin" / "npu-policyctl"
CN_FIXTURE = ROOT / "tests" / "fixtures" / "cn-2026-12-11.txt"


class CliContractTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(
            dir=os.environ.get("TMPDIR", "/data/tmp")
        )
        self.root = pathlib.Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.config = self.root / "npu_policy"
        self.uci_show = self.root / "uci-show.txt"
        self.nft_dump = self.root / "nft.conf"
        self.log = self.root / "calls.log"
        self.tunnel_status = self.root / "tunnel_status"
        self.tunnel_status.write_text("enabled=1 ifc_active=0 ifc_rules=0 ifc_cfg=0x00ffbb1e\n")
        self.ppe_marks = self.root / "ppe_marks"
        self.ppe_marks.write_text("")
        self.ppe_status = self.root / "ppe_status"
        self.ppe_status.write_text("policy_engine=ppe ifc_enabled=0 policy_marks=0\n")
        self.config.write_text(textwrap.dedent("""
            config policy 'main'
                option enabled '1'
                option ingress 'br-lan'
                option source '192.168.99.0/24'
                option destination '192.168.199.0/24'
                option protocol 'udp'
                option dst_port_min '20000'
                option dst_port_max '30000'
                option mark '0x100'
                option egress 'lan4'
                option next_hop '192.168.99.254'
                option dec_ttl '1'
        """))
        self._write_stub("uci", r"""
            #!/bin/sh
            case "$*" in
                *" show npu_policy")
                    if [ -f "$NPU_TEST_UCI_SHOW" ]; then
                        cat "$NPU_TEST_UCI_SHOW"
                        exit 0
                    fi
                    ;;
            esac
            for key do :; done
            wanted=${key##*.}
            while read -r kind name value rest; do
                [ "$kind" = option ] || continue
                name=${name#\'}
                name=${name%\'}
                [ "$name" = "$wanted" ] || continue
                value=${value#\'}
                value=${value%\'}
                echo "$value"
                exit 0
            done < "$NPU_POLICY_CONFIG"
            exit 1
        """)
        self._write_stub("nft", """
            #!/bin/sh
            printf 'nft %s\n' "$*" >> "$NPU_TEST_LOG"
            if [ "$1" = -f ] && [ -n "$NPU_TEST_NFT_DUMP" ]; then
                cp "$2" "$NPU_TEST_NFT_DUMP"
            fi
        """)
        self._write_stub("ip", """
            #!/bin/sh
            printf 'ip %s\n' "$*" >> "$NPU_TEST_LOG"
        """)
        self._write_stub("npu-policy-netlink", """
            #!/bin/sh
            printf 'netlink %s\n' "$*" >> "$NPU_TEST_LOG"
            exit "${NPU_NETLINK_EXIT:-0}"
        """)

    def tearDown(self):
        self.temp.cleanup()

    def _write_stub(self, name, body):
        path = self.bin / name
        path.write_text(textwrap.dedent(body).lstrip())
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def _run(self, action, extra_env=None):
        env = os.environ.copy()
        env.update({
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "NPU_POLICY_CONFIG": str(self.config),
            "NPU_NETLINK": str(self.bin / "npu-policy-netlink"),
            "NPU_TEST_LOG": str(self.log),
            "NPU_TEST_UCI_SHOW": str(self.uci_show),
            "NPU_TEST_NFT_DUMP": str(self.nft_dump),
            "NPU_POLICY_STATE": str(self.root / "state"),
            "NPU_POLICY_LIST_DIR": str(self.root / "lists"),
            "NPU_TUNNEL_STATUS_FILE": str(self.tunnel_status),
            "NPU_PPE_MARKS_FILE": str(self.ppe_marks),
            "NPU_PPE_STATUS_FILE": str(self.ppe_status),
        })
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["/bin/sh", str(POLICYCTL), action],
            env=env,
            text=True,
            capture_output=True,
        )

    def test_apply_sends_validation_ready_netlink_message(self):
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text()
        self.assertIn("netlink set", calls)
        self.assertIn("--src-ip 192.168.99.0 --src-plen 24", calls)
        self.assertIn("--dst-ip 192.168.199.0 --dst-plen 24", calls)
        self.assertIn("--protocol 17", calls)
        self.assertIn("--dport-min 20000 --dport-max 30000", calls)
        self.assertIn("nft -f", calls)
        # The Linux policy stays active for CDM1 reinjection and traffic that
        # never reaches the FE IFC rule (for example Wi-Fi or fragments).
        self.assertEqual(calls.count("nft delete table inet npu_policy"), 1)
        self.assertIn("ip rule add priority 100 fwmark 0x100/0xffffffff table 100", calls)

    def test_netlink_failure_keeps_nftables_and_policy_route(self):
        result = self._run("apply", {"NPU_NETLINK_EXIT": "1"})
        self.assertNotEqual(result.returncode, 0)
        calls = self.log.read_text()
        self.assertIn("nft -f", calls)
        self.assertIn("ip rule add priority 100 fwmark 0x100/0xffffffff table 100", calls)
        self.assertIn("ip route replace default via 192.168.99.254 dev lan4 table 100", calls)
        self.assertEqual(calls.count("nft delete table inet npu_policy"), 1)

    def test_invalid_cidr_never_calls_backend(self):
        self.config.write_text(self.config.read_text().replace(
            "192.168.99.0/24", "192.168.99.0/99"
        ))
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        calls = self.log.read_text() if self.log.exists() else ""
        self.assertNotIn("netlink set", calls)


class OrderedPolicyCliTest(CliContractTest):
    def _set_ordered_config(self, first_action="route", include_device=True, engine="npu"):
        device = "br-lan" if include_device else ""
        engine_line = f"npu_policy.settings.engine='{engine}'\n" if engine is not None else ""
        self.uci_show.write_text(engine_line + textwrap.dedent(f"""
            npu_policy.settings=settings
            npu_policy.settings.enabled='1'
            npu_policy.settings.npu_capture='192.168.0.0/16'
            npu_policy.lan_clients=address_list
            npu_policy.lan_clients.name='LAN Clients'
            npu_policy.lan_clients.entry='192.168.99.0/24'
            npu_policy.lan_clients.entry='192.168.100.0/24'
            npu_policy.targets=address_list
            npu_policy.targets.name='Targets'
            npu_policy.targets.entry='192.168.199.0/24'
            npu_policy.targets.entry='192.168.200.0/24'
            npu_policy.side_router=policy_route
            npu_policy.side_router.name='Side Router'
            npu_policy.side_router.mark='0x100'
            npu_policy.side_router.table='100'
            npu_policy.side_router.gateway='192.168.99.254'
            npu_policy.side_router.device='{device}'
            npu_policy.rule_1=rule
            npu_policy.rule_1.enabled='1'
            npu_policy.rule_1.name='First rule'
            npu_policy.rule_1.ingress='br-lan'
            npu_policy.rule_1.src_list='lan_clients'
            npu_policy.rule_1.src_invert='0'
            npu_policy.rule_1.dst_list='targets'
            npu_policy.rule_1.dst_invert='1'
            npu_policy.rule_1.protocol='udp'
            npu_policy.rule_1.dport_min='20000'
            npu_policy.rule_1.dport_max='30000'
            npu_policy.rule_1.action='{first_action}'
            npu_policy.rule_1.route='side_router'
            npu_policy.rule_1.npu_capture='192.168.192.0/18'
            npu_policy.rule_1.dec_ttl='1'
            npu_policy.rule_2=rule
            npu_policy.rule_2.enabled='1'
            npu_policy.rule_2.name='Second rule'
            npu_policy.rule_2.ingress='br-lan'
            npu_policy.rule_2.src_list='lan_clients'
            npu_policy.rule_2.dst_list='targets'
            npu_policy.rule_2.protocol='any'
            npu_policy.rule_2.dport_min='0'
            npu_policy.rule_2.dport_max='65535'
            npu_policy.rule_2.action='route'
            npu_policy.rule_2.route='side_router'
            npu_policy.rule_2.npu_capture='192.168.192.0/18'
        """).lstrip())

    def test_ordered_rules_compile_in_list_not_in_and_optional_device(self):
        self._set_ordered_config(first_action="direct", include_device=False)
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        generated = self.nft_dump.read_text()
        self.assertIn('ip saddr { 192.168.99.0/24, 192.168.100.0/24 }', generated)
        self.assertIn('ip daddr != { 192.168.199.0/24, 192.168.200.0/24 }', generated)
        self.assertLess(generated.index("First rule"), generated.index("Second rule"))
        calls = self.log.read_text()
        self.assertIn(
            "ip route replace default via 192.168.99.254 table 100", calls
        )
        self.assertNotIn("dev '' table 100", calls)

    def test_direct_first_rule_is_uploaded_as_action_zero(self):
        self._set_ordered_config(first_action="direct")
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text()
        self.assertIn("netlink set --snapshot-file", calls)
        snapshot = (self.root / "state/npu.snapshot").read_text()
        self.assertIn("rule 0 0 br-lan", snapshot)
        self.assertIn("rule 1 1 br-lan", snapshot)

    def test_route_rules_upload_shared_lists_and_action_ids(self):
        self._set_ordered_config(first_action="route")
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text()
        self.assertIn("netlink set --snapshot-file", calls)
        snapshot = (self.root / "state/npu.snapshot").read_text()
        self.assertIn("capture 192.168.0.0/16", snapshot)
        self.assertIn("action 1 256 192.168.99.254 br-lan", snapshot)
        self.assertEqual(snapshot.count("action "), 1)
        self.assertEqual(snapshot.count("list lan_clients "), 1)
        self.assertEqual(snapshot.count("list targets "), 1)
        self.assertIn("rule 0 1 br-lan lan_clients 0 targets 1 17 20000 30000 1 0", snapshot)
        self.assertIn("rule 1 1 br-lan lan_clients 0 targets 0 0 0 65535 1 0", snapshot)

    def test_direct_auto_and_linux_actions_serialize_distinct_modes(self):
        self._set_ordered_config(first_action="linux")
        self.uci_show.write_text(self.uci_show.read_text().replace(
            "npu_policy.rule_2.action='route'",
            "npu_policy.rule_2.action='direct'",
        ))
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        snapshot = (self.root / "state/npu.snapshot").read_text()
        self.assertIn("rule 0 0 br-lan lan_clients 0 targets 1 17 20000 30000 1 1", snapshot)
        self.assertIn("rule 1 0 br-lan lan_clients 0 targets 0 0 0 65535 1 0", snapshot)

    def test_destination_only_not_in_rule_requires_source_scope(self):
        self._set_ordered_config(first_action="route")
        self.uci_show.write_text(self.uci_show.read_text().replace(
            "npu_policy.rule_1.src_list='lan_clients'",
            "npu_policy.rule_1.src_list=''",
        ).replace(
            "npu_policy.settings.npu_capture='192.168.0.0/16'",
            "npu_policy.settings.npu_capture='0.0.0.0/0'",
        ))
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("destination not-in requires source scope", result.stderr)
        calls = self.log.read_text() if self.log.exists() else ""
        self.assertNotIn("netlink set --snapshot-file", calls)

    def test_imported_large_list_skips_ipv6_and_uses_range_upload(self):
        self._set_ordered_config(first_action="route")
        list_dir = self.root / "lists"
        list_dir.mkdir()
        imported = list_dir / "targets.txt"
        imported.write_text(
            "# imported\n"
            "203.0.113.0/24\n"
            "2a00:1450::/32\n"
            + "".join(f"198.51.{index}.0/24\n" for index in range(80))
        )
        uci_show = self.uci_show.read_text()
        uci_show = uci_show.replace(
            "npu_policy.targets.name='Targets'\n",
            "npu_policy.targets.name='Targets'\n"
            f"npu_policy.targets.source_file='{imported}'\n",
        ).replace(
            "npu_policy.settings.npu_capture='192.168.0.0/16'",
            "npu_policy.settings.npu_capture='0.0.0.0/0'",
        )
        self.uci_show.write_text(uci_show)
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text()
        self.assertIn("netlink set --snapshot-file", calls)
        compiled = (self.root / "state/npu-list.targets").read_text()
        self.assertIn("203.0.113.0/24", compiled)
        self.assertIn("198.51.79.0/24", compiled)
        self.assertNotIn("2a00:", compiled)
        generated = self.nft_dump.read_text()
        self.assertIn("203.0.113.0/24", generated)
        self.assertIn("198.51.79.0/24", generated)
        self.assertNotIn("2a00:", generated)

    def test_imported_list_rejects_malformed_ipv4(self):
        self._set_ordered_config(first_action="route")
        list_dir = self.root / "lists"
        list_dir.mkdir()
        imported = list_dir / "bad.txt"
        imported.write_text("999.0.0.1/24\n")
        uci_show = self.uci_show.read_text().replace(
            "npu_policy.targets.entry='192.168.199.0/24'\n", ""
        ).replace(
            "npu_policy.targets.entry='192.168.200.0/24'\n", ""
        ).replace(
            "npu_policy.targets.name='Targets'\n",
            "npu_policy.targets.name='Targets'\n"
            f"npu_policy.targets.source_file='{imported}'\n",
        )
        self.uci_show.write_text(uci_show)
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        calls = self.log.read_text() if self.log.exists() else ""
        self.assertNotIn("netlink set", calls)

    def test_current_cn_fixture_compiles_both_paths(self):
        self._set_ordered_config(first_action="route")
        list_dir = self.root / "lists"
        list_dir.mkdir()
        imported = list_dir / "cn.txt"
        shutil.copyfile(CN_FIXTURE, imported)
        uci_show = self.uci_show.read_text().replace(
            "npu_policy.targets.entry='192.168.199.0/24'\n", ""
        ).replace(
            "npu_policy.targets.entry='192.168.200.0/24'\n", ""
        ).replace(
            "npu_policy.targets.name='Targets'\n",
            "npu_policy.targets.name='Targets'\n"
            f"npu_policy.targets.source_file='{imported}'\n",
        ).replace(
            "npu_policy.settings.npu_capture='192.168.0.0/16'",
            "npu_policy.settings.npu_capture='0.0.0.0/0'",
        )
        self.uci_show.write_text(uci_show)
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        compiled = (self.root / "state/npu-list.targets").read_text().splitlines()
        self.assertEqual(len(compiled), 4137)
        self.assertNotIn("2a00:", "\n".join(compiled))
        calls = self.log.read_text()
        self.assertIn("netlink set --snapshot-file", calls)
        generated = self.nft_dump.read_text()
        self.assertIn("1.1.8.0/24", generated)
        self.assertNotIn("2a00:", generated)

    def test_duplicate_policy_route_mark_is_rejected(self):
        self._set_ordered_config(first_action="route")
        show = self.uci_show.read_text() + textwrap.dedent("""
            npu_policy.backup=policy_route
            npu_policy.backup.name='Backup'
            npu_policy.backup.mark='0x100'
            npu_policy.backup.table='101'
            npu_policy.backup.gateway='192.168.99.253'
        """)
        self.uci_show.write_text(show)
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate policy-route mark", result.stderr)

    def test_capture_must_contain_destination_list(self):
        self._set_ordered_config(first_action="route")
        self.uci_show.write_text(self.uci_show.read_text().replace(
            "npu_policy.settings.npu_capture='192.168.0.0/16'",
            "npu_policy.settings.npu_capture='192.168.201.0/24'",
        ))
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text()
        self.assertIn("netlink clear", calls)
        self.assertNotIn("netlink set", calls)

    def test_not_in_requires_a_list(self):
        self._set_ordered_config(first_action="route")
        self.uci_show.write_text(self.uci_show.read_text().replace(
            "npu_policy.rule_1.src_list='lan_clients'",
            "npu_policy.rule_1.src_list=''",
        ).replace(
            "npu_policy.rule_1.src_invert='0'",
            "npu_policy.rule_1.src_invert='1'",
        ))
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not in requires an address list", result.stderr)

    def test_npu_prefix_stops_before_eleventh_shared_list(self):
        lines = [
            "npu_policy.settings=settings",
            "npu_policy.settings.enabled='1'",
            "npu_policy.settings.engine='npu'",
            "npu_policy.settings.npu_capture='0.0.0.0/0'",
        ]
        for index in range(11):
            lines.extend([
                f"npu_policy.list_{index}=address_list",
                f"npu_policy.list_{index}.name='List {index}'",
                f"npu_policy.list_{index}.entry='10.{index}.0.0/16'",
            ])
        for index in range(6):
            src_list = "list_0" if index == 5 else f"list_{2 * index}"
            dst_list = "list_10" if index == 5 else f"list_{2 * index + 1}"
            lines.extend([
                f"npu_policy.rule_{index}=rule",
                f"npu_policy.rule_{index}.enabled='1'",
                f"npu_policy.rule_{index}.name='Rule {index}'",
                f"npu_policy.rule_{index}.ingress='br-lan'",
                f"npu_policy.rule_{index}.src_list='{src_list}'",
                f"npu_policy.rule_{index}.src_invert='0'",
                f"npu_policy.rule_{index}.dst_list='{dst_list}'",
                f"npu_policy.rule_{index}.dst_invert='0'",
                f"npu_policy.rule_{index}.protocol='any'",
                f"npu_policy.rule_{index}.action='direct'",
            ])
        self.uci_show.write_text("\n".join(lines) + "\n")
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        snapshot = (self.root / "state/npu.snapshot").read_text()
        self.assertEqual(snapshot.count("\nlist "), 10)
        self.assertEqual(snapshot.count("\nrule "), 5)
        self.assertNotIn("\nrule 5 ", snapshot)

    def test_any_protocol_rejects_destination_port_filter(self):
        self.config.write_text(self.config.read_text().replace(
            "option protocol 'udp'", "option protocol 'any'"
        ))
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("destination ports require tcp or udp", result.stderr)
        calls = self.log.read_text() if self.log.exists() else ""
        self.assertNotIn("netlink set", calls)

    def test_overlong_interface_never_calls_backend(self):
        self.config.write_text(self.config.read_text().replace(
            "option egress 'lan4'", "option egress 'this-name-is-too-long'"
        ))
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("interface name exceeds IFNAMSIZ", result.stderr)
        calls = self.log.read_text() if self.log.exists() else ""
        self.assertNotIn("netlink set", calls)

    def test_ppe_engine_splits_direct_and_route_notrack_and_skips_npu_snapshot(self):
        self._set_ordered_config(first_action="direct", engine="ppe")
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text()
        self.assertIn("netlink clear", calls)
        self.assertNotIn("netlink set", calls)
        generated = self.nft_dump.read_text()
        raw_section = generated.split("chain raw {")[1].split("chain mangle {")[0]
        mangle_section = generated.split("chain mangle {")[1]
        # Direct rule must return in raw WITHOUT notrack so CN flows stay conntrack-tracked.
        self.assertIn("# First rule", raw_section)
        first_raw = raw_section.split("# First rule")[1].split("# Second rule")[0]
        self.assertNotIn("notrack", first_raw)
        self.assertIn("return", first_raw)
        # Route rule must set notrack in raw and mark in mangle, scoped to client source list.
        second_raw = raw_section.split("# Second rule")[1]
        self.assertIn("notrack return", second_raw)
        self.assertIn("ip saddr { 192.168.99.0/24, 192.168.100.0/24 }", second_raw)
        first_mangle = mangle_section.split("# First rule")[1].split("# Second rule")[0]
        self.assertIn("return", first_mangle)
        self.assertNotIn("meta mark set", first_mangle)
        second_mangle = mangle_section.split("# Second rule")[1]
        self.assertIn("meta mark set 0x100 return", second_mangle)
        self.assertEqual(self.ppe_marks.read_text().strip(), "add 100 192.168.99.254")

    def test_default_engine_is_ppe_with_large_cn_named_set(self):
        self._set_ordered_config(first_action="direct", engine=None)
        list_dir = self.root / "lists"
        list_dir.mkdir()
        imported = list_dir / "cn.txt"
        shutil.copyfile(CN_FIXTURE, imported)
        uci_show = self.uci_show.read_text().replace(
            "npu_policy.targets.entry='192.168.199.0/24'\n", ""
        ).replace(
            "npu_policy.targets.entry='192.168.200.0/24'\n", ""
        ).replace(
            "npu_policy.targets.name='Targets'\n",
            "npu_policy.targets.name='Targets'\n"
            f"npu_policy.targets.source_file='{imported}'\n",
        )
        self.uci_show.write_text(uci_show)
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text()
        self.assertIn("netlink clear", calls)
        self.assertNotIn("netlink set", calls)
        generated = self.nft_dump.read_text()
        self.assertIn("set list_targets", generated)
        self.assertIn("flags interval", generated)
        self.assertIn("auto-merge", generated)
        self.assertIn("1.1.8.0/24", generated)
        self.assertIn("@list_targets", generated)

    def test_ppe_engine_rejects_active_fe_ifc_and_keeps_linux_fallback(self):
        self._set_ordered_config(first_action="route", engine="ppe")
        self.tunnel_status.write_text("enabled=1 ifc_active=1 ifc_rules=1 ifc_cfg=0x00ffbb1f\n")
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FE IFC is active", result.stderr)
        calls = self.log.read_text()
        self.assertIn("nft -f", calls)
        self.assertIn("ip rule add priority 100 fwmark 256/0xffffffff table 100", calls)
        self.assertNotIn("netlink set", calls)
        self.assertEqual(self.ppe_marks.read_text().strip(), "clear")

    def test_ppe_engine_rejects_unverifiable_fe_ifc_status(self):
        self._set_ordered_config(first_action="route", engine="ppe")
        self.tunnel_status.unlink()
        self.ppe_status.unlink()
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot verify FE IFC is disabled", result.stderr)
        calls = self.log.read_text()
        self.assertIn("nft -f", calls)
        self.assertEqual(self.ppe_marks.read_text().strip(), "clear")

    def test_ppe_engine_rejects_linux_only_action(self):
        self._set_ordered_config(first_action="linux", engine="ppe")
        result = self._run("apply")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("action=linux is unsupported in engine=ppe", result.stderr)

    def test_ppe_flush_command_clears_policy_marks(self):
        self.ppe_marks.write_text("add 100\n")
        result = self._run("ppe-flush")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.ppe_marks.read_text().strip(), "clear")

    def test_ppe_engine_emits_local_and_gateway_antiloop_and_private_bypass(self):
        self._set_ordered_config(first_action="route", engine="ppe")
        result = self._run("apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        generated = self.nft_dump.read_text()
        self.assertIn("fib daddr type { local, broadcast, multicast } return", generated)
        self.assertIn("ip saddr 192.168.99.254 return", generated)
        self.assertIn("set npu_reserved_v4", generated)
        self.assertIn("ip daddr @npu_reserved_v4 return", generated)
        calls = self.log.read_text()
        self.assertIn("nft -c -f", calls)

    def test_reserved_routing_table_and_bad_mark_are_rejected_cleanly(self):
        self._set_ordered_config(first_action="route", engine="ppe")
        self.uci_show.write_text(self.uci_show.read_text().replace(
            "npu_policy.side_router.table='100'",
            "npu_policy.side_router.table='254'",
        ))
        res = self._run("apply")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("reserved routing table", res.stderr)

        self._set_ordered_config(first_action="route", engine="ppe")
        self.uci_show.write_text(self.uci_show.read_text().replace(
            "npu_policy.side_router.mark='0x100'",
            "npu_policy.side_router.mark='0xZZ'",
        ))
        res = self._run("apply")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("invalid mark", res.stderr)

    def test_bare_ipv4_entries_normalize_to_slash32(self):
        self._set_ordered_config(first_action="route", engine="ppe")
        self.uci_show.write_text(self.uci_show.read_text().replace(
            "npu_policy.lan_clients.entry='192.168.99.0/24'\n"
            "npu_policy.lan_clients.entry='192.168.100.0/24'",
            "npu_policy.lan_clients.entry='192.168.99.50' '192.168.99.0/24'",
        ))
        res = self._run("apply")
        self.assertEqual(res.returncode, 0, result.stderr if hasattr(self, "result") else res.stderr)
        generated = self.nft_dump.read_text()
        self.assertIn("192.168.99.50/32", generated)
        self.assertIn("192.168.99.0/24", generated)

    def test_bridge_ingress_uses_bridge_raw_notrack_and_disables_send_redirects(self):
        sys_net = self.root / "sys_net"
        (sys_net / "br-lan" / "bridge").mkdir(parents=True)
        proc_net = self.root / "proc_net"
        (proc_net / "all").mkdir(parents=True)
        (proc_net / "br-lan").mkdir(parents=True)
        (proc_net / "all" / "send_redirects").write_text("1\n")
        (proc_net / "br-lan" / "send_redirects").write_text("1\n")

        self.uci_show.write_text(textwrap.dedent("""
            npu_policy.settings=settings
            npu_policy.settings.enabled='1'
            npu_policy.settings.engine='ppe'
            npu_policy.lan_clients=address_list
            npu_policy.lan_clients.entry='192.168.99.0/24'
            npu_policy.bypass=address_list
            npu_policy.bypass.entry='192.168.0.0/16' '185.200.65.151/32'
            npu_policy.cnip=address_list
            npu_policy.cnip.entry='1.0.1.0/24'
            npu_policy.side_router=policy_route
            npu_policy.side_router.mark='0x100'
            npu_policy.side_router.table='100'
            npu_policy.side_router.gateway='192.168.99.99'
            npu_policy.side_router.device='br-lan'
            npu_policy.bypass1=rule
            npu_policy.bypass1.ingress='br-lan'
            npu_policy.bypass1.dst_list='bypass'
            npu_policy.bypass1.action='direct'
            npu_policy.bypass1.enabled='1'
            npu_policy.proxy=rule
            npu_policy.proxy.ingress='br-lan'
            npu_policy.proxy.src_list='lan_clients'
            npu_policy.proxy.dst_list='cnip'
            npu_policy.proxy.dst_invert='1'
            npu_policy.proxy.action='route'
            npu_policy.proxy.route='side_router'
            npu_policy.proxy.enabled='1'
        """).lstrip())

        env = {
            "NPU_SYS_CLASS_NET": str(sys_net),
            "NPU_PROC_SYS_NET": str(proc_net),
        }
        res = self._run("apply", env)
        self.assertEqual(res.returncode, 0, res.stderr)
        generated = self.nft_dump.read_text()
        self.assertIn("table bridge npu_policy {", generated)
        self.assertNotIn("table inet npu_policy {", generated)
        self.assertIn("type filter hook prerouting priority -300; policy accept;", generated)
        self.assertIn("ip saddr 192.168.99.99 return", generated)
        ret_rule = 'meta ibrname "br-lan" ip saddr != @npu_reserved_v4 ip daddr 192.168.99.0/24 notrack return'
        bypass_rule = 'meta ibrname "br-lan" ip daddr { 192.168.0.0/16, 185.200.65.151/32 } return'
        route_rule = 'meta ibrname "br-lan" ip saddr 192.168.99.0/24 ip daddr != 1.0.1.0/24 notrack meta mark set 0x100 return'
        self.assertIn(ret_rule, generated)
        self.assertIn(bypass_rule, generated)
        self.assertIn(route_rule, generated)
        # Return-path notrack must run before user direct bypass rules (which often match 192.168.0.0/16).
        self.assertLess(generated.index(ret_rule), generated.index(bypass_rule))
        self.assertEqual((proc_net / "all" / "send_redirects").read_text().strip(), "0")
        self.assertEqual((proc_net / "br-lan" / "send_redirects").read_text().strip(), "0")

        res_clear = self._run("clear", env)
        self.assertEqual(res_clear.returncode, 0, res_clear.stderr)
        self.assertEqual((proc_net / "all" / "send_redirects").read_text().strip(), "1")
        self.assertEqual((proc_net / "br-lan" / "send_redirects").read_text().strip(), "1")
        calls = self.log.read_text()
        self.assertIn("nft delete table bridge npu_policy", calls)


if __name__ == "__main__":
    unittest.main()
