#!/usr/bin/env python3
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
import zlib


def main():
    package = Path(__file__).resolve().parents[1]
    abi = Path(os.environ['AUDIT_ABI_DIR']) if 'AUDIT_ABI_DIR' in os.environ else (
        package.parent / 'npu-fw/audit')
    with tempfile.TemporaryDirectory(prefix='audit-cli-') as directory:
        root = Path(directory)
        aux = root / 'airoha_npu_aux'
        aux.mkdir()
        (root / 'ppe').mkdir()
        binary = root / 'cli'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
                        f'-DDEBUGFS_ROOT="{root}"', f'-DAUDIT_LOCK="{root}/lock"',
                        f'-DTAP_RING_PATH="{root}/tap.ring"',
                        f'-I{abi}', f'-I{package / "src"}',
                        str(package / 'src/airoha-npu-audit.c'), str(package / 'src/oaf.c'),
                        str(package / 'src/tap.c'), str(package / 'src/tap_l7.c'),
                        '-o', str(binary)], check=True)

        def run(*args, success=True):
            result = subprocess.run([str(binary), *args], capture_output=True, text=True)
            assert (result.returncode == 0) == success, (args, result)
            return result.stdout

        assert json.loads(run('status', '--json')) == {'available': False, 'running': False}
        memory = bytearray(0x100000)
        struct.pack_into('<16I', memory, 0, 0x4e505541, 4, 0, 8, 20, 30, 128, 5000,
                         2, 2, 10, 20, 30, 40, 0, 0)
        struct.pack_into('<16I', memory, 0x100, 2, 0, 512, 0, 1, 0, 128, 0, 1, 64, 0, 1, 0, 128, 0, 0)
        struct.pack_into('<12I', memory, 0x200, 0xc0a80578, 22, 22, 22, 1, 10, 0, 1, 0, 0, 0, 0)
        struct.pack_into('<10I6I', memory, 0x1000, 1, 10, 1, 17, 0xc0a80578, 22, 20, 0xc0a806e7, 8443, 22, *([0] * 6))
        special = b'quote" slash\\ control\x01\n\t\x7f\xff'
        event = [1, 10, 0, 123, 27, 4, 17, 6, 1200, 4, 1, 1,
                 0xc0a80578, 0, 0, 0, 0xc0a806e7, 0, 0, 0, 45000, 8443, 0, len(special), special]
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', memory, 0x4000, *event)
        event[0], event[9], event[12:16], event[16:20] = 2, 6, [0x20010db8, 0, 0, 1], [0x20010db8, 0, 0, 2]
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', memory, 0x40a0, *event)
        struct.pack_into('<16I', memory, 0x4f000, 2, 10, 20, 0, 0, 0, 2, 1, 10, 0, *([0] * 6))
        struct.pack_into('<8I80s', memory, 0x54000, 1, 10, 0, 3, 0xc0a80578, 1, 0xc0a806e7, 8443, special)
        memory[0x58000] = 70
        struct.pack_into('<H', memory, 0x58040, 1)
        (aux / 'shm').write_bytes(memory)
        (root / 'ppe/audit_dpi_mode').write_text('1\n')
        (aux / 'status').write_text(''.join(
            f'core={core} enabled=1 state=0x00000002 cmd=0x00000000 '
            'fault_mcause=0x00000000 fault_mepc=0x00000000 fault_mtval=0x00000000\n'
            for core in (4, 5, 6)))
        data = json.loads(run('snapshot', '--json'))
        assert data['running'] and data['available']
        assert data['engine_mode'] == 'dual-core-4-5'
        assert 'prebind' in data and 'sqm' in data and 'tap' in data and 'sw' not in data
        assert data['tap']['active'] is False
        # Exercise sqm-apply without clobbering the leading 16-byte meter_lock
        with (aux / 'shm').open('r+b') as file:
            file.seek(0xc6000)
            file.write(struct.pack('<4I', 1, 2, 3, 4))
        run('sqm-apply', '--enabled', '1', '--ul-kbps', '80000', '--dl-kbps', '400000',
            '--policy-qos-mode', '1', '--wed-ch8-kbps', '60000')
        sqm_shm = (aux / 'shm').read_bytes()
        assert struct.unpack_from('<4I', sqm_shm, 0xc6000) == (1, 2, 3, 4)
        sqm_body = struct.unpack_from('<7I', sqm_shm, 0xc6010)
        assert sqm_body[0] == 2 and sqm_body[1] == 1 and sqm_body[2] == 80000 and sqm_body[3] == 400000
        sqm_json = json.loads(run('status', '--json'))['sqm']
        assert sqm_json['enabled'] == 1 and sqm_json['policy_qos_mode'] == 1 and sqm_json['wed_ch8_kbps'] == 60000 and sqm_json['ifc_auto'] == 0
        # ifc_auto and auto_demote are mutually exclusive
        run('sqm-apply', '--enabled', '1', '--ifc-auto', '1', '--auto-demote', '1', success=False)
        run('sqm-apply', '--enabled', '1', '--ul-kbps', '80000', '--dl-kbps', '400000', '--ifc-auto', '1')
        assert json.loads(run('status', '--json'))['sqm']['ifc_auto'] == 1
        assert data['events'][0]['seq'] == 2 and data['events'][1]['seq'] == 1
        assert data['events'][0]['src_ip'] == '2001:db8::1'
        assert data['events'][1]['src_ip'] == '192.168.5.120'
        assert data['events'][0]['host'] == special.decode('latin1')
        assert data['events'][0]['dpi_cleared'] is True
        assert data['events'][0]['sni_decrypted'] is True
        assert data['rule_hits'][0]['host'] == special.decode('latin1')
        assert data['clients'][0]['risk_score'] == 70
        assert data['clients'][0]['port_scan_hits'] == 1
        assert data['alerts'][0]['type'] == 'PORT_SCAN'
        assert len(json.loads(run('snapshot', '--limit', '1'))['events']) == 1
        assert not json.loads(run('snapshot', '--limit', '0'))['events']
        # Redundant SAMPLE events on a flow that already has a plaintext L7
        # identity (forward or reverse) must be suppressed, while standalone
        # SAMPLE events for signature/port-only flows remain visible.
        sample_mem = bytearray(memory)
        struct.pack_into('<I', sample_mem, 0x100, 6)
        # seq 3: TLS_SNI (192.168.5.10:51000 -> 1.1.1.1:443)
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', sample_mem, 0x4000 + 2 * 160,
                         3, 100, 2, 0xfffe, 27, 0xfe, 6, 1, 512, 4, 1, 0,
                         0xc0a8050a, 0, 0, 0, 0x01010101, 0, 0, 0, 51000, 443, 0x2b68, 11, b'example.com')
        # seq 4: forward SAMPLE on same 5-tuple -> suppress
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', sample_mem, 0x4000 + 3 * 160,
                         4, 101, 0, 10, 27, 4, 6, 5, 146, 4, 0, 0,
                         0xc0a8050a, 0, 0, 0, 0x01010101, 0, 0, 0, 51000, 443, 0, 0, b'')
        # seq 5: reverse SAMPLE on same 5-tuple -> suppress
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', sample_mem, 0x4000 + 4 * 160,
                         5, 102, 0, 10, 27, 4, 6, 5, 146, 4, 0, 0,
                         0x01010101, 0, 0, 0, 0xc0a8050a, 0, 0, 0, 443, 51000, 0, 0, b'')
        # seq 6: standalone SAMPLE on a different flow -> keep
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', sample_mem, 0x4000 + 5 * 160,
                         6, 103, 0, 11, 27, 4, 6, 5, 120, 4, 0, 0,
                         0xc0a8050a, 0, 0, 0, 0x08080808, 0, 0, 0, 52000, 22, 0, 0, b'')
        (aux / 'shm').write_bytes(sample_mem)
        dedup_events = json.loads(run('snapshot', '--json', '--limit', '2'))['events']
        assert [ev['seq'] for ev in dedup_events] == [6, 3], dedup_events
        # Loopback/unspecified/link-local/multicast sources (e.g. ::1 local DNS) must be excluded.
        lb_mem = bytearray(memory)
        struct.pack_into('<I', lb_mem, 0x100, 6)
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', lb_mem, 0x4000 + 2 * 160,
                         3, 104, 2, 0xfffe, 27, 0xfe, 17, 3, 91, 6, 1, 0,
                         0, 0, 0, 1, 0, 0, 0, 1, 43626, 53, 0, 11, b'cn.bing.com')
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', lb_mem, 0x4000 + 3 * 160,
                         4, 105, 2, 0xfffe, 27, 0xfe, 17, 3, 80, 4, 1, 0,
                         0x7f000001, 0, 0, 0, 0x7f000001, 0, 0, 0, 43627, 53, 0, 11, b'cn.bing.com')
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', lb_mem, 0x4000 + 4 * 160,
                         5, 106, 2, 0xfffe, 27, 0xfe, 17, 3, 91, 6, 1, 0,
                         0xfe800000, 0, 0, 1, 0xff020000, 0, 0, 1, 5353, 5353, 0, 0, b'')
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', lb_mem, 0x4000 + 5 * 160,
                         6, 107, 2, 0xfffe, 27, 0xfe, 17, 3, 91, 6, 1, 0,
                         0x20010db8, 0, 0, 2, 0x26064700, 0, 0, 1, 53000, 53, 0, 11, b'ok.example.')
        (aux / 'shm').write_bytes(lb_mem)
        lb_events = json.loads(run('snapshot', '--json', '--limit', '10'))['events']
        assert [ev['seq'] for ev in lb_events] == [6, 2, 1], lb_events
        (aux / 'shm').write_bytes(memory)
        with (aux / 'shm').open('r+b') as file:
            file.seek(0x43400)
            file.write(struct.pack('<8I', 1200, 0, 5800, 0, 6000, 0, 1000, 0))
            file.seek(0x44000)
            file.write(struct.pack('<IIHHI', 1000, 5000, 443, 6, 0))
            file.write(struct.pack('<IIHHI', 200, 800, 443, 17, 0))
        plain = json.loads(run('snapshot', '--json', '--limit', '0'))
        assert plain['clients'][0]['tx_bytes'] == 1200
        assert plain['clients'][0]['rx_bytes'] == 5800
        assert plain['clients'][0]['acct_src'] == 'conntrack'
        assert plain['clients'][0]['ct_tx_bytes'] == 1200
        assert plain['clients'][0]['ct_rx_bytes'] == 5800
        assert plain['client_mib'] == {'active': False, 'count': 0}
        # Verify FE IFC count-only MIB overrides conntrack bytes and exposes standalone armed hosts.
        (root / 'ppe/client_mib').write_text(
            '# active=1 isolated=0 rule_end=0 row_base=82 p8_mask=0x42 mib_base=0 max_clients=12 count=2\n'
            '0 192.168.5.120 90000000 70000 40000000 32000 82 83 0 1 0:0:0:0 0:0:0:0\n'
            '1 192.168.99.181 5000000 4000 42000000 31000 84 85 2 3 0:0:0:0 0:0:0:0\n'
        )
        hw = json.loads(run('snapshot', '--json', '--limit', '0'))
        assert hw['client_mib'] == {'active': True, 'count': 2}
        assert hw['clients'][0]['acct_src'] == 'fe_ifc'
        assert hw['clients'][0]['tx_bytes'] == 90000000 and hw['clients'][0]['rx_bytes'] == 40000000
        assert hw['clients'][0]['tx_pkts'] == 70000 and hw['clients'][0]['rx_pkts'] == 32000
        assert hw['clients'][0]['ct_tx_bytes'] == 1200 and hw['clients'][0]['ct_rx_bytes'] == 5800
        assert hw['clients'][1]['ip'] == '192.168.99.181' and hw['clients'][1]['acct_src'] == 'fe_ifc'
        assert hw['clients'][1]['rx_bytes'] == 42000000
        (root / 'ppe/client_mib').unlink()
        assert plain['clients'][0]['tcp_bytes'] == 6000
        assert plain['clients'][0]['udp_bytes'] == 1000
        assert plain['clients'][0]['ports'] == [{'proto': 'TCP', 'port': 443}, {'proto': 'UDP', 'port': 443}]
        assert plain['clients'][0]['port_stats'] == [
            {'proto': 'TCP', 'port': 443, 'tx_bytes': 1000, 'rx_bytes': 5000},
            {'proto': 'UDP', 'port': 443, 'tx_bytes': 200, 'rx_bytes': 800},
        ]
        assert 'categories' in plain and 'aux' in plain
        assert 'aux' in json.loads(run('status', '--json'))
        assert 'RUNNING' in run('status')
        rules = root / 'rules'
        rules.write_text('# watchlist\nsuffix high *.AuDiT.Test\nexact 1 login.audit.test\n'
                         'ip med 192.168.6.231/24\nport 3 8443\nip low 0.0.0.0/0\n')
        run('rules-load', str(rules))
        updated = (aux / 'shm').read_bytes()
        assert struct.unpack_from('<II', updated, 0x4f010) == (2, 5)
        assert struct.unpack_from('<8I88s', updated, 0x50000)[:4] == (1, 1, 3, 0)
        assert updated[0x50020:0x5002a] == b'audit.test'
        assert struct.unpack_from('<II', updated, 0x50000 + 240 + 16) == (0xc0a80600, 0xffffff00)
        assert struct.unpack_from('<I', updated, 0x50000 + 360 + 12)[0] == 8443
        assert struct.unpack_from('<II', updated, 0x50000 + 480 + 16) == (0, 0)
        assert updated[0x50258:0x51e00] == bytes(0x51e00 - 0x50258)
        for invalid in ('port high 0', 'ip low 1.2.3.4/33', 'suffix high .', 'exact med ' + 'a' * 88,
                        'port 4 443', 'suffix high a extra', '\n'.join(['port low 80'] * 65)):
            rules.write_text(invalid)
            run('rules-load', str(rules), success=False)
            assert (aux / 'shm').read_bytes() == updated
        with (aux / 'shm').open('r+b') as file:
            file.seek(0x4f010)
            file.write(struct.pack('<I', 3))
        rules.write_text('')
        run('rules-load', str(rules))
        cleared = (aux / 'shm').read_bytes()
        assert struct.unpack_from('<II', cleared, 0x4f010) == (4, 0)
        assert cleared[0x50000:0x51e00] == bytes(7680)
        test_oaf(root, aux / 'shm', run)
        for args in [('snapshot', '--limit', '513'), ('start', '--dpi-mode', '3'),
                     ('start', '--port-scan', '256'), ('stop', '--json')]:
            run(*args, success=False)
        print('PASS: absent interface, JSON escaping/IPv6/rings/risk, rule encoding/generations/validation, options')


def test_oaf(root, shm, run):
    cfg, overlay, db, invalid = (root / path for path in ('custom.cfg', 'overlay.cfg', 'oaf.db', 'bad.db'))
    cfg.write_bytes(('#class 游戏 @game\r\n'
                     '7 示例:[tcp;;;a.test;;][tcp;;100-200;;;00:33|0f:ff][] @tag\r\n'
                     '7 示例:[tcp;;;a.test;;][udp;;200;;;10:ff][tcp;;;;/path;]\r\n').encode())
    result = json.loads(run('compile-db', str(cfg), str(db)))
    assert (result['cats'], result['apps'], result['rules'], result['skipped_rules']) == (1, 1, 3, 2)
    image = db.read_bytes()
    assert image[:4] == b'OAFD' and result['bytes'] == len(image)
    assert result['crc32'] == zlib.crc32(image[64:])
    overlay.write_text('#class 游戏\n7 示例:[tcp;;;a.test;;][tcp;;;*.b.test;;]\n'
                       '#class 其他\n8 新应用:[udp;100;200-201;;;]\n')
    loaded = json.loads(run('oaf-load', '--db', str(db), '--cfg', str(overlay)))
    assert (loaded['cats'], loaded['apps'], loaded['rules'], loaded['gen']) == (2, 2, 5, 2)
    assert loaded['has_db'] and loaded['has_cfg']
    with shm.open('r+b') as file:
        file.seek(0xC0000)
        file.write(struct.pack('<IHHIHH', 1, 0, 0, 1, 1, 1))
        file.seek(0xC2000)
        file.write(struct.pack('<4I', 1, 1, 2, 2))
        file.write(struct.pack('<I', 1))
        file.seek(0xC2090)
        file.write(struct.pack('<I', 1200))
        file.seek(0xC2390)
        file.write(struct.pack('<HHIII', 0, 0, 1, 1200, 0))
        file.seek(0xC2790)
        file.write(struct.pack('<IHHIIIHHII', 0xc0a80578, 0, 0, 1, 1200, 0xc0a80578, 65535, 65535, 1, 30))
    data = json.loads(run('snapshot'))
    assert data['events'][0]['app_id'] == 0
    assert data['events'][1]['app_name'] == '示例' and data['events'][1]['cat_name'] == '游戏'
    assert data['categories'][0]['bytes'] == 1200 and data['top_apps'][0]['name'] == '示例'
    assert data['sankey_edges'][0]['app_id'] == 7 and data['sankey_edges'][1]['app_idx'] == 65535
    original = shm.read_bytes()
    bad_bounds = bytearray(image)
    struct.pack_into('<I', bad_bounds, 48, 0xffffffff)
    bad_index = bytearray(image)
    struct.pack_into('<H', bad_index, 64 + 40 + 48, 1024)
    struct.pack_into('<I', bad_index, 12, zlib.crc32(bad_index[64:]))
    for bad in (image[:24], image[:-1] + bytes([image[-1] ^ 1]), bad_bounds, bad_index):
        invalid.write_bytes(bad)
        run('oaf-load', '--db', str(invalid), '--cfg', str(overlay), success=False)
        assert shm.read_bytes() == original
    cfg.write_text('broken config\n')
    run('compile-db', str(cfg), str(db), success=False)
    assert db.read_bytes() == image
    assert json.loads(run('oaf-clear'))['gen'] == 4
    stale = json.loads(run('snapshot'))
    assert not stale['oaf']['loaded'] and not stale['sankey_edges'] and stale['events'][1]['app_id'] == 0
    cfg.write_text('')
    empty = json.loads(run('oaf-load', '--db', str(root / 'missing.db'), '--cfg', str(cfg)))
    assert empty == dict(ok=True, has_db=False, has_cfg=False, cats=0, apps=0, rules=0, bytes=64, gen=6)
    print('PASS: OAF CRLF, continuation, overlay/dedup, CRC/bounds, UTF-8, stale generations and empty imports')


class CliIntegrationTest(unittest.TestCase):
    def test_cli(self):
        main()


class ServiceScriptTest(unittest.TestCase):
    def test_service_manages_sqm_with_userspace_tap(self):
        package = Path(__file__).resolve().parents[1]
        init = (package / 'files/airoha-npu-audit.init').read_text()
        self.assertIn('"$CLI" tap --ring "$TAP_RING"', init)
        self.assertIn('start_tap', init)
        self.assertIn('stop_tap', init)
        self.assertIn('apply_sqm', init)
        self.assertIn('reset_sqm', init)
        self.assertIn('sqm-apply', init)
        self.assertIn('/sys/kernel/debug/ppe/sqm_qos', init)
        self.assertIn('wan_chan_shared=1', init)
        self.assertIn('echo "chan ${wan_bank} ${wan_chan} 0 ${sqm_bucket} sp2wrr6"', init)
        start = init[init.index('start() {'):init.index('stop() {')]
        self.assertLess(start.index('"$CLI" start'), start.index('start_tap'))
        self.assertLess(start.index('start_tap'), start.index('apply_sqm'))
        stop = init[init.index('stop() {'):init.index('reload() {')]
        self.assertLess(stop.index('stop_tap'), stop.index('"$CLI" stop'))
        self.assertLess(stop.index('reset_sqm'), stop.index('"$CLI" stop'))

        # The CLI keeps kernel pre-bind disarmed (capacity=0) and runs userspace tap parsing.
        cli = (package / 'src/airoha-npu-audit.c').read_text()
        self.assertIn('run_tap', cli)
        self.assertIn('TAP_RING_PATH', cli)
        self.assertIn('NPU_AUDIT_OFF_PREBIND_RING', cli)
        self.assertIn('NPU_AUDIT_OFF_SQM_CFG', cli)
        self.assertIn('NPU_AUDIT_OFF_SQM_STATS', cli)


if __name__ == '__main__':
    main()
