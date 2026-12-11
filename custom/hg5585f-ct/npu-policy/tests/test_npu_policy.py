#!/usr/bin/env python3
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import npu_policy


class PolicyCompileTest(unittest.TestCase):
    def setUp(self):
        self.policy = npu_policy.parse_policy({
            "enabled": True,
            "ingress": "br-lan",
            "source": "192.168.99.0/24",
            "destination": "192.168.199.0/24",
            "protocol": "udp",
            "dst_port_min": 20000,
            "dst_port_max": 30000,
            "mark": 0x100,
            "egress": "lan4",
            "next_hop": "192.168.99.254",
            "dec_ttl": True,
        })

    def test_ifc_prefix_uses_host_order_key_and_mask(self):
        rule = npu_policy.compile_ifc_prefix(self.policy)
        self.assertEqual(rule.page, 2)
        self.assertEqual(rule.key, 0xC0A8C700)
        self.assertEqual(rule.mask, 0xFFFFFF00)
        self.assertEqual(rule.page8_key, 0x42)
        self.assertEqual(rule.page8_mask, 0xC2)

    def test_nft_fallback_is_stateless_and_marks_only_selected_flow(self):
        text = npu_policy.compile_nft_fallback(self.policy)
        self.assertIn('iifname "br-lan"', text)
        self.assertIn("ip saddr 192.168.99.0/24", text)
        self.assertIn("ip daddr 192.168.199.0/24", text)
        self.assertIn("udp dport 20000-30000", text)
        self.assertIn("meta mark set 0x100", text)
        self.assertIn("notrack", text)
        self.assertNotIn("ct state", text)

    def test_rejects_mark_zero(self):
        raw = {
            "enabled": True,
            "ingress": "br-lan",
            "source": "192.168.99.0/24",
            "destination": "192.168.199.0/24",
            "mark": 0,
            "egress": "lan4",
            "next_hop": "192.168.99.254",
        }
        with self.assertRaises(ValueError):
            npu_policy.parse_policy(raw)

    def test_rejects_ipv6(self):
        raw = {
            "enabled": True,
            "ingress": "br-lan",
            "source": "fd00::/64",
            "destination": "fd01::/64",
            "mark": 0x100,
            "egress": "lan4",
            "next_hop": "fd00::1",
        }
        with self.assertRaises(ValueError):
            npu_policy.parse_policy(raw)

    def test_adjacent_prefix_does_not_compile_as_match(self):
        ifc = npu_policy.compile_ifc_prefix(self.policy)
        self.assertFalse(ifc.matches(0xC0A8C801))
        self.assertTrue(ifc.matches(0xC0A8C7FF))


if __name__ == "__main__":
    unittest.main()
