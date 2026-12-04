"""Docker-free checks for the relay acceptance helpers.

  python3 -m unittest discover -s controlplane/test/relay -p 'test_*.py' -v
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import acceptance  # noqa: E402

VISITOR = """# frpc relay visitor written by the aifree app.
serverAddr = "frps"
serverPort = 7003
transport.tls.serverName = "frps"

[[visitors]]
name = "ccproxy-exit-relay-20443-relay"
type = "stcp"
serverName = "ccproxy-exit-relay-20443"
secretKey = "own-secret-value"
bindAddr = "127.0.0.1"
bindPort = 20443
"""

FORWARD = """Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
    pkts      bytes target     prot opt in     out     source               destination
      14     2210 EXIT_CP    tcp  --  *      *       172.30.0.0/16        172.29.0.3           tcp dpt:8443
     812   401233 EXIT_RELAY 6    --  *      *       172.30.0.0/16        172.29.0.4           tcp dpt:7003
       3      180 EXIT_RELAY 6    --  *      *       172.30.0.0/16        172.29.0.4           tcp dpt:7003
       0        0 INBOUND_NEW all  --  eth0   eth1    0.0.0.0/0            0.0.0.0/0            ctstate NEW
"""

ADDR = """1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
52: eth0    inet 172.29.0.6/16 brd 172.29.255.255 scope global eth0\\       valid_lft forever preferred_lft forever
54: eth1@if55    inet 172.30.0.2/16 brd 172.30.255.255 scope global eth1\\       valid_lft forever preferred_lft forever
"""

SS = """ESTAB 0 0 172.29.0.4:7003 172.29.0.6:41822
ESTAB 0 0 [::ffff:172.29.0.4]:7003 [::ffff:172.29.0.6]:41830
ESTAB 0 0 127.0.0.1:39000 127.0.0.1:7003
ESTAB 0 0 172.28.0.4:7003 172.28.0.7:50110
TIME-WAIT 0 0 172.29.0.4:7003 172.29.0.9:41000
"""


class HelperTest(unittest.TestCase):
    def test_override_toml_changes_only_named_keys(self):
        out = acceptance.override_toml(VISITOR, {"serverName": '"other-proxy"', "secretKey": '"x"', "bindPort": "21444"})
        self.assertIn('serverName = "other-proxy"', out)
        self.assertIn('transport.tls.serverName = "frps"', out)  # a dotted key is a different key
        self.assertIn('secretKey = "x"', out)
        self.assertIn("bindPort = 21444", out)
        self.assertIn('serverAddr = "frps"', out)
        self.assertNotIn("own-secret-value", out)
        self.assertEqual(out.count("\n"), VISITOR.count("\n"))

    def test_forward_counters_sum_per_chain(self):
        self.assertEqual(
            acceptance.forward_counters(FORWARD),
            {"EXIT_CP": (14, 2210), "EXIT_RELAY": (815, 401413), "INBOUND_NEW": (0, 0)},
        )
        self.assertEqual(acceptance.forward_counters(""), {c: (0, 0) for c in acceptance.NAT_CHAINS})

    def test_interface_for(self):
        self.assertEqual(acceptance.interface_for(ADDR, "172.29.0.6"), "eth0")
        self.assertEqual(acceptance.interface_for(ADDR, "172.30.0.2"), "eth1")
        with self.assertRaises(ValueError):
            acceptance.interface_for(ADDR, "172.29.0.60")

    def test_established_peers(self):
        self.assertEqual(acceptance.established_peers(SS, 7003), {"172.29.0.6", "172.28.0.7"})

    def test_destination_saw_exact_path(self):
        log = "\n".join([
            json.dumps({"src": "172.29.0.6", "path": "/ip?tag=relay-1"}),
            "not json",
            json.dumps({"src": "172.29.0.6", "path": "/ip?tag=relay-12"}),
            json.dumps({"src": "172.29.0.6", "path": "/large?tag=relay-payload"}),
        ])
        self.assertEqual(acceptance.destination_saw(log, "/ip?tag=relay-1"), ["172.29.0.6"])
        self.assertEqual(acceptance.destination_saw(log, "/ip?tag=relay-2"), [])

    def test_sanitize_removes_credentials_and_container_prefix(self):
        evidence = {"roles": {"relay": "172.29.0.4"}, "note": "ccrelay-1a2b3c4d-relay token=0123456789abcdef"}
        text = acceptance.sanitize(evidence, ["0123456789abcdef", "short"], "ccrelay-1a2b3c4d")
        self.assertNotIn("0123456789abcdef", text)
        self.assertNotIn("ccrelay-1a2b3c4d", text)
        self.assertIn('"relay"', text)
        self.assertIn("172.29.0.4", text)
        json.loads(text)


if __name__ == "__main__":
    unittest.main()
