import ipaddress
import json
import unittest
from unittest.mock import patch

import network_monitor as monitor


class NetworkMonitorTests(unittest.TestCase):
    def test_default_interface_is_parsed(self):
        with patch.object(monitor, "run_command",
                          return_value="default via 192.168.1.1 dev wlan0 proto dhcp"):
            self.assertEqual(monitor.get_default_interface(), "wlan0")

    def test_missing_default_route_is_rejected(self):
        with patch.object(monitor, "run_command", return_value=""):
            with self.assertRaises(monitor.MonitorError):
                monitor.get_default_interface()

    def test_private_lan_prefix_is_accepted(self):
        response = json.dumps([{"addr_info": [
            {"family": "inet", "scope": "global", "local": "192.168.31.250", "prefixlen": 24}
        ]}])
        with patch.object(monitor, "run_command", return_value=response):
            network, own_ip = monitor.get_interface_network("wlan1")
        self.assertEqual(str(network), "192.168.31.0/24")
        self.assertEqual(str(own_ip), "192.168.31.250")

    def test_large_subnet_is_refused(self):
        response = json.dumps([{"addr_info": [
            {"family": "inet", "scope": "global", "local": "192.168.1.10", "prefixlen": 23}
        ]}])
        with patch.object(monitor, "run_command", return_value=response):
            with self.assertRaises(monitor.MonitorError):
                monitor.get_interface_network("wlan0")

    def test_public_subnet_is_refused(self):
        response = json.dumps([{"addr_info": [
            {"family": "inet", "scope": "global", "local": "8.8.8.10", "prefixlen": 24}
        ]}])
        with patch.object(monitor, "run_command", return_value=response):
            with self.assertRaises(monitor.MonitorError):
                monitor.get_interface_network("eth0")

    def test_neighbour_parser_filters_outside_network_and_bad_states(self):
        sample = "\n".join([
            "192.168.31.12 dev wlan1 lladdr aa:bb:cc:dd:ee:01 REACHABLE",
            "192.168.31.13 dev wlan1 lladdr aa:bb:cc:dd:ee:02 FAILED",
            "192.168.40.4 dev wlan1 lladdr aa:bb:cc:dd:ee:03 STALE",
            "192.168.31.14 dev wlan1 INCOMPLETE"])
        with patch.object(monitor, "run_command", return_value=sample):
            found = monitor.read_neighbours("wlan1", ipaddress.ip_network("192.168.31.0/24"),
                ipaddress.ip_address("192.168.31.250"), {"192.168.31.12"})
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["mac"], "aa:bb:cc:dd:ee:01")
        self.assertTrue(found[0]["responded_to_ping"])

    def test_neighbour_parser_excludes_the_pi_itself(self):
        sample = "192.168.31.250 dev wlan1 lladdr aa:bb:cc:dd:ee:ff REACHABLE"
        with patch.object(monitor, "run_command", return_value=sample):
            found = monitor.read_neighbours("wlan1", ipaddress.ip_network("192.168.31.0/24"),
                ipaddress.ip_address("192.168.31.250"), set())
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
