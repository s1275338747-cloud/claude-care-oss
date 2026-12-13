"""GPT-BATCH-002: platform parsers and read-only probes."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import net_platform as net

ROUTE_GET = """   route to: 1.1.1.1
destination: 1.1.1.1
    gateway: 10.8.0.1
  interface: utun4
      flags: <UP,GATEWAY,HOST,DONE,STATIC>
"""

ROUTE_REJECT = """   route to: 1.1.1.1
destination: 1.1.1.1
       mask: 255.255.255.255
  interface: lo0
      flags: <UP,REJECT>
"""

IFCONFIG = """utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420 index 23
\tinet 10.8.0.6 --> 10.8.0.6 netmask 0xffffffff
\tinet6 fe80::1%utun4 prefixlen 64 scopeid 0x17
\tgeneration id: 412
"""

IFCONFIG_EN0 = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500 index 5
\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255
"""

SCUTIL_STATIC = """<dictionary> {
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  ProxyAutoConfigEnable : 0
  SOCKSEnable : 0
}
"""

SCUTIL_PAC = """<dictionary> {
  ProxyAutoConfigEnable : 1
  ProxyAutoConfigURLString : http://wpad/wpad.dat
  HTTPEnable : 1
  HTTPPort : 8080
  HTTPProxy : proxy.corp
}
"""


class RouteParserTests(unittest.TestCase):

    def test_interface_and_gateway_are_read(self):
        route = net.parse_route_get(ROUTE_GET)
        self.assertEqual(route.interface, "utun4")
        self.assertEqual(route.gateway, "10.8.0.1")
        self.assertFalse(route.rejected)

    def test_reject_route_is_flagged_not_treated_as_an_interface(self):
        route = net.parse_route_get(ROUTE_REJECT)
        self.assertTrue(route.rejected)

    def test_unparsable_output_returns_none(self):
        self.assertIsNone(net.parse_route_get("route: bad argument"))


class IfconfigParserTests(unittest.TestCase):

    def test_tunnel_flags_index_and_addresses(self):
        interface = net.parse_ifconfig("utun4", IFCONFIG)
        self.assertEqual(interface.index, 23)
        self.assertTrue(interface.point_to_point)
        self.assertTrue(interface.up)
        self.assertEqual(interface.kind, "tunnel")
        self.assertEqual(interface.ipv4, ("10.8.0.6",))
        self.assertEqual(interface.ipv6, ("fe80::1",))

    def test_ethernet_is_not_classified_as_tunnel(self):
        interface = net.parse_ifconfig("en0", IFCONFIG_EN0)
        self.assertEqual(interface.kind, "other")
        self.assertFalse(interface.point_to_point)

    def test_missing_header_returns_none(self):
        self.assertIsNone(net.parse_ifconfig("utun9", ""))


class SystemProxyParserTests(unittest.TestCase):

    def test_static_proxy_is_read_per_scheme(self):
        proxy = net.parse_scutil_proxy(SCUTIL_STATIC)
        self.assertTrue(proxy.static_enabled)
        self.assertEqual(proxy.http["host"], "127.0.0.1")
        self.assertEqual(proxy.http["port"], 7890)
        self.assertFalse(proxy.socks["enabled"])
        self.assertFalse(proxy.pac_enabled)

    def test_pac_is_kept_separate_from_static(self):
        proxy = net.parse_scutil_proxy(SCUTIL_PAC)
        self.assertTrue(proxy.pac_enabled)
        self.assertEqual(proxy.pac["url"], "http://wpad/wpad.dat")
        self.assertTrue(proxy.static_enabled, "静态与 PAC 可能同时存在，不能互相覆盖")

    def test_wildcard_host_is_not_a_usable_proxy(self):
        proxy = net.parse_scutil_proxy("<dictionary> {\n HTTPEnable : 1\n HTTPProxy : 0.0.0.0\n HTTPPort : 8080\n}")
        self.assertEqual(proxy.http["host"], "")


class WindowsParserTests(unittest.TestCase):

    ROUTE = """===========================================================================
IPv4 Route Table
===========================================================================
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     25
        1.1.1.1  255.255.255.255         On-link        10.8.0.6     5
"""

    def test_route_rows_pair_destination_and_interface(self):
        rows = net.parse_windows_route_print(self.ROUTE)
        self.assertIn(("1.1.1.1", "10.8.0.6"), rows)

    def test_winhttp_direct_access_is_not_a_proxy(self):
        proxy = net.parse_windows_system_proxy("Direct access (no proxy server).")
        self.assertFalse(proxy.static_enabled)

    def test_winhttp_static_proxy_is_read(self):
        proxy = net.parse_windows_system_proxy("Proxy Server(s) : 127.0.0.1:7890")
        self.assertTrue(proxy.http["enabled"])
        self.assertEqual(proxy.http["port"], 7890)


class PlatformSelectionTests(unittest.TestCase):

    def test_known_platforms_are_selected(self):
        self.assertEqual(net.current_platform("Darwin").name, "macos")
        self.assertEqual(net.current_platform("Windows").name, "windows")

    def test_unknown_platform_is_unsupported_not_guessed(self):
        platform = net.current_platform("FreeBSD")
        self.assertEqual(platform.status, "UNSUPPORTED")
        payload = platform.report()
        self.assertIn("reason", payload)

    def test_route_probe_targets_must_be_public_ipv4(self):
        self.assertEqual(net.valid_targets(["1.1.1.1", "9.9.9.9"]), ("1.1.1.1", "9.9.9.9"))
        for bad in (["127.0.0.1", "10.0.0.1"], ["example.com", "1.1.1.1"], ["2606:4700::1", "1.1.1.1"]):
            with self.subTest(bad=bad):
                with self.assertRaises(net.PlatformError):
                    net.valid_targets(bad)


class DarwinReadOnlyTests(unittest.TestCase):
    """真实读取，但只读：不启动任何进程、不改任何设置。"""

    def test_interfaces_and_default_route_are_readable(self):
        platform = net.current_platform()
        if platform.name != "macos":
            self.skipTest("仅 macOS")
        interfaces = platform.interfaces()
        self.assertTrue(interfaces, "至少应能读出本机接口")
        route = platform.default_route()
        self.assertIsNotNone(route)
        self.assertTrue(route.interface)

    def test_system_proxy_read_never_writes(self):
        platform = net.current_platform()
        if platform.name != "macos":
            self.skipTest("仅 macOS")
        proxy = platform.system_proxy()
        self.assertEqual(proxy.source, "scutil")
        self.assertIsInstance(proxy.static_enabled, bool)


if __name__ == "__main__":
    unittest.main()
