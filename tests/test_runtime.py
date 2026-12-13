"""Runtime discovery and CLI integration, with no live system changes."""

import contextlib
import io
import json
import os
from pathlib import Path
import platform
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "core"))
import runtime
import runner


class RuntimeTests(unittest.TestCase):
    def test_minimum_python(self):
        with self.assertRaisesRegex(ValueError, "3.9"):
            runtime.require_python((3, 8, 9))
        runtime.require_python((3, 9))

    def test_discovery_priority_and_unicode(self):
        with tempfile.TemporaryDirectory(prefix="测试 space ") as temp:
            root = Path(temp)
            app = root / "bin" / "sing-box.exe"
            system_path = root / "系统 工具" / app.name
            fixed = root / "本地" / "Microsoft/WinGet/Links" / app.name
            env = {"PATH": str(system_path.parent), "LOCALAPPDATA": str(root / "本地")}
            for p in (fixed, system_path, app):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"fixture")
                p.chmod(0o755)
                self.assertEqual(runtime.find_sing_box(root, "Windows", env), p.resolve())

    def test_darwin_priority(self):
        root = Path.cwd()
        self.assertEqual(list(runtime.candidates(root, "Darwin", {"PATH":str(root / "system path")})),
                         [root / "bin/sing-box", root / "system path/sing-box",
                          Path("/opt/homebrew/bin/sing-box"), Path("/usr/local/bin/sing-box")])

    def test_missing_dependency_install_command(self):
        with patch.object(runtime, "candidates", return_value=[]):
            for host, hint in (("Darwin", "brew install sing-box"), ("Windows", "winget install SagerNet.sing-box")):
                with self.assertRaisesRegex(ValueError, hint):
                    runtime.find_sing_box(system=host)

    def test_native_windows_arch(self):
        with patch.object(platform, "system", return_value="Windows"), \
             patch.object(platform, "machine", return_value="AMD64"), \
             patch.dict(os.environ, {"PROCESSOR_ARCHITEW6432":"ARM64"}):
            env = runtime.describe()
            self.assertEqual(env["architecture"], "arm64")
            self.assertEqual(env["interpreter_architecture"], "x64")

    def test_syntax_check_other_process_can_open_path(self):
        def read_back(args, **kw):
            self.assertEqual(args[1:3], ["check", "-c"])
            self.assertEqual(json.loads(Path(args[3]).read_text()), {"test": 1})
            return runner.subprocess.CompletedProcess(args, 0)
        with tempfile.TemporaryDirectory(prefix="含 空格") as d, \
             patch.object(runner.subprocess, "run", side_effect=read_back):
            runner.syntax_check("sing-box", {"test":1}, d)
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_cli_routes_optimize_without_node_or_binary(self):
        import optimizer
        with patch.object(sys, "argv", ["runner.py", "optimize", "--dry-run"]), \
             patch.object(platform, "system", return_value="Windows"), \
             patch.object(optimizer, "optimize", return_value=0) as opt:
            self.assertEqual(runner.main(), 0)
            opt.assert_called_once_with(dry_run=True)

    def test_cli_help_exposes_six_public_commands(self):
        with patch.object(sys, "argv", ["runner.py", "--help"]), contextlib.redirect_stdout(io.StringIO()) as output, \
             self.assertRaises(SystemExit):
            runner.main()
        for command in ("check", "optimize", "rollback", "start", "verify", "stop"):
            self.assertIn(command, output.getvalue())


class WindowsBackendTests(unittest.TestCase):
    """Synthetic Ethernet/ETW samples only; system queries and sockets stay mocked."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="Windows 网络 ")
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.etl = self.dir / "sample.etl"
        self.etl.touch()

    @staticmethod
    def frame(port, proto=6, v6=False, vlan=False, extension=False):
        import ipaddress
        import struct
        src = "2001:db8::9" if v6 else "192.0.2.9"
        dst = ("2001:db8::3" if v6 else "192.0.2.3") if port != 853 else runner.cfg.DOH_IP
        addresses = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed
        transport = struct.pack("!HH", 49152, port) + (b"\0" * (16 if proto == 6 else 4))
        if v6:
            ext = bytes((proto, 0)) + bytes(6) if extension else b""
            header = struct.pack("!IHBB", 6 << 28, len(transport) + len(ext),
                                 60 if extension else proto, 64) + addresses + ext
        else:
            header = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(transport), 1, 0,
                                 64, proto, 0) + addresses
        ethertype = b"\x86\xdd" if v6 else b"\x08\x00"
        return bytes(12) + (b"\x81\x00\x00\x01" if vlan else b"") + ethertype + header + transport

    def test_windows_dual_stack_frame_classification(self):
        for v6 in (False, True):
            with self.subTest(v6=v6):
                src, dst = ("2001:db8::9","2001:db8::3") if v6 else ("192.0.2.9","192.0.2.3")
                frame = self.frame(443, v6=v6, vlan=True, extension=v6)
                owners = {(src, 49152, dst, 443):"claude"}
                self.assertEqual(runner.win_wire_packet(frame, owners), "claude")
                self.assertEqual(runner.win_wire_packet(frame, {}), "https")
                self.assertEqual(runner.win_wire_packet(self.frame(53, proto=17, v6=v6)), "dns")
        self.assertEqual(runner.win_wire_packet(self.frame(853)), "control")
        for unclear in (b"", bytes(14), self.frame(443)[:24]):
            with self.assertRaises(ValueError):
                runner.win_wire_packet(unclear)

    def test_windows_packet_evidence_leaks_unknowns_and_control(self):
        import base64
        flags = 0x1c0000001
        def event(frame, mask=flags):
            return f"3 3 {mask} " + base64.b64encode(frame).decode("ascii")
        control = event(self.frame(853))
        https = event(self.frame(443))
        key = ("192.0.2.9", 49152, "192.0.2.3", 443)
        for sample, owners, reason in (
            (https, {key:"claude"}, "Claude"), (https, {}, "Claude"),
            (event(self.frame(53, proto=17)), {}, "UDP 53"),
            (event(self.frame(80), mask=1), {}, "未知"), ("", {}, "物理对照")
        ):
            if sample:
                sample = control + "\n" + sample
            with self.subTest(reason=reason), patch.object(runner, "win_query", return_value=sample):
                with self.assertRaisesRegex((ValueError, RuntimeError), reason):
                    runner.win_read_capture({"CARE_ETL":str(self.etl)}, {3}, owners)
        with patch.object(runner, "win_query", return_value=control + "\n" + https):
            self.assertEqual(runner.win_read_capture({"CARE_ETL":str(self.etl)}, {3}, {key:"other"}), 2)

    def test_windows_ownership_requires_stable_socket_and_process(self):
        processes = [
            {"ProcessId":38,"ParentProcessId":4,"Name":"Claude.exe","born":100},
            {"ProcessId":41,"ParentProcessId":38,"Name":"child.exe","born":110},
        ]
        row = {"LocalAddress":"::ffff:192.0.2.9","RemoteAddress":"192.0.2.3","LocalPort":49152,
               "RemotePort":443,"OwningProcess":41,"born":120}
        def snapshot():
            data = json.dumps({"process":processes, "tcp":[row]})
            with patch.object(runner, "win_query", return_value=data):
                return runner.win_tcp_owners()
        key = ("192.0.2.9", 49152, "192.0.2.3", 443)
        before = snapshot()
        self.assertEqual(runner.win_stable_owners(before, snapshot()), {key:"claude"})
        row["born"] += 1
        self.assertEqual(runner.win_stable_owners(before, snapshot()), {})

    def test_windows_etw_loss_closes_only_named_session(self):
        with patch.object(runner, "win_query") as query, patch.object(runner, "win_loss_counts", return_value=(0,1,0)):
            with self.assertRaisesRegex(RuntimeError, "丢包"):
                with runner.win_capture(self.dir) as trace:
                    session = trace["CARE_TRACE"]
        commands = [c.args[0] for c in query.call_args_list]
        self.assertIn("Stop-NetEventSession", commands[-2])
        self.assertIn("Remove-NetEventSession", commands[-1])
        self.assertTrue(all(c.kwargs["variables"]["CARE_TRACE"] == session for c in query.call_args_list))

    def test_windows_verify_ten_seconds_and_restore_even_on_failures(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, call
        for case in ("pass", "idle", "capture-error", "restore-error"):
            with self.subTest(case=case), contextlib.ExitStack() as stack:
                def stub(obj, name, **kwargs):
                    return stack.enter_context(patch.object(obj, name, **kwargs))
                api = Mock(spec=runner.Controller)
                api.claude_connections.return_value = []
                if case == "restore-error":
                    api.switch.side_effect = [None, RuntimeError("restore")]
                obs = SimpleNamespace(count=1)
                def inform(_):
                    if case != "idle":
                        obs.count += 1
                stub(runner, "win_physical", return_value=[{"ifIndex":3}])
                stub(runner, "win_tun_id", return_value="id")
                stub(runner, "win_tcp_owners", return_value={})
                stub(runner, "win_capture", return_value=contextlib.nullcontext({"CARE_ETL":str(self.etl)}))
                stub(runner, "win_read_capture", return_value=2,
                     side_effect=RuntimeError("leak") if case == "capture-error" else None)
                stub(runner.socket, "create_connection", side_effect=OSError("fixture"))
                stub(runner.time, "monotonic", return_value=10)
                sleep = stub(runner.time, "sleep")
                if case == "pass":
                    self.assertTrue(runner.win_verify(api, obs, "ClaudeCare", "id", self.dir, inform).startswith("PASS"))
                else:
                    with self.assertRaises(RuntimeError):
                        runner.win_verify(api, obs, "ClaudeCare", "id", self.dir, inform)
                self.assertEqual(api.switch.call_args_list, [call(runner.cfg.TEST), call(runner.cfg.NORMAL)])
                sleep.assert_called_once_with(10)

    def test_windows_control_authentication_binds_command(self):
        from unittest.mock import Mock
        import hashlib
        import hmac
        secret, server_nonce, client_nonce = "00" * 32, "a" * 64, "b" * 64
        signed = f"{server_nonce}:{client_nonce}:verify".encode()
        proof = hmac.new(bytes.fromhex(secret), signed, hashlib.sha256).hexdigest()
        for command in ("stop", "verify"):
            peer = Mock()
            stream = io.BytesIO(f"{command} {client_nonce} {proof}\n".encode())
            with patch.object(runner.secrets, "token_hex", return_value=server_nonce):
                if command == "stop":
                    with self.assertRaises(RuntimeError):
                        runner.win_handshake(peer, stream, secret)
                else:
                    self.assertEqual(runner.win_handshake(peer, stream, secret), command)
                    reply = hmac.new(bytes.fromhex(secret), b"server:" + signed, hashlib.sha256).hexdigest()
                    peer.sendall.assert_called_with((reply + "\n").encode())

    def test_vpn_gateway_control_requires_exact_tuple_and_syn_and_checks_udp443(self):
        import base64
        import ipaddress
        frame = bytearray(self.frame(853))
        frame[26:34] = ipaddress.IPv4Address("192.168.77.10").packed + ipaddress.IPv4Address("192.168.77.1").packed
        key = ("192.168.77.10", 49152, "192.168.77.1", 853)
        for flags, valid in ((2, True), (18, False), (16, False)):
            frame[47] = flags
            self.assertEqual(runner.win_wire_packet(bytes(frame), control_tuple=key) == "control", valid)
        frame[47] = 2
        self.assertEqual(runner.win_wire_packet(bytes(frame), control_tuple=(key[0], 50000, *key[2:])), "other")
        self.assertEqual(runner.win_wire_packet(self.frame(443, proto=17), control_tuple=key), "https")
        row = "3 3 7516192769 " + base64.b64encode(frame).decode()
        with patch.object(runner, "win_query", return_value=row) as query:
            self.assertEqual(runner.win_read_capture({"CARE_ETL": str(self.etl)}, {3}, {}, control_tuple=key,
                                                    window=(5, 100_000_005)), 1)
            self.assertIn("TimeCreated", query.call_args.args[0])
            self.assertEqual(query.call_args.kwargs["variables"]["CARE_FROM"], "5")

    def test_vpn_control_paths_require_real_local_gateway_and_selected_tun_resolver(self):
        import uuid
        from types import SimpleNamespace
        guid = str(uuid.uuid4())
        ident = uuid.uuid4()
        capture = [{"ifIndex": 3, "InterfaceGuid": guid}]
        vpn = SimpleNamespace(physical_indices=(3,), index=7, tun_addresses=("172.19.0.1/30",), resolvers=())
        data = {"phys": {"src": "192.168.44.18", "prefix": 24, "dest": "192.168.44.1", "hop": "0.0.0.0"},
                "dns": {"src": "172.19.0.1", "dest": "172.19.0.2"}, "index": 8, "tunGuid": str(ident),
                "physGuid": guid}
        def paths():
            with patch.object(runner, "win_query", return_value=json.dumps(data)):
                return runner.win_vpn_probe_paths("ClaudeCare", ident, vpn, capture)
        phys, dns = paths()
        self.assertEqual((phys.index, dns.index, dns.target), (3, 8, "172.19.0.2"))
        for obj, prop, bad in ((data["phys"], "dest", "203.0.113.1"), (data["phys"], "hop", "192.168.44.2"),
                               (data["dns"], "dest", "203.0.113.7"), (data["dns"], "src", "192.168.44.18"),
                               (data, "index", 7), (data, "physGuid", str(uuid.uuid4()))):
            with self.subTest(prop=prop, bad=bad), patch.dict(obj, {prop: bad}), self.assertRaises(RuntimeError):
                paths()

    def test_vpn_windows_evidence_and_guarded_restoration(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        for case in ("success", "idle", "missing-native", "missing-wire", "no-control", "vpn-lost", "vpn-lost-after"):
            with self.subTest(case=case), contextlib.ExitStack() as stack:
                def stub(obj, name, **kw):
                    return stack.enter_context(patch.object(obj, name, **kw))
                api = Mock(spec=runner.Controller)
                api.claude_connections.return_value = []
                obs = Mock(count=3)
                obs.dns_seen.is_set.return_value = case != "missing-native"
                obs.wire_dns_seen.is_set.return_value = case != "missing-wire"
                def reload(_):
                    if case != "idle":
                        obs.count += 1
                vpn = SimpleNamespace(index=7)
                phys = runner.WinProbePath(3, "192.168.44.8", "192.168.44.1")
                dns = runner.WinProbePath(8, "172.19.0.1", "172.19.0.2")
                stub(runner, "win_physical", return_value=[{"ifIndex": 3}])
                stub(runner, "win_vpn_probe_paths", return_value=(phys, dns))
                stub(runner, "win_tun_id", return_value="identity")
                lost = RuntimeError("identity lost")
                revalidate = stub(runtime, "win_vpn_revalidate",
                                  side_effect=[None, lost] if case == "vpn-lost" else
                                  [None, None, lost] if case == "vpn-lost-after" else None)
                stub(runner, "win_tcp_owners", return_value={})
                stub(runner, "win_capture", return_value=contextlib.nullcontext({"CARE_ETL": str(self.etl)}))
                key = (phys.source, 49152, phys.target, 853)
                stub(runner, "win_gateway_control", return_value=key)
                native = stub(runner, "win_native_dns", return_value="no_record")
                wire = stub(runner.env, "_port53_exchange", return_value="reply")
                read = stub(runner, "win_read_capture", return_value=4,
                            side_effect=RuntimeError("物理对照") if case == "no-control" else None)
                stub(runner.time, "monotonic", return_value=0)
                stub(runner.time, "time_ns", side_effect=[0, 10_000_000_000])
                stub(runner.time, "sleep")
                def verify():
                    return runner.win_verify(api, obs, "ClaudeCare", "identity", self.dir, reload, vpn)
                if case == "success":
                    self.assertTrue(verify().startswith("PASS"))
                    self.assertEqual(read.call_args.kwargs["control_tuple"], key)
                    self.assertNotEqual(native.call_args.args[0], wire.call_args.args[0])
                    self.assertEqual(wire.call_args.kwargs["bind_socket"], dns.bind)
                else:
                    with self.assertRaises(RuntimeError):
                        verify()
                self.assertTrue(all(c.kwargs["overlay_index"] == 8 for c in revalidate.call_args_list))
                self.assertEqual(api.switch.call_args.args[0], runner.cfg.TEST if case.startswith("vpn-lost") else runner.cfg.NORMAL)
                if case == "vpn-lost":
                    self.assertNotIn(runner.cfg.NORMAL, [c.args[0] for c in api.switch.call_args_list])


class ProfileDiscoveryTests(unittest.TestCase):
    def test_manual_proxy_settings_exclude_disabled_scoped_and_pac(self):
        sample = ("<dictionary> {\n  HTTPEnable : 1\n  HTTPProxy : 127.0.0.1\n  HTTPPort : 8080\n"
                  "  HTTPSEnable : 0\n  HTTPSProxy : ignored.invalid\n  HTTPSPort : 8900\n"
                  "  ProxyAutoConfigEnable : 1\n  __SCOPED__ : <dictionary> {\n"
                  "    SOCKSEnable : 1\n    SOCKSProxy : ::1\n    SOCKSPort : 9999\n  }\n}")
        with patch.object(runtime.subprocess, "check_output", return_value=sample):
            self.assertEqual(list(runtime._system_proxies("Darwin")),
                             [{"type":"http","server":"127.0.0.1","server_port":8080}])

    def test_wininet_per_protocol_parsed_without_private_labels(self):
        import types
        mock = types.SimpleNamespace(HKEY_CURRENT_USER=0,
                                     OpenKey=lambda *args: contextlib.nullcontext(None),
                                     QueryValueEx=lambda _, k: ({"ProxyEnable":1, "ProxyServer":
                                         "http=127.0.0.1:8080;https=127.0.0.1:8080;socks=[::1]:1080"}[k], 0))
        with patch.dict(sys.modules, {"winreg": mock}):
            self.assertEqual([v["type"] for v in runtime._system_proxies("Windows")], ["http","http","socks"])

    def test_clash_loopback_only_and_dedup(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(platform, "system", return_value="Linux"), \
             patch.object(runtime, "_system_proxies", return_value=[]), patch.dict(os.environ, {"XDG_CONFIG_HOME":tmp}):
            folder = Path(tmp)
            with patch.object(Path, "home", return_value=folder):
                path = folder / "clash/config.yaml"
                path.parent.mkdir()
                path.write_text("mixed-port: 12345\nsocks-port: 12345\n  port: 9999\nport: 0\n")
                (folder / "openvpn").mkdir()
                (folder / "openvpn/example.ovpn").touch()
                cfg = folder / "sing-box/config.json"
                cfg.parent.mkdir()
                cfg.write_text(json.dumps({"outbounds":[{"type":"http","tag":"never-print",
                    "password":"test-credential","server":"fixture.invalid","server_port":443}]}))
                found, notes = runtime.discover_nodes()
            self.assertEqual(len(found),2)
            self.assertTrue(any("1 个 .ovpn" in note for note in notes))
            self.assertTrue(all("never-print" not in label and "fixture.invalid" not in label for label,_ in found))
            node = next(n for _,n in found if n["type"] == "socks")
            self.assertEqual((node["server"],node["server_port"]),("127.0.0.1",12345))

    def test_sfm_wal_registry_cached_and_local_icloud(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            group = home / "Library/Group Containers/group.io.nekohasekai.sfamt"
            configs = group / "configs"
            configs.mkdir(parents=True)
            cloud = home / "Library/Mobile Documents/iCloud~io~nekohasekai~sfamt/Documents"
            cloud.mkdir(parents=True)
            for path in (configs / "registered.json", configs / "cached.json", cloud / "selected.json"):
                path.write_text("{}")
            with contextlib.closing(sqlite3.connect(group / "settings.db")) as db:
                db.execute("pragma journal_mode=wal")
                db.execute("create table profiles (id integer, type integer, path text, [order] integer)")
                db.execute("create table preferences (name text, data blob)")
                db.executemany("insert into profiles values(?,?,?,?)", [(1,2,"configs/registered.json",1),
                                (2,1,"selected.json",2),(3,1,"../../../escape.json",3)])
                db.execute("insert into preferences values('selected_profile_id',?)", (bytes([4]),))
                db.commit()
                signature = [(p.name,p.stat().st_mtime_ns) for p in sorted(group.glob("settings.db*"))]
                paths = list(runtime._sfm_paths(home, []))
                self.assertEqual(signature,[(p.name,p.stat().st_mtime_ns) for p in sorted(group.glob("settings.db*"))])
            self.assertEqual([p.name for _,p in paths], ["selected.json","registered.json","cached.json"])
            self.assertIn("已选",paths[0][0])
            self.assertIn("缓存",paths[-1][0])

    def test_node_limit_and_optional_unknowns(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(platform,"system",return_value="Linux"), \
             patch.dict(os.environ,{"XDG_CONFIG_HOME":tmp}), patch.object(runtime,"_system_proxies",return_value=[]):
            folder = Path(tmp)
            (folder / "sing-box").mkdir()
            rows=[{"type":"http","server":"fixture.invalid","server_port":n} for n in range(1,50)]
            (folder/"sing-box/config.json").write_text(json.dumps({"outbounds":rows}))
            with patch.object(Path,"home",return_value=folder):
                found, notes = runtime.discover_nodes()
            self.assertEqual(len(found),32)


class VPNBridgeTests(unittest.TestCase):
    def setUp(self):
        self.identity = runtime.VPNIdentity("utun12", 23, "10.0.1.2", 117)
        self.status = ("utun12: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1420 index 23\n"
                       "\tinet 10.0.1.2 --> 10.0.1.2 netmask 0xffffff00\n\tgeneration id: 117\n")

    def test_two_routes_identity_and_generation(self):
        with patch.object(runtime.platform, "system", return_value="Darwin"), \
                patch.object(runtime.socket, "if_nametoindex", return_value=23), \
                patch.object(runtime, "_vpn_query", side_effect=[" interface: utun12\n"] * 2 + [self.status]):
            self.assertEqual(runtime.current_vpn(), self.identity)
        # No route query after start, even though the new project TUN may now own the default.
        with patch.object(runtime.platform, "system", return_value="Darwin"), \
                patch.object(runtime.socket, "if_nametoindex", return_value=23), \
                patch.object(runtime, "_vpn_query", return_value=self.status.replace("id: 117", "id: 118")) as query:
            with self.assertRaises(RuntimeError):
                runtime.require_vpn(self.identity)
            query.assert_called_once_with("/sbin/ifconfig", "-v", "utun12")

    def test_mac_overview_requires_two_distinct_targets_and_live_identity(self):
        with patch.object(runtime.platform, "system", return_value="Darwin"), \
                patch.object(runtime.socket, "if_nametoindex", return_value=self.identity.index), \
                patch.object(runtime.socket, "create_connection", side_effect=AssertionError("network probe")), \
                patch.object(runtime, "_vpn_query", side_effect=[" interface: utun12\n"] * 2 + [self.status]) as query:
            summary = runtime.mac_connection_overview()
        self.assertEqual(summary["state"], "tunnel_sampled")
        self.assertEqual(set(summary), {"state", "message"})
        self.assertNotIn(self.identity.name, str(summary))
        self.assertNotIn(self.identity.address, str(summary))
        self.assertNotIn("全隧道", summary["message"])
        route1, route2, interface = [c.args for c in query.call_args_list]
        self.assertEqual(route1, ("/sbin/route", "-n", "get", "-inet", "1.1.1.1"))
        self.assertEqual(route2, ("/sbin/route", "-n", "get", "-inet", "208.67.222.222"))
        self.assertEqual(interface, ("/sbin/ifconfig", "-v", self.identity.name))

    def test_mac_overview_preserves_split_physical_and_unknown_observations(self):
        iface = "interface: "
        rejected = iface + "utun12\nflags: <UP,BLACKHOLE>"
        failed = RuntimeError("private failure detail")
        for lookups, hardware, expected in (
                ([iface + "utun12", iface + "en0"], [], "mixed_routes"),
                ([iface + "utun7", iface + "utun8"], [], "mixed_routes"),
                ([iface + "utun12"] * 2 + [self.status.replace("RUNNING", "DOWN")], [], "virtual_sampled"),
                ([iface + "ppp1"] * 2, [], "virtual_sampled"),
                ([iface + "en0"] * 2, ["en0"], "hardware_sampled"),
                ([iface + "en0"] * 2, [], "unconfirmed"),
                ([iface + "bridge0"] * 2, [], "unconfirmed"),
                ([iface + "en0", failed], [], "partial"),
                ([rejected, failed], [], "query_error")):
            with self.subTest(state=expected), patch.object(runtime.platform, "system", return_value="Darwin"), \
                    patch("env_check.physical_interfaces", return_value=hardware), \
                    patch.object(runtime, "_vpn_query", side_effect=lookups):
                summary = runtime.mac_connection_overview()
                self.assertEqual(summary["state"], expected)
                self.assertNotIn("private failure detail", str(summary))

    def test_no_route_no_ambiguous_source_or_generation(self):
        with patch.object(runtime.platform, "system", return_value="Darwin"), \
                patch.object(runtime, "_vpn_query", side_effect=["interface: utun12\n", "interface: en0\n"]), \
                patch.object(runtime, "_read_vpn") as read:
            with self.assertRaises(RuntimeError):
                runtime.current_vpn()
            read.assert_not_called()
        for status in [self.status.replace("id:", "?"), self.status + "  inet 10.0.1.3 mask\n",
                       self.status.replace("RUNNING", "DOWN")]:
            with self.subTest(status=status), patch.object(runtime.platform, "system", return_value="Darwin"), \
                    patch.object(runtime, "_vpn_query", return_value=status):
                with self.assertRaises(RuntimeError):
                    runtime._read_vpn("utun12")

    def test_socket_binding_and_readback(self):
        with patch.object(runtime, "require_vpn") as check, patch.object(runtime.socket, "socket") as make:
            sock = make.return_value
            sock.getsockopt.return_value = self.identity.index
            sock.getsockname.return_value = (self.identity.address, 30000)
            self.assertIs(runtime.bound_vpn_socket(self.identity), sock)
            check.assert_called_once_with(self.identity)
            sock.setsockopt.assert_called_once_with(runtime.socket.IPPROTO_IP, 25, self.identity.index)
            sock.bind.assert_called_once_with((self.identity.address, 0))
            sock.getsockopt.return_value = 1
            with self.assertRaises(RuntimeError):
                runtime.bound_vpn_socket(self.identity)
            sock.close.assert_called_once()
        with patch.object(runtime, "require_vpn", side_effect=RuntimeError()), \
                patch.object(runtime.socket, "socket") as make:
            with self.assertRaises(RuntimeError):
                runtime.bound_vpn_socket(self.identity)
            make.assert_not_called()

    def test_authority_and_doh_ownership(self):
        for target in ("127.0.0.1:443", "[::1]:443", "0.0.0.0:80", "foo.local:80",
                       "example.org:0", "example.org:65536", "127.1:443", "intranet:80",
                       "ex\x00ample.org:443", "224.0.0.1:80"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                runtime._authority(target)
        self.assertEqual(runtime._authority("WWW.EXAMPLE.ORG.:443"), ("www.example.org", 443))
        payload = {"Status":0, "Question":[{"type":1,"name":"www.example.org."}], "Answer":[
            {"type":1,"name":"unrelated.org.","data":"8.8.4.4"},
            {"type":5,"name":"www.example.org.","data":"edge.example.org."},
            {"type":1,"name":"edge.example.org.","data":"1.0.0.1"}]}
        self.assertEqual(runtime._doh_answer(payload,"www.example.org"), "1.0.0.1")
        with self.assertRaises(ValueError):
            runtime._doh_answer(payload,"different.example.org")
        payload["Answer"][-1]["data"] = "192.168.1.1"
        with self.assertRaises(ValueError):
            runtime._doh_answer(payload,"www.example.org")

    def test_loopback_authorization_and_latched_disconnect(self):
        import base64
        import socket
        import threading
        from unittest.mock import Mock

        lost = threading.Event()
        owner_notice = threading.Event()
        def require(identity):
            if lost.is_set():
                raise RuntimeError("fixture: identity disappeared")

        endpoint, observer = socket.socketpair()
        self.addCleanup(endpoint.close)
        self.addCleanup(observer.close)
        observer.settimeout(5)
        addresses = []
        @contextlib.contextmanager
        def outbound(server, address, port):
            addresses.append((address, port))
            with server.track(endpoint) as stream:
                yield stream

        def connect(node, credential, destination):
            sock = socket.create_connection((node["server"],node["server_port"]),timeout=5)
            self.addCleanup(sock.close)
            sock.sendall((f"CONNECT {destination} HTTP/1.1\r\nProxy-Authorization: Basic {credential}"
                          "\r\n\r\n").encode("ascii"))
            return sock

        with patch.object(runtime.platform, "system", return_value="Darwin"), \
                patch.object(runtime.os, "geteuid", return_value=501, create=True), \
                patch.object(runtime, "require_vpn", side_effect=require), \
                patch.object(runtime._VPNServer, "outbound", new=outbound), \
                patch.object(runtime, "_vpn_query", new=Mock(side_effect=AssertionError("live query"))):
            with runtime.vpn_bridge(self.identity, lost=owner_notice) as node:
                key = base64.b64encode(("vpn:" + node["password"]).encode("ascii")).decode("ascii")
                wrong = connect(node, "invalid", "9.9.9.9:443")
                self.assertIn(b"407", wrong.recv(4096))
                denied = connect(node, key, "[::1]:443")
                self.assertIn(b"502", denied.recv(4096))
                self.assertEqual(addresses, [])
                live = connect(node, key, "9.9.9.9:443")
                self.assertIn(b"200 Connection Established", live.recv(4096))
                live.sendall(b"payload")
                self.assertEqual(observer.recv(100), b"payload")
                self.assertFalse(owner_notice.is_set())
                lost.set()
                self.assertTrue(owner_notice.wait(5))
                self.assertEqual(observer.recv(1), b"")
                self.assertEqual(live.recv(1), b"")
                # Even an identical identity reappearing cannot resurrect this bridge.
                lost.clear()
                try:
                    late = connect(node, key, "9.9.9.9:443")
                    self.assertEqual(late.recv(100), b"")
                except ConnectionError:
                    pass
                self.assertEqual(addresses, [("9.9.9.9",443)])
            with socket.socket() as check:
                check.settimeout(0.5)
                self.assertNotEqual(check.connect_ex((node["server"],node["server_port"])), 0)


class BridgeDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.trace = runtime.BridgeDiagnostics()
        self.node = {"username": "vpn", "password": "local-test-secret"}
        # Only unnamed local socket pairs. No system interface or DNS requests.
        self.server = object.__new__(runtime._VPNServer)
        self.server.password = self.node["password"]
        self.server.diagnostics = self.trace
        self.server.closed = runtime.threading.Event()
        self.server.lock = runtime.threading.Lock()
        self.server.streams = set()

    def request(self, node, *, target=None, resolve=None, dial_error=None):
        target = target or runtime.VPN_PROBE_HOST + ":443"
        incoming, caller = runtime.socket.socketpair()
        upstream, listener = runtime.socket.socketpair()
        @contextlib.contextmanager
        def dial(address, port, **kwargs):
            if dial_error is not None:
                raise dial_error
            yield upstream
        with incoming, caller, upstream, listener, \
                patch.object(self.server, "resolve", side_effect=resolve or (lambda *a, **k: "fixture")), \
                patch.object(self.server, "outbound", side_effect=dial):
            caller.settimeout(2)
            auth = runtime.base64.b64encode(("vpn:" + node["password"]).encode()).decode()
            caller.sendall(f"CONNECT {target} HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n".encode())
            caller.shutdown(runtime.socket.SHUT_WR)
            listener.shutdown(runtime.socket.SHUT_WR)
            runtime._VPNConnect(incoming, None, self.server)
            return caller.recv(512)

    def test_one_use_per_role_same_bridge_rejects_wrong_target_and_foreign_credentials(self):
        self.assertIn(b"200", self.request(self.node))
        for role in runtime.BRIDGE_PROBE_ROLES:
            self.assertEqual(self.trace.snapshot(role), [])
            probe = runtime.vpn_probe_node(self.node, role)
            self.assertEqual(set(probe), set(self.node))
            other = runtime.vpn_probe_node({**self.node, "password": "other instance"}, role)
            self.assertIn(b"407", self.request(other))
            self.assertIn(b"407", self.request(probe, target="other.example:443"))
            self.assertEqual(self.trace.snapshot(role), [])
            self.assertIn(b"200", self.request(probe))
            rows = self.trace.snapshot(role)
            self.assertTrue(runtime.bridge_trace_passed(rows))
            self.assertEqual([r["stage"] for r in rows], list(runtime.BRIDGE_STAGES))
            self.assertIn(b"407", self.request(probe))
            self.assertEqual(self.trace.snapshot(role), rows)

    def test_phase_faults_are_separate_redacted_and_cannot_overwrite_first_failure(self):
        secret = "sensitive-upstream-data"
        cases = [
            ("user_before", "bridge_doh", "tls_error", runtime.ssl.SSLCertVerificationError(secret)),
            ("admin", "bridge_dial", "refused", ConnectionRefusedError(secret)),
            ("user_after", "bridge_doh", "vpn_lost", RuntimeError(secret)),
        ]
        for role, stage, code, exc in cases:
            with self.subTest(role=role):
                def fail(*args, **kwargs):
                    if role == "user_after":
                        self.server.closed.set()
                    raise exc
                probe = runtime.vpn_probe_node(self.node, role)
                self.request(probe, resolve=fail if stage == "bridge_doh" else None,
                             dial_error=exc if stage == "bridge_dial" else None)
                rows = self.trace.snapshot(role)
                self.assertEqual((rows[-1]["stage"], rows[-1]["result"]), (stage, code))
                self.assertTrue(runtime.valid_bridge_trace(rows))
                self.assertFalse(runtime.bridge_trace_passed(rows))
                for value in (secret, self.node["password"], probe["password"], runtime.VPN_PROBE_HOST):
                    self.assertNotIn(value, json.dumps(rows))
                self.server.closed.clear()
                self.assertIn(b"407", self.request(probe))

    def test_total_budget_interrupts_an_inflight_read_without_granting_a_new_stage_timeout(self):
        pending = []
        reads = []
        def slow_doh(host, *, attempt):
            a, b = runtime.socket.socketpair()
            # On Windows, a timed recv waits for readability on the socket.
            # Observe the timer's shutdown via a peer FIN there. On macOS,
            # exercise same-socket interruption as used by the VPN bridge.
            monitored = b if os.name == "nt" else a
            with a, b, attempt.monitor(monitored):
                pending.extend(self.trace.snapshot("admin"))
                a.settimeout(2)  # The shared budget must interrupt sooner.
                reads.append(a.recv(1))
                raise OSError("private socket detail")
        start = runtime.time.monotonic()
        # The bridge reserves 2s for the client TLS and response.
        node = runtime.vpn_probe_node(self.node, "admin", start + 2.2)
        self.request(node, resolve=slow_doh)
        self.assertLess(runtime.time.monotonic() - start, 1.5)
        self.assertEqual(reads, [b""])
        self.assertEqual(pending[-1]["result"], "pending")
        self.assertTrue(runtime.valid_bridge_trace(pending))
        self.assertEqual(self.trace.snapshot("admin")[-1]["result"], "timeout")

    def test_expired_and_malformed_traces_fail_closed(self):
        node = runtime.vpn_probe_node(self.node, "admin", runtime.time.monotonic() - 1)
        self.request(node, resolve=lambda *a, **k: self.fail("expired probe resolved an address"))
        rows = self.trace.snapshot("admin")
        self.assertEqual((rows[-1]["stage"], rows[-1]["result"]), ("bridge_doh", "timeout"))
        for invalid in (list(reversed(rows)), rows * 2, [{**rows[0], "detail": "sensitive"}],
                        [{**rows[0], "elapsed_ms": True}], [{**rows[0], "result": "unexpected"}]):
            self.assertFalse(runtime.valid_bridge_trace(invalid))


class DashboardLauncherTests(unittest.TestCase):
    def test_default_views_only_open_the_dashboard(self):
        for view in runtime.DASHBOARD_VIEWS:
            with self.subTest(view=view), patch.object(runtime.subprocess, "Popen") as proc:
                self.assertEqual(runtime._ui_main(["--dashboard-launch", view]), 0)
                args, opts = proc.call_args
                self.assertEqual(args[0][-2:], ["--dashboard-host", view])
                self.assertIs(opts["stdin"], runtime.subprocess.DEVNULL)
                self.assertTrue(opts["close_fds"])
        with patch.object(runtime.subprocess, "Popen") as proc, self.assertRaises(ValueError):
            runtime._ui_main(["--dashboard-launch", "start"])
        proc.assert_not_called()

    def test_child_failure_opens_a_gui_diagnostic(self):
        with patch.object(runtime.subprocess, "run") as call, patch.object(runtime, "_gui_error") as dialog:
            call.return_value.returncode = 1
            self.assertEqual(runtime._ui_main(["--dashboard-host", "overview"]), 1)
            self.assertEqual(call.call_args.args[0][-3:], ["dashboard", "--view", "overview"])
            dialog.assert_called_once()

    @unittest.skipUnless(sys.platform == "darwin", "需要 Darwin 本地对端身份接口")
    def test_admin_channel_authenticates_peers_before_receiving_any_fd(self):
        left, right = runtime.socket.socketpair()
        with left, right:
            self.assertEqual(runtime._peer_uid(left), os.geteuid())
            with self.assertRaises(RuntimeError):
                runtime._receive_admin_pipes(right, os.geteuid() + 1)

    @unittest.skipUnless(sys.platform == "darwin", "模拟 macOS 图形授权")
    def test_cancel_before_handoff_never_runs_worker(self):
        from unittest.mock import Mock
        uid = Path("/dev/console").stat().st_uid or 501
        proc = Mock()
        proc.poll.return_value = 1
        with patch.object(runtime.os, "geteuid", return_value=uid), \
                patch.object(runtime.subprocess, "Popen", return_value=proc) as popen:
            if Path("/dev/console").stat().st_uid == 0:
                self.skipTest("当前没有拥有桌面的用户")
            with self.assertRaisesRegex(RuntimeError, "授权已取消或未完成"):
                with runtime.native_admin_worker("start", vpn_session=True):
                    self.fail("取消后进入了 worker")
            cmd = popen.call_args.args[0]
            self.assertEqual(cmd[-2:], ["start", "--vpn-session"])
            self.assertFalse(Path(cmd[-3]).parent.exists())
            proc.terminate.assert_not_called()

    @unittest.skipUnless(hasattr(runtime.socket, "recv_fds"), "需要本地 SCM_RIGHTS")
    def test_anonymous_pipes_transfer_separate_live_input_and_output(self):
        left, right = runtime.socket.socketpair()
        with left, right, contextlib.ExitStack() as stack:
            r1, w1 = os.pipe()
            r2, w2 = os.pipe()
            for fd in (r1, w1, r2, w2):
                stack.callback(os.close, fd)
            runtime.socket.send_fds(left, [b"1"], [r1, w2])
            with patch.object(runtime, "_peer_uid", return_value=502):
                source, sink = runtime._receive_admin_pipes(right, 502)
            stack.callback(os.close, source)
            stack.callback(os.close, sink)
            os.write(w1, b"session")
            self.assertEqual(os.read(source, 20), b"session")
            os.write(sink, b"status")
            self.assertEqual(os.read(r2, 20), b"status")
            runtime.socket.send_fds(left, [b"1"], [w1, r2])
            with patch.object(runtime, "_peer_uid", return_value=502), self.assertRaises(RuntimeError):
                runtime._receive_admin_pipes(right, 502)

    @unittest.skipUnless(sys.platform == "darwin", "需要 Darwin 本地授权通道")
    def test_worker_relays_payload_and_status_without_putting_payload_in_argv(self):
        uid = os.geteuid()
        if uid <= 0 or Path("/dev/console").stat().st_uid != uid:
            self.skipTest("需要普通桌面用户环境")
        # Only the OS authorization prompt is replaced. A separate unprivileged
        # fixture receives the real descriptors and keeps both streams live.
        spawn = runtime.subprocess.Popen
        commands = []
        mock_child = """import os,socket,sys
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as link:
    link.connect(sys.argv[1])
    data,fds,flags,_=socket.recv_fds(link,1,2)
with os.fdopen(fds[0],'r') as incoming, os.fdopen(fds[1],'w') as outgoing:
    if incoming.readline() == 'private-payload\\n':
        print('READY',file=outgoing,flush=True)
    assert incoming.readline() == ''
"""

        def fixture(args, **options):
            commands.append(args)
            return spawn([sys.executable, "-I", "-B", "-c", mock_child, args[-3]], **options)
        with patch.object(runtime.subprocess, "Popen", side_effect=fixture), \
                patch.object(runtime, "_peer_uid", return_value=0), runtime.native_admin_worker("start", vpn_session=True) as child:
            self.assertEqual(child.poll(), None)
            child.stdin.write("private-payload\n")
            child.stdin.flush()
            self.assertEqual(child.stdout.readline(), "READY\n")
            self.assertFalse(Path(commands[0][-3]).exists())
            self.assertNotIn("private-payload", " ".join(commands[0]))
            child.stdin.close()
            self.assertEqual(child.wait(timeout=3), 0)

    @unittest.skipUnless(hasattr(runtime.socket, "recv_fds"), "需要本地 SCM_RIGHTS")
    def test_session_control_requires_connected_anonymous_stream_and_both_pipes(self):
        socket = runtime.socket
        with contextlib.ExitStack() as stack:
            sender, receiver = [stack.enter_context(s) for s in socket.socketpair()]
            own, worker = [stack.enter_context(s) for s in socket.socketpair()]
            r1, w1 = os.pipe()
            r2, w2 = os.pipe()
            for fd in (r1, w1, r2, w2):
                stack.callback(os.close, fd)
            stack.enter_context(patch.object(runtime, "_peer_uid", return_value=501))
            for wrong in ([r1, w2], [r1, w2, r2]):
                socket.send_fds(sender, [b"1"], wrong)
                with self.assertRaises((ValueError, RuntimeError, OSError)):
                    runtime._receive_admin_pipes(receiver, 501, session_control=True)
            socket.send_fds(sender, [b"1"], [r1, w2, worker.fileno()])
            source, sink, command_fd = runtime._receive_admin_pipes(receiver, 501, session_control=True)
            stack.callback(os.close, source)
            stack.callback(os.close, sink)
            control = stack.enter_context(socket.socket(fileno=command_fd))
            control.settimeout(1)
            own.sendall(b"fixture session")
            self.assertEqual(control.recv(32), b"fixture session")

    @unittest.skipUnless(sys.platform == "darwin", "需要 macOS 本地对端身份接口")
    def test_admin_exec_handoff_preserves_the_session_control_socket(self):
        from concurrent.futures import ThreadPoolExecutor
        import subprocess
        uid = os.geteuid()
        if uid <= 0 or Path("/dev/console").stat().st_uid != uid:
            self.skipTest("需要当前普通桌面用户")
        socket = runtime.socket
        with contextlib.ExitStack() as stack:
            folder = stack.enter_context(tempfile.TemporaryDirectory(dir="/private/tmp"))
            address = str(Path(folder) / "ui")
            listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
            listener.bind(address)
            listener.listen(1)
            listener.settimeout(3)
            page, worker = [stack.enter_context(s) for s in socket.socketpair()]
            page.settimeout(3)
            source, writer = os.pipe()
            reader, sink = os.pipe()
            for fd in (source, writer, reader, sink):
                stack.callback(os.close, fd)

            def send_descriptors():
                peer, _ = listener.accept()
                with peer:
                    return socket.send_fds(peer, [b"1"], [source, sink, worker.fileno()])

            def fixture_at_exec(executable, argv):
                self.assertEqual(argv[-4:-1], ["start", "--vpn-session", "--session-control-fd"])
                fd = int(argv[-1])
                try:
                    self.assertTrue(os.get_inheritable(fd))
                    # Only a fixture receives this descriptor after exec. No desktop worker runs.
                    code = ("import socket, sys\nwith socket.socket(fileno=int(sys.argv[1])) as sock:\n"
                            "    sock.sendall(b'inherited')")
                    subprocess.run([executable, "-I", "-B", "-c", code, str(fd)], close_fds=False,
                                   timeout=3, check=True)
                finally:
                    os.close(fd)

            pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
            transferred = pool.submit(send_descriptors)
            with patch.object(os, "geteuid", return_value=0), patch.dict(os.environ), \
                    patch.object(os, "dup2") as redirect, patch.object(os, "execv", side_effect=fixture_at_exec):
                runtime._admin_channel(address, "start", True, session_control=True)
                self.assertEqual([args.args[1] for args in redirect.call_args_list], [0, 1, 2])
            self.assertEqual(transferred.result(timeout=3), 1)
            self.assertEqual(page.recv(32), b"inherited")


class AutomaticAcceptanceTests(unittest.TestCase):
    def test_test_desktop_refuses_prior_session_and_stale_or_replayed_open(self):
        from unittest.mock import Mock
        for remaining,existing,expected,reason in ((1,True,0,"app_already_open"),(-1,False,0,"app_launch_expired"),
                                                 (1,False,1,None)):
            app=runner.TestDesktop()
            with patch.object(runner,"mac_claude_running",return_value=existing), \
                    patch.object(runner.time,"time_ns",return_value=1_000_000_000), \
                    patch.object(runner.subprocess,"Popen",return_value=Mock()) as launch, patch("builtins.print"):
                timestamp=1_000_000_000+remaining
                app.launch(timestamp)
                app.launch(timestamp)
                self.assertEqual(launch.call_count,expected)
                if expected:
                    self.assertEqual(launch.call_args.args[0],[str(app.executable)])
                else:
                    self.assertEqual(app.ownership(),reason)

    def test_inventory_cannot_launch_after_cutoff(self):
        app=runner.TestDesktop()
        with patch.object(runner.time,"time_ns",side_effect=[99,101]), \
                patch.object(runner,"mac_claude_running",return_value=False), \
                patch.object(runner.subprocess,"Popen") as launch:
            app.launch(100)
            launch.assert_not_called()
            self.assertEqual(app.ownership(),"app_launch_expired")

    def test_only_request_normal_quit_of_live_direct_child_and_never_force(self):
        from unittest.mock import Mock
        app=runner.TestDesktop()
        child=app.child=Mock(pid=8765)
        child.poll.return_value=None
        with patch.object(runner.env,"pid_path",return_value="/different/fixture"), \
                patch.object(runner.subprocess,"run") as request:
            self.assertEqual(app.finish(),"unconfirmed")
            request.assert_not_called()
        with patch.object(runner.env,"pid_path",return_value=str(app.executable)), \
                patch.object(runner.subprocess,"run",return_value=Mock(returncode=0,stdout="requested")) as request, \
                patch("builtins.print"):
            self.assertEqual(app.finish(),"closed_owned")
            self.assertEqual(request.call_args.args[0][-2:],[str(child.pid),str(app.executable)])
            child.wait.side_effect=runner.subprocess.TimeoutExpired("wait",6)
            self.assertEqual(app.finish(),"owned_wait")
        child.terminate.assert_not_called()
        child.kill.assert_not_called()
        child.poll.return_value=0
        self.assertEqual(app.finish(),"unconfirmed")

    def test_automatic_verify_joins_app_ownership_with_network_and_preserves_failure(self):
        for network, launch, app, success, cause in [(None,"owned","closed_owned",True,None),
                        (None,"app_already_open","unconfirmed",False,"app_already_open"),
                        (None,"app_launch_expired","unconfirmed",False,"app_launch_expired"),
                        (None,"app_launch_unconfirmed","unconfirmed",False,"app_launch_unconfirmed"),
                        (RuntimeError("sample"),"owned","closed_owned",False,"verify_unconfirmed")]:
            with self.subTest(success=success,cause=cause), \
                    patch.object(runner,"private_pipe_reply",side_effect=[{"launch":launch},{"app":app}]), \
                    patch.object(runner,"verify",side_effect=network) as verify, \
                    patch.object(runner,"step_event") as event, patch("builtins.print") as output:
                self.assertEqual(runner.automatic_verify(None,None,"utun7",2,None),success)
                verify.call_args.kwargs["on_window"](runner.time.monotonic()+1)
                self.assertTrue(any(c.args[0].startswith("CC-APP launch ") for c in output.call_args_list))
                if cause:
                    event.assert_called_with("verify","fail",cause=cause)
                else:
                    event.assert_called_with("verify","pass")

    def test_outcome_is_available_before_quitting_the_test_app(self):
        with patch.object(runner,"verify"), patch.object(runner,"step_event") as event:
            def reply(_deadline):
                if event.call_args.args==("verify","started"):
                    return {"launch":"owned"}
                event.assert_called_with("verify","pass")
                return {"app":"owned_wait"}
            with patch.object(runner,"private_pipe_reply",side_effect=reply):
                self.assertTrue(runner.automatic_verify(None,None,"utun7",2,None))

    def test_progress_is_read_back_by_current_dashboard_before_final_receipt(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as folder, patch.object(runner,"ROOT",Path(folder).resolve()), \
                patch.object(runtime,"find_sing_box",return_value="fixture"), contextlib.redirect_stdout(io.StringIO()):
            model=runner.DashboardState()
            model.job=model.start_job={"status":"running","action":"acceptance","text":[]}
            with runner.DesktopReceipt() as receipt:
                receipt.worker=Mock(returncode=None)
                receipt.automatic=True
                receipt.observe("READY — fixture")
                def step(name,status,**details):
                    receipt.observe("CC-STEP "+json.dumps(dict(step=name,status=status,**details)))
                step("verify","started")
                step("verify","window_closed")
                model.start_receipt=receipt.path.name
                pending=model.state()
                self.assertIsNone(pending["assessment"])
                self.assertTrue(pending["acceptance_progress"]["window_closed"])
                receipt.observe("CC-APP-LAUNCH app_already_open")
                step("verify","fail",cause="native_dns_unconfirmed")
                step("stop","started")
                step("stop","waiting_for_exit")
                live=model.state()["acceptance_progress"]
                self.assertEqual(live["app_launch"],"app_already_open")
                self.assertEqual(live["checks"]["verify"]["status"],"fail")
                self.assertEqual(live["checks"]["stop"]["status"],"incomplete")
                self.assertTrue(live["waiting_for_exit"])
                self.assertIsNone(live["ended_utc"])
                step("stop","checking")
                step("stop","pass")
                self.assertFalse(model.state()["acceptance_progress"]["waiting_for_exit"])
                self.assertEqual(model.state()["acceptance_progress"]["checks"]["stop"]["status"],"pass")
            final=model.state()
            self.assertIsNone(final["acceptance_progress"])
            self.assertEqual(final["assessment_scope"],"current")
            self.assertEqual([final["assessment"]["checks"][key]["status"] for key in ("verify","stop")],["fail","pass"])
            self.assertEqual(list((Path(folder).resolve()/"logs").glob("*.json")),[receipt.path])
            receipt.observe('CC-STEP {"step":"verify","status":"started"}')
            self.assertEqual(json.loads(receipt.path.read_bytes()), final["assessment"])

    def test_automatic_gui_authorizes_once_and_returns_own_worker_receipt(self):
        from unittest.mock import Mock
        import time
        class Worker:
            def __init__(self):
                self.stdin=io.StringIO()
                self.stdout=io.StringIO("READY — fixture\nCC-APP launch " + str(time.time_ns()) +
                                        "\nCC-APP finish\n")
                self.returncode=0
                self.wait=lambda:0
        with tempfile.TemporaryDirectory() as folder:
            output=io.StringIO()
            worker=Worker(); test_app=Mock()
            test_app.finish.return_value="closed_owned"
            channel=Mock()
            with patch.object(runner,"ROOT",Path(folder)), patch.object(runner.platform,"system",return_value="Darwin"), \
                    patch.object(runner.os,"geteuid",return_value=501,create=True), \
                    patch.object(runner,"TestDesktop",return_value=test_app), patch.object(runner,"setup_nodes",return_value=0), \
                    patch.object(runner,"wait_for_claude_exit"), patch.object(runner,"page_start_check"), \
                    patch.object(runtime,"native_admin_worker",return_value=contextlib.nullcontext(worker)) as auth, \
                    patch("builtins.input",side_effect=AssertionError("unexpected extra confirmation")), \
                    contextlib.redirect_stdout(output):
                self.assertEqual(runner.page_task("acceptance",session_control=channel),0)
            test_app.preflight.assert_called_once()
            test_app.launch.assert_called_once()
            test_app.finish.assert_called_once()
            auth.assert_called_once_with("acceptance",vpn_session=False,session_control=channel)
            receipt=json.loads(next((Path(folder)/"logs").glob("health-*.json")).read_bytes())
            self.assertEqual(receipt["workflow"],"one_click")
            self.assertEqual(receipt["checks"]["verify"]["status"],"unobserved")
            self.assertNotIn("CC-APP",output.getvalue())

    def test_acceptance_requires_fresh_plan_and_macos_worker_handle(self):
        model=runner.DashboardState()
        model.plan={"id":"fixture"}
        model.edits=[]
        with patch.object(runner.platform,"system",return_value="Darwin"), patch.object(runner.threading,"Thread") as th:
            for payload in ({},{"confirmed":True},{"confirmed":True,"plan_id":"stale"}):
                with self.assertRaises(ValueError):
                    model.action({"action":"acceptance",**payload})
            th.assert_not_called()
            model.action({"action":"acceptance","confirmed":True,"plan_id":"fixture"})
            th.assert_called_once()
            with self.assertRaises(ValueError):
                runner.page_task("acceptance")
        other=runner.DashboardState()
        with patch.object(runner.platform,"system",return_value="Windows"), self.assertRaises(ValueError):
            other.action({"action":"acceptance","confirmed":True,"plan_id":"fixture"})


class ProtectedDesktopTests(unittest.TestCase):
    def test_approval_requires_current_preview_and_private_macos_handle(self):
        model = runner.DashboardState()
        model.plan, model.edits = {"id": "plan"}, []
        request = {"action":"protect", "confirmed":True, "plan_id":"plan"}
        with patch.object(runner.platform, "system", return_value="Windows"), self.assertRaises(ValueError):
            model.action(request)
        with patch.object(runner.platform, "system", return_value="Darwin"), \
                patch.object(runner.threading, "Thread") as work:
            with self.assertRaises(ValueError):
                runner.page_task("protect")
            for bad in ({"plan_id":"stale"}, {"confirmed":False}, {"network_binding":"other"}):
                with self.assertRaises(ValueError):
                    model.action({**request, **bad})
            model.edits = ["example"]
            with self.assertRaises(ValueError):
                model.action(request)
            work.assert_not_called()
            model.action({**request, "apply_plan_id":"plan"})
            work.assert_called_once()
            self.assertIs(model.start_job, model.job)
            self.assertIsNotNone(model.use_id)

    def test_normal_exchange_demands_process_node_and_bytes_in_both_directions(self):
        api = runner.Controller(1, "fixture")
        good = dict(metadata={"processPath":runner.cfg.APP+"Contents/MacOS/Claude"},
                    chains=[runner.cfg.NODE], upload=10, download=4)
        for fields, want in (({},True), ({"metadata":{}},False), ({"chains":["direct"]},False),
                             ({"download":0},False), ({"upload":True},False)):
            with patch.object(api,"request",return_value={"connections":[dict(good,**fields)]}):
                self.assertEqual(api.desktop_exchange(),want)

    def test_user_launcher_requires_a_saved_pass_closed_test_and_one_fresh_signed_app(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        app = runner.TestDesktop()
        r = SimpleNamespace(keep_protected=True,persisted_pass=True,test_app_status="closed_owned",
                            use_phase="opening")
        with patch.object(app, "preflight") as check, patch.object(runner, "mac_claude_running", return_value=False), \
                patch.object(runner.time, "time_ns", return_value=10), patch.object(runner.time, "sleep"), \
                patch.object(runner.subprocess,"Popen",return_value=Mock(pid=120)) as spawn, \
                patch.object(runner.env,"pid_path",return_value=str(app.executable)):
            spawn.return_value.poll.return_value=None
            for key,value in (("keep_protected",False), ("persisted_pass",False), ("test_app_status","owned_wait"),
                              ("use_phase","blocked")):
                with patch.object(r,key,value):
                    self.assertEqual(app.open_for_use(r,20),"unconfirmed")
            self.assertEqual(app.open_for_use(r,10),"unconfirmed")
            spawn.assert_not_called()
            self.assertEqual(app.open_for_use(r,20),"owned")
            self.assertEqual(app.open_for_use(r,20),"unconfirmed")
            check.assert_called_once()
            spawn.assert_called_once()
            self.assertEqual(spawn.call_args.args[0],[str(app.executable)])

    def test_handoff_rechecks_identity_and_normal_mode_after_new_launch(self):
        from unittest.mock import Mock
        for indices,owned,want in (([3,3,3],"owned",True), ([3,3,4],"owned",False),
                                   ([3,3,3],"unconfirmed",False)):
            api, vpn = Mock(), Mock()
            with patch.object(runner.socket,"if_nametoindex",side_effect=indices,create=True), \
                    patch.object(runner, "mac_claude_running",side_effect=[False, True]), \
                    patch.object(runner, "private_pipe_reply",return_value={"app":owned}), \
                    patch.object(runner, "use_event") as events, patch("builtins.print"):
                self.assertIs(runner.enter_daily_session(api,"test",3,vpn),want)
                self.assertEqual(events.call_args.args[0],"ready" if want else "failed")
                self.assertEqual(api.require_mode.call_count, 3 if want else 2)
                api.drain_claude.assert_called_once()

    def test_fresh_live_signal_and_bound_stop_only(self):
        from unittest.mock import Mock
        model=runner.DashboardState()
        model.job=model.start_job={"status":"running","action":"protect","text":[]}
        model.session_child, model.session_control, model.active=Mock(), Mock(), True
        model.use_id="bound"
        record={"version":runner.VERSION,"workflow":"one_click","kind":"macos_desktop_progress",
                "checks":{"verify":{"status":"pass"}},"protection":{"started_utc":"now","phase":"ready"}}
        with patch.object(runner.platform,"system",return_value="Darwin"), \
                patch.object(model,"_start_receipt_report",return_value=record), \
                patch.object(runner.threading,"Thread") as send:
            self.assertIsNone(model.current_use(record))
            model.observe_use("ready")
            self.assertEqual(model.current_use(record)["phase"],"ready")
            self.assertEqual(model.current_use(None)["phase"],"unconfirmed")
            model.use_seen-=20
            self.assertEqual(model.current_use(record)["phase"],"unconfirmed")
            model.observe_use("heartbeat")
            self.assertEqual(model.current_use(record)["phase"],"ready")
            model.observe_use("blocked")
            self.assertEqual(model.current_use(record)["phase"],"blocked")
            for token in (None,"old"):
                with self.assertRaises(ValueError):
                    model.action(dict(action="stop",confirmed=True,protection_id=token))
            request=dict(action="stop",confirmed=True,protection_id="bound")
            model.action(request)
            with self.assertRaises(ValueError):
                model.action(request)
            send.assert_called_once()
            self.assertEqual(model.current_use(record)["phase"],"stopping")

    def test_vpn_checks_between_desktop_polls_do_not_starve_protection(self):
        """One slow route check must not silence all subsequent full checks."""
        from unittest.mock import Mock
        api, child, vpn, channel = Mock(), Mock(), Mock(), Mock()
        child.poll.return_value = None
        api.desktop_exchange.return_value = True
        now = [0.0]
        beats, checked = [], []

        def advance(seconds):
            now[0] += seconds

        def desktop():
            advance(.04)
            return now[0] < 40

        def overlay(tun):
            advance(.47)
            checked.append(now[0])

        def selector(*args):
            advance(.5)
            return [], [], []

        def signal(phase):
            if phase == "heartbeat":
                self.assertEqual(api.require_mode.call_count, len(checked))
                self.assertEqual(checked[-1], now[0])
                beats.append(now[0])

        vpn.check_owner.side_effect = lambda: advance(.06)
        vpn.check_overlay.side_effect = overlay
        with patch.object(runner.time, "monotonic", side_effect=lambda: now[0]), \
                patch.object(runner.socket, "if_nametoindex", return_value=7), \
                patch.object(runner, "mac_claude_running", side_effect=desktop), \
                patch.object(runner.select, "select", side_effect=selector), \
                patch.object(runner, "use_event", side_effect=signal), patch.object(runner, "step_event"):
            runner.serve(Mock(), child, api, None, "fixture", 7, vpn, channel, protected=True)
        self.assertEqual(checked, beats)
        self.assertGreaterEqual(len(beats), 8)
        self.assertLess(max(b-a for a,b in zip([0]+beats, beats+[now[0]])), 6)
        api.switch.assert_not_called()

    def test_failed_normal_mode_cannot_refresh_protection(self):
        from unittest.mock import Mock
        api, child, vpn, channel = Mock(), Mock(), Mock(), Mock()
        child.poll.return_value = None
        api.require_mode.side_effect = RuntimeError("not in normal mode")
        with patch.object(runner.time, "monotonic", side_effect=range(0, 100, 4)), \
                patch.object(runner.socket, "if_nametoindex", return_value=7), \
                patch.object(runner, "mac_claude_running", side_effect=[True, True, False, False]), \
                patch.object(runner.select, "select", return_value=([], [], [])), \
                patch.object(runner, "use_event") as signals, patch.object(runner, "step_event"), \
                patch("builtins.print"):
            runner.serve(Mock(), child, api, None, "fixture", 7, vpn, channel, protected=True)
        signals.assert_called_once_with("blocked")
        api.switch.assert_called_once_with(runner.cfg.TEST)
        api.drain_claude.assert_called_once()

    def test_no_exit_on_vpn_loss_and_no_force_quit_on_save_prompt(self):
        from unittest.mock import Mock, MagicMock
        child, api, vpn, channel = Mock(), Mock(), Mock(), Mock()
        child.poll.return_value=None
        peer=MagicMock()
        peer.makefile.return_value.__enter__.return_value.readline.return_value=b"stop\n"
        vpn.check_owner.side_effect=RuntimeError("gone")
        with patch.object(runner,"mac_claude_running",side_effect=[True,True,False,False]), \
                patch.object(runner,"receive_session_peer",return_value=peer), \
                patch.object(runner.select,"select",side_effect=[([channel],[],[]),([],[],[])]), \
                patch.object(runner,"private_pipe_reply",return_value={"app":"owned_wait"}), \
                patch.object(runner.time,"monotonic",side_effect=range(0,60,3)), \
                patch.object(runner,"use_event") as signals, patch.object(runner,"step_event"), patch("builtins.print"):
            self.assertIsNone(runner.serve(Mock(),child,api,None,"test",1,vpn,channel,protected=True))
        signals.assert_any_call("blocked")
        api.switch.assert_called_once_with(runner.cfg.TEST)
        api.drain_claude.assert_called_once()
        child.terminate.assert_not_called()
        peer.dup.assert_not_called()
        self.assertIn(b"FAIL",peer.sendall.call_args.args[0])

    def test_private_stop_requests_owned_quit_before_recovery(self):
        from unittest.mock import Mock, MagicMock
        api,child,channel,peer = Mock(),Mock(),Mock(),MagicMock()
        peer.makefile.return_value.__enter__.return_value.readline.return_value=b"stop\n"
        child.poll.return_value=None
        api.desktop_exchange.return_value=True
        with patch.object(runner,"mac_claude_running",side_effect=[True,False,False]), \
                patch.object(runner,"receive_session_peer",return_value=peer), \
                patch.object(runner.select,"select",return_value=([channel],[],[])), \
                patch.object(runner,"private_pipe_reply",return_value={"app":"closed_owned"}) as ack, \
                patch.object(runner,"use_event") as signals, patch.object(runner,"step_event") as events, \
                patch("builtins.print") as log:
            result=runner.serve(Mock(),child,api,None,"test",1,None,channel,protected=True)
        log.assert_called_once_with("CC-APP close-use",flush=True)
        ack.assert_called_once()
        signals.assert_called_once_with("connected")
        self.assertIs(result,peer.dup.return_value)
        events.assert_called_once_with("stop","started")
        child.terminate.assert_not_called()

    def test_dashboard_holds_controls_from_ready_through_live_progress_and_final(self):
        from unittest.mock import Mock
        channel,worker_end,child=Mock(),Mock(),Mock()
        channel.dup.return_value=contextlib.nullcontext(Mock())
        worker_end.fileno.return_value=9
        model=runner.DashboardState()
        model.job=model.start_job={"action":"protect","text":[],"status":"running","prompt":None}
        model.use_id="fixture"
        child.wait.return_value=0
        with tempfile.TemporaryDirectory() as folder, patch.object(runner,"ROOT",Path(folder).resolve()), \
                patch.object(runtime,"find_sing_box",return_value="test"), \
                patch.object(runner.platform,"system",return_value="Darwin"), \
                patch.object(runner.subprocess,"Popen",return_value=child) as spawn:
            p=model.logs()/"health-20261207T000000Z-case.json"
            record=dict(kind="macos_desktop_progress",workflow="one_click",version=runner.VERSION,
                        protection=dict(phase="ready",started_utc="fixture"),checks={"verify":{"status":"pass"}})
            p.write_text(json.dumps(record),encoding="utf-8")
            def lines():
                yield "READY — fixture"
                yield "CC-RECEIPT "+p.name
                self.assertNotIn("protection",model.state()["session"])
                yield "CC-USE ready"
                yield "CC-USE heartbeat"
                state=model.state()
                self.assertEqual(state["session"]["protection"],dict(phase="ready",id="fixture"))
                self.assertEqual(state["assessment_scope"],"pending")
                self.assertEqual(state["job"]["status"],"running")
                with patch.object(runner,"session_command",return_value=0) as request, \
                        patch.object(runner,"wait_for_claude_exit",side_effect=AssertionError("manual wait")):
                    model.run_child("stop",model.job)
                    self.assertEqual(request.call_args.args[1],"stop")
                record["kind"]="macos_desktop_execution"
                record["checks"]["stop"]={"status":"pass"}
                p.write_text(json.dumps(record),encoding="utf-8")
                yield "CC-RECEIPT "+p.name
            child.stdout=Mock()
            child.stdout.__iter__=lambda _:lines()
            model.run_page_process("protect",model.job,channel,worker_end)
            self.assertEqual(spawn.call_args.args[0][-4:],["--page-task","protect","--session-control-fd","9"])
            self.assertFalse(model.state()["session"]["active"])
            self.assertNotIn("protection",model.state()["session"])
            self.assertEqual(model.state()["assessment"]["checks"]["stop"]["status"],"pass")
            self.assertFalse(any(line.startswith("CC-USE") for line in model.job["text"]))

    def test_real_receipt_pipeline_single_auth_two_distinct_children_and_recovery(self):
        from unittest.mock import Mock
        fields = dict.fromkeys(runner.DesktopReceipt.capture_counts, 0)
        streams = [dict(fields,role=role,captured=1,samples=1,drops=0,control_seen=True,capture_ok=True)
                   for role in ("vpn_outer","vpn_inner","other_physical")]
        path=dict(native_result="answer",native_doh_on_tun=False,udp53_result="reply",udp53_hijack=True)
        def step(key,status,**extras):
            return "CC-STEP "+json.dumps(dict(step=key,status=status,**extras))
        lines=["READY — test",step("verify","started"), "CC-APP launch 100", step("verify","window_closed"),
               step("verify","sampled",streams=streams,claude_rejects=3,dns_seen=True,dns_path=path),
               "CC-APP inspect","CC-APP-LAUNCH owned",step("verify","pass"),"CC-APP finish",
               "CC-APP-RESULT closed_owned","CC-USE opening","CC-APP use 200","CC-USE ready",
               "CC-USE connected","CC-USE heartbeat","CC-USE heartbeat","CC-APP close-use",step("stop","started"),step("stop","pass")]
        worker=Mock(stdin=io.StringIO(),stdout=io.StringIO("\n".join(lines)+"\n"),returncode=0)
        worker.wait.return_value=0
        test,daily=Mock(),Mock()
        test.ownership.return_value=daily.open_for_use.return_value="owned"
        test.finish.return_value=daily.finish.return_value="closed_owned"
        channel=Mock()
        with tempfile.TemporaryDirectory() as temp, patch.object(runner,"ROOT",Path(temp).resolve()), \
                patch.object(runner.platform,"system",return_value="Darwin"), \
                patch.object(runner.os,"geteuid",return_value=501,create=True), \
                patch.object(runner,"TestDesktop",side_effect=[daily,test]), \
                patch.object(runner,"setup_nodes",return_value=0),patch.object(runner,"wait_for_claude_exit"), \
                patch.object(runner,"page_start_check"),contextlib.redirect_stdout(io.StringIO()), \
                patch.object(runtime,"native_admin_worker",return_value=contextlib.nullcontext(worker)) as auth:
            self.assertEqual(runner.page_task("protect",session_control=channel),0)
            auth.assert_called_once_with("protect",vpn_session=False,session_control=channel)
            test.finish.assert_called_once()
            daily.open_for_use.assert_called_once()
            daily.finish.assert_called_once()
            saved=json.loads(next((Path(temp)/"logs").glob("health-*.json")).read_bytes())
            self.assertEqual(saved["protection"]["phase"],"connected")
            self.assertTrue(saved["protection"]["exchange_utc"])
            self.assertEqual(saved["protection"]["checks"],2)
            self.assertIsNotNone(saved["protection"]["last_check_utc"])
            self.assertIsNotNone(saved["protection"]["max_interval_seconds"])
            self.assertEqual([saved["checks"][k]["status"] for k in ("verify","stop")],["pass","pass"])


class AutomaticWorkerLifecycleTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "macOS supervisor uses POSIX user identities")
    def test_worker_always_restores_after_success_or_rejected_evidence(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock, Mock
        for verdict, with_vpn, keep, use in ((True,False,False,False), (True,True,False,False),
                                              (False,True,False,False), (False,True,True,False),
                                              (True,True,True,False), (True,True,True,True)):
            with self.subTest(verdict=verdict, keep=keep, use=use), tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as st:
                def replace(owner,name,**opts):
                    return st.enter_context(patch.object(owner,name,**opts))
                net=Mock()
                net.poll.side_effect=lambda: 0 if net.terminate.called else None
                net.stdout=io.StringIO("")
                child=MagicMock()
                child.__enter__.return_value=net
                replace(runner.subprocess,"Popen",return_value=child)
                replace(runner,"STATE",new=Path(folder))
                replace(runner.cfg,"select_node",return_value={"server":"fixture.example"})
                replace(runner.cfg,"build",return_value={})
                replace(runner.cfg,"build_vpn",return_value={})
                vpn = Mock() if with_vpn else None
                dns_monitor = replace(runner.env, "NativeDNSLog")
                live = dns_monitor.return_value.__enter__.return_value
                replace(Path,"is_file",return_value=True)
                original_stat=Path.stat
                st.enter_context(patch.dict(os.environ,{"SUDO_UID":"501"}))
                def stat_path(path,*args,**kwargs):
                    return SimpleNamespace(st_uid=501) if str(path)=="/dev/console" else original_stat(path,*args,**kwargs)
                replace(Path,"stat",new=stat_path)
                import pwd
                replace(pwd,"getpwuid",return_value=SimpleNamespace(pw_name="fixture"))
                replace(runtime,"find_sing_box",return_value="fixture")
                replace(runner,"server_socket",return_value=contextlib.nullcontext(Mock()))
                baseline=replace(runner,"network_baseline",return_value=["fixture"])
                def interfaces():
                    if child.__enter__.called and not net.terminate.called:
                        return [(1, "fixture"), (9, "utun0")]
                    return [(1, "fixture")]
                replace(runner.socket,"if_nameindex",side_effect=interfaces)
                replace(runner.socket,"if_nametoindex",return_value=9)
                sock=MagicMock()
                sock.__enter__.return_value.getsockname.return_value=("127.0.0.1",12345)
                replace(runner.socket,"socket",return_value=sock)
                replace(runner,"Controller")
                replace(runner.env,"resolver_view",return_value="")
                replace(runner.env,"default_resolvers",return_value=[])
                replace(runner.env,"confirm_routes")
                replace(runner,"syntax_check")
                replace(runner,"Observations")
                replace(runner,"mac_claude_running",return_value=False)
                no_manual_launch=replace(runner,"launch_mac_claude",side_effect=AssertionError("unexpected manual launch"))
                run=replace(runner,"automatic_verify",return_value=verdict)
                events=replace(runner,"step_event")
                handoff=replace(runner,"enter_daily_session",return_value=use)
                original_serve=runner.serve
                def inspect_session(*args, **kwargs):
                    self.assertIs(args[1],net)
                    self.assertFalse(net.terminate.called)
                    self.assertEqual(bool(kwargs.get("protected")),use)
                    self.assertEqual(bool(kwargs.get("restore_when_idle")),not use)
                    with patch.object(runner.select,"select",return_value=([],[],[])), \
                            patch.object(runner.time,"monotonic",side_effect=range(0,200,2)):
                        return original_serve(*args, **kwargs)
                serving=replace(runner,"serve",side_effect=inspect_session)
                st.enter_context(contextlib.redirect_stdout(io.StringIO()))
                kwargs=dict(vpn=vpn,session_control=Mock(),auto_acceptance=True,keep_protected=keep)
                if verdict and (not keep or use):
                    runner.start({},**kwargs)
                else:
                    with self.assertRaisesRegex(RuntimeError,"已停止并核对恢复"):
                        runner.start({},**kwargs)
                serving.assert_called_once()
                self.assertEqual(handoff.call_count,int(keep and verdict))
                run.assert_called_once()
                self.assertIs(run.call_args.kwargs["dns_log"], live if with_vpn else None)
                if with_vpn:
                    live.mark_active.assert_called_once_with()
                    dns_monitor.return_value.__exit__.assert_called_once()
                else:
                    dns_monitor.assert_not_called()
                no_manual_launch.assert_not_called()
                self.assertEqual(baseline.call_count,2)
                net.terminate.assert_called_once()
                self.assertEqual(events.call_args_list[-1].args,("stop","pass"))


class FixRegressionTests(unittest.TestCase):
    def test_vpn_check_restored_ignores_ephemeral_port_and_unrelated_routes(self):
        from dataclasses import replace
        identity = runtime.VPNIdentity("utun14", 25, "10.0.0.2", 110)
        peer1 = runner.cfg.VpnPeer(32, "/fixture/vpn", "udp", "192.0.2.5", 41000, "198.51.100.9", 1194)
        peer2 = runner.cfg.VpnPeer(32, "/fixture/vpn", "udp", "192.0.2.5", 41005, "198.51.100.9", 1194)
        peer_diff = runner.cfg.VpnPeer(32, "/fixture/vpn", "udp", "192.0.2.5", 41005, "198.51.100.99", 1194)
        plan1 = runner.cfg.VpnPlan("utun14", "en0", (peer1,), ("1.0.0.0/8",), baseline_routes=(("10.0.0.0/24", "en0", "U"),))
        plan2 = replace(plan1, outer_peers=(peer2,), baseline_routes=(("10.0.0.0/24", "en0", "U"), ("169.254.0.0/16", "en0", "U")))
        plan_bad = replace(plan1, outer_peers=(peer_diff,))
        session = runner.VPNSession(identity, plan1, {}, "198.51.100.9")
        with patch.object(runtime, "require_vpn"), patch.object(runner, "ordinary_ipv4", return_value="198.51.100.9"), \
                patch.object(runner.cfg, "vpn_plan", return_value=plan2):
            session.check_restored()
        with patch.object(runtime, "require_vpn"), patch.object(runner, "ordinary_ipv4", return_value="198.51.100.9"), \
                patch.object(runner.cfg, "vpn_plan", return_value=plan_bad):
            with self.assertRaisesRegex(RuntimeError, "原 VPN"):
                session.check_restored()

    def test_windows_page_start_reuses_admitted_vpn_without_nodes_file(self):
        from unittest.mock import Mock
        vpn = runtime.WindowsVPN(
            name="TunnelA", guid="00000000-0000-4000-8000-000000000009", index=9, address="10.8.0.2",
            physical_indices=(3,), outer_addresses=(), tun_addresses=("172.19.0.1/30", "fdfe:dcba:9876::1/126"),
            resolvers=("10.8.0.1",), baseline_routes=(), baseline_dns=(), baseline_interfaces=(),
        )
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(runner, "ROOT", Path(folder)), \
                patch.object(runner.platform, "system", return_value="Windows"), \
                patch.object(runtime, "find_sing_box", return_value=Path("sing-box.exe")), \
                patch.object(runtime, "discover_nodes", return_value=([], [])), \
                patch.object(runtime, "win_vpn_discover", return_value=vpn) as discover, \
                patch.object(runtime, "win_vpn_verify_egress", return_value=True) as verify_egress, \
                patch.object(runner, "page_start_check") as precheck, \
                patch.object(runner, "windows_run", return_value=0) as start, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(runner.page_task("start"), 0)
        discover.assert_called_once()
        verify_egress.assert_called_once_with(vpn)
        precheck.assert_called_once_with()
        start.assert_called_once_with("start", vpn=vpn)

    def test_read_win_vpn_payload_verifies_exact_snapshot(self):
        from dataclasses import asdict
        vpn = runtime.WindowsVPN(
            name="TunnelA", guid="00000000-0000-4000-8000-000000000009", index=9, address="10.8.0.2",
            physical_indices=(3,), outer_addresses=(), tun_addresses=("172.19.0.1/30", "fdfe:dcba:9876::1/126"),
            resolvers=("10.8.0.1",), baseline_routes=((9, "0.0.0.0/1", "0.0.0.0", 2),),
            baseline_dns=(), baseline_interfaces=(),
        )
        raw = json.dumps(asdict(vpn))
        with patch.object(runtime, "win_vpn_discover", return_value=vpn):
            self.assertEqual(runner.read_win_vpn_payload(raw), vpn)
        tampered = json.dumps({**asdict(vpn), "address": "10.8.0.99"})
        with patch.object(runtime, "win_vpn_discover", return_value=vpn), \
                self.assertRaisesRegex(RuntimeError, "发生变化"):
            runner.read_win_vpn_payload(tampered)

        vpn_outer = runtime.WindowsVPN(
            name="TunnelA", guid="00000000-0000-4000-8000-000000000009", index=9, address="10.8.0.2",
            physical_indices=(3,), outer_addresses=("9.9.9.9",),
            tun_addresses=("172.19.0.1/30", "fdfe:dcba:9876::1/126"), resolvers=("10.8.0.1",),
            baseline_routes=(), baseline_dns=(), baseline_interfaces=(),
        )
        with patch.object(runtime, "win_vpn_discover", return_value=vpn_outer) as discover:
            self.assertEqual(runner.read_win_vpn_payload(json.dumps(asdict(vpn_outer))), vpn_outer)
        discover.assert_called_once_with(confirmed_outer=("9.9.9.9",))
        with self.assertRaisesRegex(ValueError, "外层地址"):
            runner.read_win_vpn_payload(json.dumps({**asdict(vpn_outer), "outer_addresses": ["192.168.1.5"]}))

    def test_windows_page_start_confirms_third_party_vpn_outer_routes(self):
        vpn_outer = runtime.WindowsVPN(
            name="OpenVPN", guid="00000000-0000-4000-8000-000000000009", index=9, address="10.8.0.2",
            physical_indices=(3,), outer_addresses=("9.9.9.9",),
            tun_addresses=("172.19.0.1/30", "fdfe:dcba:9876::1/126"), resolvers=("10.8.0.1",),
            baseline_routes=(), baseline_dns=(), baseline_interfaces=(),
        )
        pending = runtime.OuterRouteConfirmationRequired(("9.9.9.9",), "存在可能优先于项目 TUN 的公网路由")
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(runner, "ROOT", Path(folder)), \
                patch.object(runner.platform, "system", return_value="Windows"), \
                patch.object(runtime, "find_sing_box", return_value=Path("sing-box.exe")), \
                patch.object(runtime, "discover_nodes", return_value=([], [])), \
                patch.object(runtime, "win_connection_overview", return_value={"state": "full_unverified", "message": "ok", "can_preflight": False}):
            with patch.object(runtime, "win_vpn_discover", side_effect=[pending, vpn_outer]) as discover, \
                    patch("builtins.input", return_value="y"), \
                    contextlib.redirect_stdout(io.StringIO()):
                res = runner.setup_nodes(ready=True, offer_vpn=True, graphical=True)
            self.assertEqual(res, vpn_outer)
            self.assertEqual(discover.call_args_list[1].kwargs["confirmed_outer"], ("9.9.9.9",))

    def test_windows_setup_nodes_surfaces_vpn_failure_and_binding_mismatch(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(runner, "ROOT", Path(folder)), \
                patch.object(runner.platform, "system", return_value="Windows"), \
                patch.object(runtime, "find_sing_box", return_value=Path("sing-box.exe")), \
                patch.object(runtime, "discover_nodes", return_value=([], [])), \
                patch.object(runtime, "win_connection_overview",
                             return_value={"state": "full_unverified", "message": "ok", "can_preflight": False}):
            out = io.StringIO()
            with patch.object(runtime, "win_vpn_discover",
                              side_effect=RuntimeError("存在可能优先于项目 TUN 的公网路由")), \
                    contextlib.redirect_stdout(out):
                rc = runner.setup_nodes(ready=True, offer_vpn=True, graphical=True)
            self.assertEqual(rc, 1)
            self.assertIn("存在可能优先于项目 TUN 的公网路由", out.getvalue())
            self.assertIn("配置与隔离", out.getvalue())
            self.assertNotIn("「Claude 设置」", out.getvalue())

            pending = runtime.OuterRouteConfirmationRequired(
                ("9.9.9.9",), "need confirm",
                binding=("OpenVPN", "00000000-0000-4000-8000-000000000009", 9, "10.8.0.2", (3,), (("9.9.9.9", 3, "192.168.10.1"),)),
            )
            drifted = runtime.WindowsVPN(
                name="OtherVPN", guid="00000000-0000-4000-8000-000000000010", index=10, address="10.9.0.2",
                physical_indices=(3,), outer_addresses=("9.9.9.9",),
                tun_addresses=("172.19.0.1/30", "fdfe:dcba:9876::1/126"), resolvers=("10.8.0.1",),
                baseline_routes=(), baseline_dns=(), baseline_interfaces=(),
            )
            with patch.object(runtime, "win_vpn_discover", side_effect=[pending, drifted]), \
                    patch("builtins.input", return_value="y"), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    self.assertRaisesRegex(RuntimeError, "已中止复用"):
                runner.setup_nodes(ready=True, offer_vpn=True, graphical=True)

            hop_changed = runtime.WindowsVPN(
                name="OpenVPN", guid="00000000-0000-4000-8000-000000000009", index=9, address="10.8.0.2",
                physical_indices=(3,), outer_addresses=("9.9.9.9",),
                tun_addresses=("172.19.0.1/30", "fdfe:dcba:9876::1/126"), resolvers=("10.8.0.1",),
                baseline_routes=((3, "9.9.9.9/32", "192.168.10.254", 1),), baseline_dns=(), baseline_interfaces=(),
            )
            with patch.object(runtime, "win_vpn_discover", side_effect=[pending, hop_changed]), \
                    patch("builtins.input", return_value="y"), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    self.assertRaisesRegex(RuntimeError, "已中止复用"):
                runner.setup_nodes(ready=True, offer_vpn=True, graphical=True)
            with patch.object(runtime, "win_vpn_discover", side_effect=pending), \
                    patch("builtins.input", return_value="q"), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(runner.setup_nodes(ready=True, offer_vpn=True, graphical=True), 1)

    def test_dashboard_allows_manual_stop_while_acceptance_waits_for_exit(self):
        from unittest.mock import Mock
        model = runner.DashboardState()
        model.job = {"action": "acceptance", "status": "running", "text": [], "prompt": None, "last_error": ""}
        model.active = True
        model.session_control = Mock()
        with tempfile.TemporaryDirectory() as raw_folder:
            folder = Path(raw_folder).resolve()
            logs = folder / "logs"
            logs.mkdir()
            receipt = "health-20261207T000000Z-wait.json"
            (logs / receipt).write_text(json.dumps({
                "kind": "macos_desktop_progress",
                "version": runner.VERSION,
                "waiting_for_exit": False,
            }), encoding="utf-8")
            with patch.object(runner, "ROOT", folder), \
                    patch.object(runner.platform, "system", return_value="Darwin"):
                model.start_receipt = receipt
                with self.assertRaisesRegex(ValueError, "请先完成"):
                    model.action({"action": "verify", "confirmed": True})
                with self.assertRaisesRegex(ValueError, "请先完成"):
                    model.action({"action": "stop", "confirmed": True})
                (logs / receipt).write_text(json.dumps({
                    "kind": "macos_desktop_progress",
                    "version": runner.VERSION,
                    "waiting_for_exit": True,
                }), encoding="utf-8")
                with patch.object(runner.threading, "Thread") as th:
                    model.action({"action": "stop", "confirmed": True})
                    th.assert_called_once()

    def test_dashboard_html_primary_one_click_and_stop_gate(self):
        import re
        html = runner.DASHBOARD_HTML
        self.assertIn('id="session-acceptance"', html)
        self.assertIn('id="session-acceptance" data-action="protect"', html)
        self.assertIn("一键启动保护", html)
        self.assertIn("修复并启动保护", html)
        self.assertIn("仅验收并恢复", html)
        self.assertIn('id="protected-stop" data-action="stop"', html)
        self.assertIn("仅检测出口（不启隔离）", html)
        self.assertIn("waitingExit", html)
        self.assertNotIn("一键验收并恢复", html)
        sidebar = re.search(r'<aside class="primary".*?</aside>', html, re.S).group(0)
        nav_pages = re.findall(r'data-page="([^"]+)"', sidebar)
        self.assertEqual(nav_pages, ["overview", "ip", "claude", "history", "settings"])
        self.assertIn("routeAliases", html)

    def test_macos_stage_script_copies_clean_files_from_tcc_folder(self):
        import subprocess
        if sys.platform == "win32":
            self.skipTest("POSIX shell staging test")
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            fake_home = root / "home"
            downloads = fake_home / "Downloads" / "claude-care-oss"
            (downloads / "core").mkdir(parents=True)
            (downloads / "macos").mkdir(parents=True)
            (downloads / "logs").mkdir(parents=True)
            (downloads / "core" / "runner.py").write_text('VERSION = "9.9.9-test"\n', encoding="utf-8")
            (downloads / "nodes.json").write_text('{"secret":"local"}\n', encoding="utf-8")
            (downloads / "logs" / "private.json").write_text('{"secret":"log"}\n', encoding="utf-8")
            stage_src = (Path(__file__).resolve().parent.parent / "macos" / "_stage.sh").read_text(encoding="utf-8")
            (downloads / "macos" / "_stage.sh").write_text(stage_src, encoding="utf-8")
            probe = downloads / "macos" / "probe.command"
            probe.write_text('#!/bin/sh\nset -eu\n. "$(dirname "$0")/_stage.sh" "${1:-}"\npwd -P\n', encoding="utf-8")
            probe.chmod(0o755)
            staged = fake_home / "Library" / "Application Support" / "ClaudeCareOSS" / "9.9.9-test"
            (staged / "logs").mkdir(parents=True)
            (staged / "logs" / "existing.json").write_text("keep", encoding="utf-8")
            env = {**os.environ, "HOME": str(fake_home)}
            res = subprocess.run(["/bin/sh", str(probe)], capture_output=True, text=True, env=env, timeout=15, check=True)
            self.assertEqual(res.stdout.strip(), str(staged))
            self.assertTrue((staged / "core" / "runner.py").is_file())
            self.assertFalse((staged / "nodes.json").exists())
            self.assertFalse((staged / "logs" / "private.json").exists())
            self.assertEqual((staged / "logs" / "existing.json").read_text(encoding="utf-8"), "keep")

    def test_release_packager_excludes_private_artifacts_and_preserves_exec_bits(self):
        import importlib.util
        pkg_path = Path(__file__).resolve().parent.parent / "scripts" / "package_release.py"
        spec = importlib.util.spec_from_file_location("package_release", pkg_path)
        pkg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pkg)
        with tempfile.TemporaryDirectory() as raw:
            out = Path(raw).resolve() / "dist"
            mac_zip, src_zip = pkg.build_releases(Path(__file__).resolve().parent.parent, out)
            names = pkg.verify_archive(mac_zip, require_macos_exec=True)
            pkg.verify_archive(src_zip, require_macos_exec=False)
            self.assertTrue(any(n.endswith("macos/0-体检与一键优化.command") for n in names))
            self.assertTrue(any(n.endswith("macos/_stage.sh") for n in names))
            self.assertFalse(any("/logs/" in n or "/bin/" in n or n.endswith("/nodes.json") for n in names))

    def test_release_checks_inner_paths_and_refuses_private_literals(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("pack", Path(__file__).resolve().parents[1] /
                                                      "scripts" / "package_release.py")
        pkg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pkg)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve() / "logs" / "测试 发行"
            (root / "core").mkdir(parents=True)
            source = root / "core" / "runner.py"
            source.write_text('VERSION = "9.9.9"\n', encoding="utf-8")
            self.assertIn(Path("core/runner.py"), pkg.collect_release_files(root))
            for value in ("/" + "Users" + "/demo/private", "C:" + chr(92) + "Users" + chr(92) + "demo" + chr(92) + "private",
                          "-----BEGIN " + "PRIVATE KEY-----"):
                source.write_text('VERSION = "9.9.9"\n# ' + value, encoding="utf-8")
                with self.assertRaises(ValueError):
                    pkg.build_releases(root, root / "out")
                self.assertFalse(list((root / "out").glob("*.zip")))

    def test_release_packager_and_stage_reject_symlinks_and_duplicate_entries(self):
        import importlib.util, subprocess, zipfile
        pkg_path = Path(__file__).resolve().parent.parent / "scripts" / "package_release.py"
        spec = importlib.util.spec_from_file_location("package_release", pkg_path)
        pkg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pkg)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            (root / "core").mkdir()
            (root / "macos").mkdir()
            (root / "core" / "runner.py").write_text('VERSION = "9.9.9"\n', encoding="utf-8")
            (root / "macos" / "_stage.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            outside = root / "secret.txt"
            outside.write_text("leak", encoding="utf-8")
            dup_zip = root / "dup.zip"
            with zipfile.ZipFile(dup_zip, "w") as zf:
                zf.writestr("claude-care-oss/LICENSE", "a")
                zf.writestr("claude-care-oss/LICENSE", "b")
            with self.assertRaisesRegex(ValueError, "重复"):
                pkg.verify_archive(dup_zip)
            try:
                (root / "core" / "evil.py").symlink_to(outside)
            except OSError:
                return
            with self.assertRaisesRegex(ValueError, "符号链接"):
                pkg.collect_release_files(root)

            if sys.platform == "win32":
                return
            fake_home = root / "home"
            downloads = fake_home / "Downloads" / "pkg"
            (downloads / "core").mkdir(parents=True)
            (downloads / "macos").mkdir(parents=True)
            (downloads / "core" / "runner.py").write_text('VERSION = "9.9.9-sym"\n', encoding="utf-8")
            (downloads / "README.md").write_text("changed top file\n", encoding="utf-8")
            (downloads / "core" / "link.py").symlink_to(outside)
            stage_src = (Path(__file__).resolve().parent.parent / "macos" / "_stage.sh").read_text(encoding="utf-8")
            (downloads / "macos" / "_stage.sh").write_text(stage_src, encoding="utf-8")
            probe = downloads / "macos" / "probe.command"
            probe.write_text('#!/bin/sh\nset -eu\n. "$(dirname "$0")/_stage.sh" "${1:-}"\n', encoding="utf-8")
            probe.chmod(0o755)
            res = subprocess.run(["/bin/sh", str(probe)], capture_output=True, text=True,
                                 env={**os.environ, "HOME": str(fake_home)}, timeout=15)
            self.assertNotEqual(res.returncode, 0)
