"""Offline IP, DNS and local health-report fixtures."""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
import env_check as env


class NativeDNSLogTests(unittest.TestCase):
    @staticmethod
    def event(offset=0, **changes):
        row = dict(eventType="logEvent", processImagePath="/usr/sbin/mDNSResponder",
                   processID=42, bootUUID="", threadID=14, eventMessage="fixture", machTimestamp=offset,
                   timestamp=f"2026-12-04 08:00:{offset:02d}.123456-0800")
        return {**row, **changes}

    def consume(self, rows, trailer=None, max_events=40000):
        observer = env.NativeDNSLog()
        observer.max_events = max_events
        payload = [b'Filtering the log data using "process filter"\n']
        payload.extend(json.dumps(row).encode() + b"\n" for row in rows)
        if trailer is None:
            trailer = {"finished": 1, "count": len(rows)}
        payload.extend((b"\n", json.dumps(trailer).encode()+b"\n"))
        observer.proc = Mock(stdout=io.BytesIO(b"".join(payload)), returncode=0)
        observer.proc.poll.return_value = 0
        observer.reader = Mock()
        observer.reader.is_alive.return_value = False
        observer.state = "log_incomplete"
        with patch.object(env.time, "time", return_value=1):
            observer._consume()
        return observer

    def test_reader_clips_to_confirmed_overlay_start_end_and_query_context(self):
        observer = self.consume([self.event(i) for i in (0, 10, 2, 5, 20, 26, 23)])
        self.assertEqual(observer.state, "ok")
        origin = observer.records[0][0]
        observer.active_since, observer.active_until = origin+2, origin+23
        status, rows = observer.read(origin+17, origin+20)
        self.assertEqual(status, "ok")
        self.assertEqual([round(row[0]-origin) for row in rows], [2, 5, 10, 20])
        self.assertEqual(observer.read(origin+1, origin+20), ("log_incomplete", ()))
        observer.active_until = None
        self.assertEqual(observer.read(origin+17, origin+20), ("log_incomplete", ()))
        observer.__exit__()
        self.assertEqual(observer.records, [])

    def test_loss_daemon_replacement_footer_and_storage_limit_cannot_prove_path(self):
        first = self.event()
        for second in (self.event(2, eventType="lossEvent"), self.event(2, bootUUID="other-boot"),
                       self.event(2, processID=123), self.event(2, timestamp="invalid")):
            with self.subTest(second=second):
                self.assertEqual(self.consume([first, second]).state, "log_incomplete")
        self.assertEqual(self.consume([first], trailer={"finished": 1, "count": 2}).state, "log_incomplete")
        self.assertEqual(self.consume([first, self.event(2)], max_events=1).state, "log_limit")

    def test_inconsistent_event_clocks_and_abnormal_exit_invalidate_a_complete_footer(self):
        for other in (self.event(3, machTimestamp=0, threadID=72), self.event(3, machTimestamp=1)):
            events = [self.event(0), other] if other["machTimestamp"] == 0 else [self.event(0, machTimestamp=2), other]
            observer = self.consume(events)
            origin = observer.records[0][0]
            observer.active_since, observer.active_until = origin, origin+5
            self.assertEqual(observer.read(origin+1, origin+4), ("log_incomplete", ()))
        observer = self.consume([self.event(0)])
        observer.proc.returncode = -9
        self.assertEqual(observer.read(1, 2), ("log_incomplete", ()))

    def test_sub_millisecond_jitter_with_increasing_mach_clock_is_accepted(self):
        first = self.event(2, machTimestamp=100, timestamp="2026-12-04 08:00:02.000500-0800")
        second = self.event(2, machTimestamp=101, timestamp="2026-12-04 08:00:02.000200-0800")
        observer = self.consume([first, second])
        origin = observer.records[0][0]
        observer.active_since, observer.active_until = origin - 1, origin + 5
        status, rows = observer.read(origin, origin + 2)
        self.assertEqual(status, "ok")
        self.assertEqual(len(rows), 2)


class Port53ProbeTests(unittest.TestCase):
    name = "care-abc.example.com"
    question = b"\x08care-abc\x07example\x03com\x00\x00\x01\x00\x01"

    def reply(self, query, flags=0x8183, answers=0, data=b""):
        return query[:2] + env.struct.pack("!5H", flags, 1, answers, 0, 0) + query[12:] + data

    def test_response_requires_challenge_flags_question_and_complete_records(self):
        query = env.struct.pack("!6H", 123, 0x100, 1, 0, 0, 0) + self.question
        a = b"\xc0\x0c" + env.struct.pack("!HHIH4s", 1, 1, 32, 4, bytes([192, 0, 2, 1]))
        nodata = self.reply(query)
        good = self.reply(query, 0x8180, 1, a)
        for packet in (nodata, self.reply(query, 0x8180), good, good.replace(b"care", b"CARE")):
            self.assertTrue(env._matches_dns_reply(packet, query))
        for packet in (query, nodata[:2], b"\x02\x00" + nodata[2:], nodata.replace(b"abc", b"def"),
                       nodata[:-1], nodata[:-2] + b"\x00\x02", self.reply(query, 0x8182),
                       self.reply(query, 0x8983), self.reply(query, 0x8383), self.reply(query, 0x81c3),
                       nodata[:5] + b"\x02" + nodata[6:], good[:-1], good + b"x",
                       self.reply(query, 0x8180, 2, a), good.replace(b"\xc0\x0c", b"\xc0\xff"),
                       good.replace(b"\xc0\x0c", b"\xc0" + bytes([len(query)])),
                       good.replace(b"\x00\x04\xc0", b"\x00\x03\xc0"),
                       self.reply(query, 0x8180, 1, b"\x00" + env.struct.pack("!HHIH", 41, 512, 1 << 24, 0))):
            with self.subTest(packet=packet):
                self.assertFalse(env._matches_dns_reply(packet, query))

    def test_selects_current_numeric_v6_resolver_only_over_confirmed_interface(self):
        from unittest.mock import MagicMock
        sock = MagicMock()
        sock.recv.side_effect = lambda size: self.reply(sock.send.call_args.args[0])
        factory = Mock(return_value=contextlib.nullcontext(sock))
        with patch.object(env, "resolver_view", return_value="resolver #1\n nameserver[0] : 2001:db8::53"), \
                patch.object(env.socket, "if_nametoindex", return_value=8), \
                patch.object(env, "read_cmd", return_value=" interface: utun8\n flags: <UP>\n") as route, \
                patch.object(env.socket, "socket", factory):
            self.assertEqual(env.port53_probe(self.name, "utun8"), "reply")
        self.assertEqual(factory.call_args.args, (env.socket.AF_INET6, env.socket.SOCK_DGRAM))
        self.assertTrue(all(c.args == ("/sbin/route", "-n", "get", "-inet6", "2001:db8::53")
                            for c in route.call_args_list))
        self.assertGreaterEqual(route.call_count, 2)
        sock.connect.assert_called_once_with(("2001:db8::53", 53))
        sock.setsockopt.assert_not_called()
        sock.bind.assert_not_called()

    def test_wrong_route_no_send_timeout_bounded_and_malformed_reply_fails(self):
        from unittest.mock import MagicMock
        address = env.ipaddress.IPv4Address("192.0.2.53")
        for checks, outcome, expected, sends in [
                ([False], b"", "route_mismatch", 0),
                ([True, False], b"", "route_mismatch", 0),
                ([True, True, False], b"", "route_mismatch", 1),
                ([True, True, True], env.socket.timeout(), "timeout", 2),
                ([True, True, True], b"mismatch", "invalid_reply", 1),
                ([True, True], OSError("private"), "source_error", 1)]:
            with self.subTest(expected=expected, checks=checks):
                sock = MagicMock()
                if isinstance(outcome, BaseException):
                    sock.recv.side_effect = outcome
                else:
                    sock.recv.return_value = outcome
                with patch.object(env.socket, "socket", return_value=contextlib.nullcontext(sock)):
                    result = env._port53_exchange(self.name, address, 53, Mock(side_effect=checks))
                self.assertEqual((result, sock.send.call_count), (expected, sends))
        with patch.object(env, "resolver_view", return_value="resolver #1\n nameserver[0] : 127.0.0.1"), \
                patch.object(env.socket, "if_nametoindex", return_value=8), \
                patch.object(env.socket, "socket", side_effect=AssertionError):
            self.assertEqual(env.port53_probe(self.name, "utun8"), "route_mismatch")

    def test_loopback_challenge_and_reply_on_ephemeral_port(self):
        with env.socket.socket(env.socket.AF_INET, env.socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            server.settimeout(2)
            captured = []
            def respond():
                data, src = server.recvfrom(512)
                captured.append(data)
                server.sendto(self.reply(data), src)
            worker = env.threading.Thread(target=respond, daemon=True)
            worker.start()
            res = env._port53_exchange(self.name, env.ipaddress.IPv4Address("127.0.0.1"),
                                       server.getsockname()[1], lambda: True)
            worker.join(2)
        self.assertEqual(res, "reply")
        self.assertFalse(worker.is_alive())
        self.assertEqual(captured[0][12:], self.question)

    def test_real_sing_box_hijacks_loopback_dns_and_matches_only_exact_probes(self):
        import queue
        import re
        import secrets
        import socketserver
        import subprocess
        import threading
        import runner

        try:
            exe = env.binary()
        except ValueError:
            self.skipTest("未安装 sing-box")
        native, wire = ("care-" + secrets.token_hex(12) + ".example.test" for _ in range(2))
        def question(name):
            return b"".join(bytes([len(s)]) + s.encode("ascii") for s in name.split(".")) + b"\x00\x00\x01\x00\x01"
        answers = {question(native): 0x8180, question(wire): 0x8183}  # NOERROR/NODATA and NXDOMAIN
        received = set()
        class LocalDNS(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                for q, flags in answers.items():
                    if data[12:].startswith(q):
                        received.add(q)
                        sock.sendto(data[:2] + env.struct.pack("!5H", flags, 1, 0, 0, 0) + q, self.client_address)
                        return

        with socketserver.UDPServer(("127.0.0.1", 0), LocalDNS) as upstream, \
                tempfile.TemporaryDirectory(prefix="DNS 回环 ") as work:
            port = upstream.server_address[1]
            node = {"type": "http", "tag": "fixture", "server": "127.0.0.1", "server_port": port}
            config = env.config_builder.build({"active": "fixture", "outbounds": [node]}, env.config_builder.TEST,
                                              "Windows" if os.name == "nt" else "Darwin", 9080, secrets.token_hex(32))
            # Both the destination and all resolvers stay inside the fixture, even if routing regresses.
            # The production inbound's tag and DNS sniff/hijack rules apply on this high UDP port.
            config["inbounds"] = [{"type": "direct", "tag": "isolated", "listen": "127.0.0.1", "listen_port": 0,
                                   "network": "udp", "override_address": "127.0.0.1", "override_port": port}]
            config["dns"]["servers"] = [{"type": "udp", "tag": s["tag"], "server": "127.0.0.1", "server_port": port}
                                        for s in config["dns"]["servers"]]
            config["experimental"]["clash_api"]["external_controller"] = "127.0.0.1:0"
            config["route"]["auto_detect_interface"] = False
            path = Path(work) / "fixture.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            lines, ports = [], queue.Queue()
            def read_log(stream):
                with stream:
                    for line in stream:
                        lines.append(line)
                        text = re.sub(r"\x1b\[[0-9;]*m", "", line)
                        found = re.search(r"inbound/direct\[isolated\]: udp server started at 127\.0\.0\.1:(\d+)\s*$", text)
                        if found:
                            ports.put(int(found[1]))
                ports.put(None)

            daemon = threading.Thread(target=upstream.serve_forever, kwargs={"poll_interval": 0.05})
            daemon.start()
            try:
                with subprocess.Popen([str(exe), "run", "-c", str(path)], cwd=work, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      text=True, encoding="utf-8", errors="replace") as proc:
                    reader = threading.Thread(target=read_log, args=(proc.stdout,))
                    reader.start()
                    try:
                        listener = ports.get(timeout=6)
                        self.assertIsNotNone(listener, "sing-box 启动失败\n" + "".join(lines[-5:]))
                        for name in (native, wire):
                            self.assertEqual(env._port53_exchange(name, env.ipaddress.IPv4Address("127.0.0.1"),
                                                                 listener, lambda: True), "reply")
                    finally:
                        if proc.poll() is None:
                            proc.terminate()
                        try:
                            proc.wait(timeout=4)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait(timeout=4)
                        reader.join(timeout=4)
                    self.assertFalse(reader.is_alive())
            finally:
                upstream.shutdown()
                daemon.join(timeout=3)
        self.assertEqual(received, set(answers))
        for expected, seen in ((wire, True), ("different-" + wire, False)):
            obs = runner.Observations(config)
            obs.begin_dns(native, expected)
            obs.read(io.StringIO("".join(lines)))
            self.assertTrue(obs.dns_seen.is_set())
            self.assertEqual(obs.wire_dns_seen.is_set(), seen)


class NativeDoHPathTests(unittest.TestCase):
    def setUp(self):
        task = "Task <00000000-0000-0000-0000-000000000001>.<1>"
        self.socket = "[C7.1.1 host:443 ready socket-flow (satisfied, viable, interface: utun9, dns)]"
        self.lines = [
            "[R8] DNSServiceGetAddrInfo START -- hostname: <private>, protocols: 1, flags: 0x1000, interface index: 0, client pid: 11 (dns-sd), name hash: test",
            "[R8->Q41] Question assigned DNS service 1",
            "[Q41] Querier session event -- type: ready, error: 0/0x0 noErr",
            task + " resuming, timeouts(60.0)",
            "[Q41] Sent 128-byte query #1 to peer over HTTPS via any/0 -- counts: 1/0/0/1, query IN A?",
            "[C7 host:443 ready parent-flow (satisfied, interface: utun8, ipv4, dns)]",
            self.socket,
            task + " now using Connection 7",
            task + " sent request, body N 0",
            task + " received response, status 200 content K",
            task + " done using Connection 7",
            self.socket,
            task + " summary for task success {response_status=200, connection=7, cache_hit=false}",
            "[Q41] Received acceptable 468-byte response from peer over HTTPS via any/0 -- flags: 0x8180 (R/Query, RD, RA, NoError), counts: 1/0/1/1, query IN A?",
            "[R8->Q41] DNSServiceGetAddrInfo result -- event: add, expired: no, ifindex: 0, type: A, rdata: <private>",
        ]

    def matches(self, lines, interface="utun9"):
        return env._native_doh_match([(17, message) for message in lines], 11, interface)

    def test_proves_only_the_concrete_socket_not_the_parent_vpn_policy(self):
        self.assertTrue(self.matches(self.lines))
        self.assertFalse(self.matches(self.lines, interface="utun8"))
        self.assertFalse(self.matches([s.replace("ready socket-flow", "ready parent-flow") for s in self.lines]))

    def test_incomplete_ambiguous_or_changed_transactions_are_unverified(self):
        for index in (0, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14):
            with self.subTest(missing=index):
                self.assertFalse(self.matches(self.lines[:index] + self.lines[index+1:]))
        for index, old, new in [
                (0, "11 (dns-sd)", "12 (dns-sd)"), (0, "protocols: 1", "protocols: 0"),
                (1, "R8->Q41", "R9->Q41"), (4, "HTTPS", "UDP"), (4, "peer", "<private>"),
                (6, "utun9", "en0"), (11, "C7.1.1", "C7.2"), (9, "200", "500"),
                (12, "cache_hit=false", "cache_hit=true"), (13, "query IN", "other IN"),
                (13, "NoError", "ServFail"), (14, "expired: no", "expired: yes")]:
            lines = self.lines.copy()
            lines[index] = lines[index].replace(old, new)
            with self.subTest(changed=index, value=new):
                self.assertFalse(self.matches(lines))
        for extra in ("[Q7] Sent 80-byte query #1 over HTTPS", "Task <private>.<3> received response, status 200"):
            self.assertFalse(self.matches(self.lines[:9] + [extra] + self.lines[9:]))
        threads = [(i if i == 3 else 17, msg) for i, msg in enumerate(self.lines)]
        self.assertFalse(env._native_doh_match(threads, 11, "utun9"))

    def test_overlong_or_invalid_request_never_reads_system_logs(self):
        with patch.object(env.platform, "system", return_value="Darwin"), patch.object(env.subprocess, "Popen") as spawn:
            for args in ((1, 20, 20, "utun1"), (1, 20, 52, "utun1"), (None, 20, 22, "utun1"),
                         (1, 20, 22, "en0"), (1, float("nan"), 22, "utun1")):
                self.assertFalse(env.native_doh_path(*args))
            spawn.assert_not_called()

    def activity_events(self):
        activity = "00000000-0000-0000-0000-000000000002"
        label = f"<nw_activity 33:1 [{activity}] (reporting strategy default)>"
        task = self.lines[3].split(" resuming,")[0]
        # CFNetwork can report socket state on the first and last HTTP/2
        # activities only. Both observations here occur inside the probe.
        events = [self.socket, *self.lines[:3], "Activated " + label,
                  self.lines[3] + " activity(" + activity + ")", self.lines[4], self.lines[7],
                  "[C7] event: client:start_activity @1s, activity " + label, self.lines[8],
                  "[Q99] Sent 128-byte query #1 over HTTPS", "Task <other>.<2> sent request,",
                  self.lines[9], self.lines[10], "[C7] event: client:end_activity @2s, activity " + label,
                  self.lines[12], task + " finished successfully",
                  label[:-1] + " complete (reason success)> complete with reason 2 (success), duration 250ms",
                  self.lines[13], self.lines[14], self.socket]
        return events, activity

    def test_multiplexed_tasks_require_an_unambiguous_activity_and_a_stable_socket(self):
        events, activity = self.activity_events()
        self.assertTrue(self.matches(events))
        for i in (0, 4, 8, 14, 16, 17, 20):
            with self.subTest(missing=i):
                self.assertFalse(self.matches(events[:i] + events[i + 1:]))
        for i, extra in ((6, "Task <other>.<2> resuming, timeouts(1)"),
                         (6, "[Q99] Querier session event -- type: ready"),
                         (18, "[Q99] Received response"),
                         (18, "Task <other>.<2> finished successfully"),
                         (12, self.socket.replace("utun9", "en0")),
                         (12, self.socket.replace("C7.1.1", "C7.1.2")),
                         (12, "[C7] event: client:path_changed"),
                         (12, "[C7.1.1:1] connection disconnected")):
            with self.subTest(position=i, extra=extra):
                self.assertFalse(self.matches(events[:i] + [extra] + events[i:]))
        for i in (5, 8, 14, 17):
            altered = events.copy()
            altered[i] = altered[i].replace(activity, "11111111-1111-1111-1111-111111111111")
            self.assertFalse(self.matches(altered))


    def test_reused_task_without_debug_ready_needs_two_explicit_socket_witnesses(self):
        # The macOS releases in the two receipts retain the activity/task
        # callbacks at info level even when the debug "ready" record is absent.
        rows, _ = self.activity_events()
        rows[15] = rows[15].replace("cache_hit=false", "reused=1, cache_hit=false")
        del rows[3]  # remove the debug ready marker
        def verdict(messages, first=1, last=None):
            stamps = [(float(i), 17, text) for i, text in enumerate(messages)]
            return env._doh_records_status(stamps, 11, first, len(messages) - 2 if last is None else last, "utun9")
        self.assertEqual(verdict(rows), "tun_doh")
        # A historical snapshot, the post-response idle bit, and a socket
        # belonging to another TLS connection cannot substitute for a witness.
        for missing in ([], ["connection_idle is true"], [self.socket.replace("C7.", "C8.")]):
            self.assertEqual(verdict(rows[:-1] + missing, last=len(rows)-2), "socket_after_missing")
        wrong = [line.replace("interface: utun9", "interface: en0") for line in rows]
        self.assertEqual(verdict(wrong), "interface_mismatch")
        self.assertEqual(verdict(rows[:-1] + [wrong[-1]]), "path_changed")
        self.assertEqual(verdict(rows[:-1] + [rows[-1].replace("host:443", "other:443")]), "path_changed")
        self.assertNotEqual(verdict([line.replace("host:443", "<private>:443") for line in rows]), "tun_doh")
        self.assertEqual(verdict(rows[:-1] + [self.socket.replace("C7.1.1", "C7.2")]), "ambiguous")
        for old, new in (("reused=1", "reused=0"), ("cache_hit=false", "cache_hit=true"),
                         ("[C7] event: client:end_activity", "[C8] event: client:end_activity")):
            self.assertNotEqual(verdict([line.replace(old, new) for line in rows]), "tun_doh")
        for i in (4, 5, 16, 17):  # interleave dispatch or delivery on the same thread
            self.assertNotEqual(verdict(rows[:i] + ["Task <another>.<1> finished successfully"] + rows[i:]), "tun_doh")
        self.assertNotEqual(verdict(rows, first=2), "tun_doh")  # request START before the probe
        self.assertNotEqual(verdict(rows, last=len(rows)-3), "tun_doh")  # A result outside the probe
        self.assertEqual(verdict(rows[:-1] + ["[C7.1.1:0] path_changed", rows[-1]]), "path_changed")

    def test_metrics_only_cfnetwork_exchange_needs_real_bytes_on_the_identical_socket(self):
        events, _ = self.activity_events()
        task = self.lines[3].split(" resuming,")[0]
        base = []
        metrics = ("request_bytes=161,response_bytes=495,request_start_ms=1,request_duration_ms=2,"
                   "response_start_ms=100,response_duration_ms=3,transaction_duration_ms=104")
        for line in events:
            if line.startswith(task + " sent request,") or line.startswith(task + " received response,"):
                continue
            if line.startswith(task + " done using Connection"):
                base.append(task + " response ended")
            base.append(line.replace("cache_hit=false}", "cache_hit=false," + metrics + "}"))
        self.assertTrue(self.matches(base))
        for old, new in (("request_bytes=161", "request_bytes=0"), ("response_bytes=495", "response_bytes=0"),
                         ("request_bytes=161", "request_bytes=-1"), ("response_status=200", "response_status=500"),
                         ("response_bytes=495", "response_bytes=495,response_bytes=0"),
                         ("response_bytes=495", "unused=495"), ("response_start_ms=100", "response_start_ms=0"),
                         ("response_duration_ms=3", "response_duration_ms=3000"), ("cache_hit=false", "cache_hit=true"),
                         ("response ended", "finishing"), ("connection=7", "connection=9"),
                         ("event: client:end_activity", "other"), ("event: client:start_activity", "other")):
            with self.subTest(old=old, new=new):
                self.assertFalse(self.matches([line.replace(old, new) for line in base]))
        done = base.index(task + " done using Connection 7")
        for bad in (" received response, status 500", " sent request,", " failed with error 1"):
            self.assertFalse(self.matches(base[:done] + [task + bad] + base[done:]))
        no_last = base[:-1]
        end = no_last.index(task + " response ended")
        self.assertFalse(self.matches(no_last[:end] + [self.socket] + no_last[end:]))
        cleanup = "[C7.1.1:1] network flow disconnected"
        self.assertTrue(self.matches(no_last[:done] + [self.socket, cleanup] + no_last[done:]))
        self.assertFalse(self.matches(no_last[:done] + [cleanup, self.socket] + no_last[done:]))
        unregister = "nw_endpoint_handler_unregister_context " + self.socket + " unregistering protocol by disconnecting"
        self.assertEqual(env._native_doh_status([(17, m) for m in no_last[:done] + [unregister] + no_last[done:]],
                                                11, "utun9"), "socket_after_missing")
        self.assertFalse(self.matches(no_last[:done] + [unregister, self.socket] + no_last[done:]))
        self.assertEqual(env._native_doh_status([(17, m) for m in
                                                no_last[:end] + [unregister, self.socket] + no_last[end:]],
                                                11, "utun9"), "path_changed")
        self.assertFalse(self.matches([line.replace("C7.1.1", "C9.1.1") for line in base]))

    def test_partial_source_preserves_only_attributed_in_flight_contradictions(self):
        status = lambda lines: env._native_doh_status([(17, line) for line in lines], 11, "utun9")
        lines = [line for line in self.lines if line != self.socket]
        write = next(i for i, line in enumerate(lines) if " sent request," in line)
        wrong = self.socket.replace("utun9", "en0")
        def insert(position, msg):
            return lines[:position] + [msg] + lines[position:]
        self.assertEqual(status(insert(write, wrong)), "socket_after_missing")
        self.assertEqual(status(insert(write + 1, wrong)), "interface_mismatch")
        self.assertEqual(status(insert(write + 1, wrong.replace("C7.1.1", "C8.1.1"))), "socket_unconfirmed")
        self.assertEqual(status(insert(write + 1, "[C7] event: client:path_changed")), "path_changed")
        self.assertEqual(status(insert(write + 1, "[C8] event: client:path_changed")), "socket_unconfirmed")
        self.assertEqual(status(insert(write + 1, "[C7.9] event: flow:path_changed")), "socket_unconfirmed")
        self.assertNotEqual(status([line.replace("status 200", "status 500") for line in
                                    insert(write + 1, wrong)]), "interface_mismatch")

    def test_archive_requires_complete_footer_and_one_daemon_in_the_exact_window(self):
        from unittest.mock import MagicMock
        epoch = 1800000000
        stamp = env.datetime.datetime.fromtimestamp(epoch, env.datetime.timezone.utc).isoformat()
        records = [{"processImagePath":"/usr/sbin/mDNSResponder", "bootUUID":"boot", "processID":2,
                    "timestamp":stamp, "threadID":17, "eventMessage":message} for message in self.lines]
        def check(rows, footer=None, code=0):
            end = {"count":len(rows), "finished":1} if footer is None else footer
            stream = io.BytesIO(b"\n".join(json.dumps(x).encode() for x in [*rows, end]))
            proc = MagicMock()
            proc.__enter__.return_value = proc
            proc.stdout, proc.wait.return_value = stream, code
            with patch.object(env.subprocess, "Popen", return_value=proc):
                return env._archived_doh_status(11, epoch - 1, epoch + 1, "utun9")
        self.assertEqual(check(records), "tun_doh")
        self.assertEqual(check(records, {"count":0,"finished":1}), "log_incomplete")
        self.assertEqual(check(records, code=1), "log_unavailable")
        self.assertEqual(check(records + [{"eventType":"lossEvent"}]), "log_incomplete")
        self.assertEqual(check(records + [{**records[-1], "bootUUID":"another"}]), "ambiguous")
        self.assertEqual(check([]), "request_unconfirmed")

    def test_archive_lookback_attributes_reused_connection_from_tun_start(self):
        from unittest.mock import MagicMock
        epoch = 1800000000
        rows, _ = self.activity_events()
        rows[15] = rows[15].replace("cache_hit=false", "reused=1, cache_hit=false")
        del rows[3]  # remove debug ready marker; rely on activity + reused=1
        stamps = []
        # First socket-flow occurs 5 seconds before probe started (when TUN became active).
        for idx, msg in enumerate(rows):
            offset = -5 if idx == 0 else (idx * 0.05)
            ts = env.datetime.datetime.fromtimestamp(epoch + offset, env.datetime.timezone.utc).isoformat()
            stamps.append({"processImagePath": "/usr/sbin/mDNSResponder", "bootUUID": "boot", "processID": 2,
                           "timestamp": ts, "threadID": 17, "eventMessage": msg})
        end = {"count": len(stamps), "finished": 1}
        def run_show(lookback):
            stream = io.BytesIO(b"\n".join(json.dumps(x).encode() for x in [*stamps, end]))
            proc = MagicMock()
            proc.__enter__.return_value = proc
            proc.stdout, proc.wait.return_value = stream, 0
            with patch.object(env.subprocess, "Popen", return_value=proc):
                return env._archived_doh_status(11, epoch, epoch + 3, "utun9", lookback_since=lookback)
        self.assertEqual(run_show(None), "socket_before_missing")
        self.assertEqual(run_show(epoch - 8), "tun_doh")

    def test_incomplete_sources_never_combine_and_conflicts_override_proof(self):
        with patch.object(env.platform, "system", return_value="Darwin"), \
                patch.object(env, "_archived_doh_status") as archive, \
                patch.object(env, "_doh_records_status") as stream:
            live = Mock()
            live.read.return_value = ("ok", ())
            cases = (("tun_doh", "socket_after_missing", "tun_doh"),
                     ("log_limit", "tun_doh", "tun_doh"),
                     ("socket_before_missing", "socket_after_missing", "socket_after_missing"),
                     ("tun_doh", "interface_mismatch", "interface_mismatch"),
                     ("path_changed", "tun_doh", "path_changed"),
                     ("ambiguous", "tun_doh", "ambiguous"))
            for a, b, expected in cases:
                archive.return_value, stream.return_value = a, b
                sources = {}
                self.assertEqual(env.native_doh_evidence(11, 1, 5, "utun9", live=live, sources=sources), expected)
                self.assertEqual(sources, {"archive":a, "live":b})
            sources = {}
            self.assertEqual(env.native_doh_evidence(11, 1, 5, "utun9", sources=sources), "ambiguous")
            self.assertEqual(sources, {"archive":"ambiguous"})
            archive.return_value = "socket_after_missing"
            live.read.return_value = ("log_unavailable", ())
            self.assertEqual(env.native_doh_evidence(11, 1, 5, "utun9", live=live), "socket_after_missing")
            self.assertEqual(stream.call_count, len(cases))
            live.read.return_value = ("tun_doh", ())  # Collector reports source health only.
            self.assertEqual(env.native_doh_evidence(11, 1, 5, "utun9", live=live), "socket_after_missing")



class OrdinaryProbeTests(unittest.TestCase):
    def setUp(self):
        import runner
        self.r = runner
        self.obs = runner.Observations({"route": {"rules": [
            {"clash_mode":runner.cfg.TEST, "port":443, "action":"reject"},
            {"process_path_regex":[".+"], "invert":True, "action":"reject"}]}})
        self.source = "inbound/tun[isolated]: inbound connection from 198.51.100.2:51200"
        self.dest = "inbound/tun[isolated]: inbound connection to 192.0.2.2:443"

    def emit(self, messages):
        self.obs.read(io.StringIO("".join(f"DEBUG[0001] [{ident} 2ms] {body}\n" for ident, body in messages)))

    def test_exact_socket_and_rule_are_required(self):
        for event, expected in [
                ("router: match[1] !(process_path_regex=.+) => reject", "unknown_owner"),
                ("router: match[0] inbound=isolated => reject", "policy_reject"),
                ("connection: open connection to 192.0.2.2:443 using outbound/direct[direct]: connect failed", "outbound_error")]:
            with self.subTest(event=event), self.obs.ordinary_flow(51200, "192.0.2.2") as trace:
                self.emit([(7,self.source), (7,self.dest), (7,event)])
                self.assertTrue(trace.ready.is_set())
                self.assertEqual(trace.cause, expected)
        self.assertEqual(self.obs.traces, set())

    def test_reject_from_interleaved_connection_or_another_destination_ignored(self):
        reject = "router: match[1] !(process_path_regex=.+) => reject"
        for conflicting in ([(6,self.source.replace("51200","51201")), (6,self.dest), (6,reject)],
                            [(7,self.dest.replace("192.0.2.2","192.0.2.3")), (7,reject)],
                            [(7,self.dest), (8,reject)],
                            [(7,self.dest), (7,"connection: open connection to 192.0.2.9:443 using outbound/direct[direct]: error")]):
            with self.subTest(conflicting=conflicting), self.obs.ordinary_flow(51200, "192.0.2.2") as trace:
                self.emit([(7,self.source)] + conflicting)
                self.obs.read(io.StringIO("DEBUG[0001] router: pre-match[1] => reject\n"))
                self.assertIsNone(trace.cause)
        with self.obs.ordinary_flow(51200, "192.0.2.2") as trace:
            self.emit([(7,self.source), (8,self.source), (7,self.dest), (7,reject)])
            self.assertTrue(trace.ambiguous)
            self.assertIsNone(trace.cause)

    def test_ordinary_ipv4_uses_system_resolution_and_correlates_local_port(self):
        from unittest.mock import MagicMock
        r = self.r
        sock = MagicMock()
        sock.getsockname.return_value = ("0.0.0.0",51200)
        def reset(target):
            self.emit([(7,self.source), (7,self.dest.replace("192.0.2.2","1.1.1.1")),
                       (7,"router: match[1] !(process_path_regex=.+) => reject")])
            raise ConnectionResetError(54,"private error detail")
        sock.connect.side_effect = reset
        lookup = [(r.socket.AF_INET,r.socket.SOCK_STREAM,6,"",("1.1.1.1",443))]
        with patch.object(r.socket, "getaddrinfo", return_value=lookup) as resolve, \
                patch.object(r.socket, "socket", return_value=contextlib.nullcontext(sock)), \
                self.assertRaises(r.OrdinaryProbeError) as failed:
            r.ordinary_ipv4(self.obs)
        resolve.assert_called_once_with("api.ipify.org",443,r.socket.AF_INET,r.socket.SOCK_STREAM)
        sock.bind.assert_called_once_with(("0.0.0.0",0))
        sock.setsockopt.assert_not_called()
        self.assertEqual((failed.exception.cause, failed.exception.errno, failed.exception.stage),
                         ("unknown_owner",54,"connect"))
        self.assertNotIn("private error detail",str(failed.exception))
        self.assertNotIn("1.1.1.1",str(failed.exception))

    def test_certificate_failure_is_visible_and_does_not_fall_back(self):
        from unittest.mock import MagicMock
        r = self.r
        sock = MagicMock()
        context = Mock()
        context.wrap_socket.side_effect = r.ssl.SSLCertVerificationError(1,"private certificate detail")
        lookup = [(r.socket.AF_INET,r.socket.SOCK_STREAM,6,"",("1.1.1.1",443))]
        with patch.object(r.socket, "getaddrinfo", return_value=lookup), \
                patch.object(r.socket, "socket", return_value=contextlib.nullcontext(sock)), \
                patch.object(r.ssl, "create_default_context", return_value=context), \
                self.assertRaises(r.OrdinaryProbeError) as failed:
            r.ordinary_ipv4()
        context.wrap_socket.assert_called_once_with(sock,server_hostname="api.ipify.org")
        self.assertEqual((failed.exception.cause, failed.exception.stage), ("tls_error","tls"))


class AddressFamilyTests(unittest.TestCase):
    def endpoint(self, family, address):
        target = (address, 443, 0, 0) if family == env.socket.AF_INET6 else (address, 443)
        return [(family, env.socket.SOCK_STREAM, 6, "", target)]

    def test_ipv6_tls_observation_uses_pinned_family_and_checks_sni(self):
        from unittest.mock import MagicMock
        family = env.socket.AF_INET6
        records = self.endpoint(family, "2606:4700:4700::1111")
        tcp, tls, response = Mock(), Mock(), MagicMock()
        context = env.ssl.create_default_context()
        response.status = 200
        response.read.return_value = b'{"ip":"2606:4700:4700::1001"}'
        with patch.object(env.socket, "getaddrinfo", return_value=records) as dns, \
                patch.object(env.socket, "socket", return_value=contextlib.nullcontext(tcp)) as create, \
                patch.object(env.ssl, "create_default_context", return_value=context), \
                patch.object(context, "wrap_socket", return_value=contextlib.nullcontext(tls)) as wrap, \
                patch.object(env.http.client, "HTTPResponse", return_value=contextlib.nullcontext(response)):
            sample = env.address_family_probe(6)
        dns.assert_called_once_with("api6.ipify.org", 443, family, env.socket.SOCK_STREAM)
        create.assert_called_once_with(family, env.socket.SOCK_STREAM)
        tcp.connect.assert_called_once_with(records[0][-1])
        wrap.assert_called_once_with(tcp, server_hostname="api6.ipify.org")
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, env.ssl.CERT_REQUIRED)
        self.assertIn(b"Host: api6.ipify.org\r\n", tls.sendall.call_args.args[0])
        self.assertEqual((sample["status"], sample["ip"]), ("ok", "2606:4700:4700::1001"))
        self.assertIsNotNone(env.datetime.datetime.fromisoformat(sample["at_utc"]).tzinfo)

    def test_response_rejects_mismatched_nonpublic_and_mapped_addresses(self):
        for invalid in ("1.1.1.1", "::ffff:1.1.1.1", "::1", "fc00::1", "ff02::1", "2606:4700::1%en0"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                env._family_ip(invalid, 6)

    def test_rejected_requires_failed_connect_and_specific_target_route(self):
        records = self.endpoint(env.socket.AF_INET6, "2606:4700:4700::1111")
        for flags, result in (("UP,REJECT", "route_rejected"), ("UP,BLACKHOLE", "route_rejected"), ("UP", "unavailable")):
            tcp = Mock()
            tcp.connect.side_effect = ConnectionRefusedError()
            with self.subTest(flags=flags), patch.object(env.platform, "system", return_value="Darwin"), \
                    patch.object(env.socket, "getaddrinfo", return_value=records), \
                    patch.object(env.socket, "socket", return_value=contextlib.nullcontext(tcp)), \
                    patch.object(env.subprocess, "run", return_value=SimpleNamespace(
                        returncode=0, stdout=f" flags: <{flags}>\n")) as route:
                sample = env.address_family_probe(6)
                self.assertEqual(sample["status"], result)
                self.assertIsNone(sample["ip"])
                self.assertEqual(route.call_args.args[0], ["/sbin/route", "-n", "get", "-inet6", records[0][-1][0]])

    def test_no_address_timeout_and_temporary_dns_failure_remain_distinct(self):
        for value, status in ((env.socket.gaierror(env.socket.EAI_NONAME,"missing"),"no_address"),
                              (env.socket.gaierror(env.socket.EAI_AGAIN,"retry"),"unavailable"),
                              (env.socket.timeout(),"timeout")):
            with self.subTest(status=status), patch.object(env.socket,"getaddrinfo",side_effect=value):
                self.assertEqual(env.address_family_probe(6)["status"], status)

    def test_reuse_only_the_ipv4_observation_with_its_original_sample_time(self):
        raw = {"family":"IPv4","ip":"1.1.1.1","ip_source":"api64.ipify.org","ip_sampled_at_utc":"2026-01-01T13:00:00+00:00"}
        with patch.object(env, "address_family_probe", side_effect=lambda n: {"status":"timeout","family":n}) as probe, \
                patch.object(env, "claude_target_probe", return_value={"status":"unavailable"}):
            sample = env.egress_probes(raw)
            probe.assert_called_once_with(6)
            self.assertEqual(sample["ipv4"]["at_utc"], raw["ip_sampled_at_utc"])
            self.assertEqual(sample["ipv4"]["source"], raw["ip_source"])
            self.assertEqual(sample["ipv6"], {"status":"timeout","family":6})
            probe.reset_mock()
            sample = env.egress_probes({"family":"IPv6", "ip":"2606:4700:4700::1001"})
            self.assertCountEqual([call.args[0] for call in probe.call_args_list], [4,6])
            self.assertEqual(sample["ipv4"], {"status":"timeout","family":4})
            self.assertIsNone(sample["ipv6"].get("ip"))


class ProfileTests(unittest.TestCase):
    def test_exact_ip_metadata_and_family(self):
        with patch.object(env, "request_json", side_effect=[
            {"ip": "2606:4700:4700::1111"}, {"ip": "2606:4700:4700:0:0:0:0:1111", "org":"Cloudflare",
                                            "country":"US", "timezone":"America/Los_Angeles"}
        ]) as request:
            data = env.public_profile()
        self.assertEqual(request.call_args.args[0], "https://ipapi.co/2606:4700:4700::1111/json/")
        self.assertEqual((data["family"], data["country_code"], data["org"]), ("IPv6", "US", "Cloudflare"))

    def test_mismatched_geo_target_discarded(self):
        with patch.object(env, "request_json", side_effect=[{"ip":"1.1.1.1"}, {"ip":"8.8.8.8", "org":"Other"}]):
            profile = env.public_profile()
        self.assertEqual(profile["ip"], "1.1.1.1")
        self.assertIsNone(profile["org"])
        self.assertTrue(profile["errors"])

    def test_one_source_fallback_and_complete_outage(self):
        with patch.object(env, "request_json", side_effect=[OSError(), {"ip":"1.1.1.1"}]):
            self.assertEqual(env.public_profile()["ip_source"], "ipapi.co")
        with patch.object(env, "request_json", side_effect=OSError("offline")):
            profile = env.public_profile()
        self.assertIsNone(profile["ip"])
        self.assertEqual(len(profile["errors"]), 2)

    def test_reject_invalid_sample(self):
        for raw in (None, "127.0.0.1", "not-an-IP", "ff00::1"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                env.public_address(raw)


class RiskTests(unittest.TestCase):
    def test_positive_and_absent_signals(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for org, expected in [("Home Broadband Access","low"), ("Hosting Transit","high"),
                                  ("Coffee Networks","medium"), (None,"medium")]:
                with self.subTest(org=org):
                    self.assertEqual(env.assess_risk({"ip":"1.1.1.1", "org":org}, folder)["level"], expected)
            self.assertEqual(env.assess_risk({}, folder)["level"], "unknown")

    def test_cidr_list_wins_and_ipv6_outside_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "vpn-ipv4.txt").write_text("# local feed\n192.0.2.0/24 # example\n")
            a = env.assess_risk({"ip":"192.0.2.42", "org":"Residential ISP"}, d)
            self.assertEqual(a["level"], "high")
            self.assertIn("vpn-ipv4.txt", a["reasons"][0])
            self.assertEqual(env.assess_risk({"ip":"2001:db8::1"}, d)["level"], "medium")

    def test_broken_feed_does_not_grant_low_risk(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "datacenter-ipv4.txt").write_text("bad prefix\n")
            risk = env.assess_risk({"ip":"192.0.2.2", "org":"Residential Provider"}, d)
            self.assertEqual(risk["level"], "medium")
            self.assertTrue(any("不完整" in n for n in risk["notes"]))


class RegionAndDNSTests(unittest.TestCase):
    def test_country_conflict_and_multizone_country(self):
        with patch.object(env, "zone_countries", return_value={"CN"}):
            data = env.region_checks({"country_code":"US"}, "Asia/Shanghai", "zh-Hans-CN", "+0800")
            self.assertIn("冲突", data["timezone_check"])
            self.assertIn("冲突", data["locale_check"])
        with patch.object(env, "zone_countries", return_value={"US"}):
            data = env.region_checks({"timezone":"America/New_York", "country_code":"US"},
                                     "America/Los_Angeles", "es_US", "-0800")
            self.assertEqual(data["timezone_check"], "国家一致")
            self.assertEqual(data["locale_check"], "地区一致")

    def test_offset_only_and_unspecified_region(self):
        with patch.object(env, "zone_countries", return_value=set()):
            result = env.region_checks({"timezone":"Asia/Tokyo","utc_offset":"+0900","country_code":"JP"},
                                       "Eastern Standard Time", "en", "-0500")
        self.assertIn("偏移不同", result["timezone_check"])
        self.assertIn("未知", result["timezone_check"])
        self.assertEqual(result["locale_check"], "未知")

    def test_mac_resolver_path_evidence(self):
        with patch.object(env.platform, "system", return_value="Darwin"), \
             patch.object(env, "resolver_view", return_value="resolver #1\n nameserver[0] : 192.0.2.53\n"), \
             patch.object(env, "read_cmd", return_value=" interface: en7"):
            result = env.dns_check()
        self.assertIn("风险", result["assessment"])
        self.assertEqual(result["routes"], [{"server":"192.0.2.53","interface":"en7"}])

    def test_windows_resolver_route_abi_without_network(self):
        api = Mock()
        observed = []
        def route(address, index):
            observed.append(address.raw)
            index._obj.value = 7
            return 0
        def luid(index, target):
            self.assertEqual(index.value, 7)
            target._obj.value = (71 << 48) | 12345
            return 0
        api.GetBestInterfaceEx.side_effect = route
        api.ConvertInterfaceIndexToLuid.side_effect = luid
        with patch.object(env.ctypes, "windll", Mock(iphlpapi=api), create=True):
            v4 = env.windows_dns_route("192.0.2.53")
            v6 = env.windows_dns_route("fe80::1%7")
        self.assertEqual((v4["interface"], v6["if_type"]), (7, 71))
        self.assertEqual(observed[0][4:8], bytes([192, 0, 2, 53]))
        self.assertEqual(int.from_bytes(observed[1][24:28], sys.byteorder), 7)

    def test_windows_address_snapshot(self):
        with patch.object(env.platform, "system", return_value="Windows"), \
             patch.object(env, "read_cmd", side_effect=["DNS 192.0.2.53", "DNS 2001:db8::53"]), \
             patch.object(env, "windows_dns_route", side_effect=lambda s: {"server":s,"interface":7,"if_type":71}):
            result = env.dns_check()
        self.assertEqual(result["servers"], ["192.0.2.53", "2001:db8::53"])
        self.assertIn("风险", result["assessment"])


class NativeDNSProbeTests(unittest.TestCase):
    domain = "care-fixture.example.com"

    def reply(self, flags="2", host=None, address="0.0.0.0", suffix=" No Such Record"):
        return f"12:34:56.789 Add {flags} 0 {host or self.domain}. {address} 60{suffix}\n"

    def test_apple_space_padded_hours_preserve_callback_evidence(self):
        for hour in range(24):
            for stamp in (f"{hour:2d}", f"{hour:02d}"):
                with self.subTest(hour=stamp):
                    row = stamp + self.reply()[2:]
                    self.assertEqual(env.native_dns_result(self.domain, row), "no_record")
                    self.assertEqual(env.native_dns_result("other.example.com", row), "no_callback")
        for stamp in ("24", "  1", "1", "x1"):
            self.assertEqual(env.native_dns_result(self.domain, stamp + self.reply()[2:]), "no_callback")

    def test_exact_fresh_and_cached_callbacks(self):
        self.assertEqual(env.native_dns_result(self.domain, self.reply()), "no_record")
        self.assertEqual(env.native_dns_result(self.domain, self.reply(flags="40000002")), "cached_no_record")
        answer = self.reply(flags="3", address="192.0.2.2", suffix="")
        self.assertEqual(env.native_dns_result(self.domain, answer), "answer")
        self.assertEqual(env.native_dns_result(self.domain, self.reply(flags="80000002",
                         address="192.0.2.2", suffix="")), "cached_answer")
        self.assertEqual(env.native_dns_result(self.domain, answer + self.reply()), "source_error")
        for row in (self.reply(host=self.domain + ".other"), self.reply(flags="0"), self.reply(suffix=""),
                    self.reply(address="999.9.9.9", suffix=""), self.reply(address="192.0.2.2")):
            self.assertEqual(env.native_dns_result(self.domain, row), "no_callback")

    def test_lifecycle_and_source_errors(self):
        from unittest.mock import MagicMock
        from subprocess import TimeoutExpired
        for scenario, status in (("normal", "no_record"), ("exited", "source_error"),
                                 ("timeout", "source_error"), ("missing", "source_error")):
            with self.subTest(scenario=scenario):
                child = MagicMock(pid=567, returncode=-env.signal.SIGTERM)
                child.poll.return_value = 7 if scenario == "exited" else None
                child.stdout = io.StringIO(self.reply())
                child.wait.side_effect = [TimeoutExpired("dns-sd", 2), -9] if scenario == "timeout" else [-15]
                with patch.object(env.subprocess, "Popen", return_value=child,
                                  side_effect=OSError("private") if scenario == "missing" else None) as spawn, \
                        patch.object(env.time, "time", side_effect=[100., 110.]):
                    with env.system_dns_probe(self.domain) as probe:
                        self.assertEqual(probe.pid, 0 if scenario == "missing" else child.pid)
                    self.assertEqual((probe.started, probe.ended, probe.status), (100., 110., status))
                self.assertEqual(spawn.call_args.args[0][-4:], ["/usr/bin/dns-sd", "-G", "v4", self.domain + "."])
                self.assertEqual(child.terminate.called, scenario in ("normal", "timeout"))
                self.assertEqual(child.kill.called, scenario == "timeout")
                self.assertNotIn(self.domain, repr(probe))

    @unittest.skipUnless(os.name == "posix", "requires Unix signal inheritance")
    def test_worker_ignoring_sigterm_preserves_callback_and_probe_pid(self):
        popen = env.subprocess.Popen
        ignore_term = ("import os,signal,sys\n"
                       "signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
                       "os.execv(sys.argv[1],sys.argv[1:])")
        # Substitute a local process for dns-sd. The rest of the production
        # launch and cleanup runs with the real signal disposition of the worker.
        fixture = ("import os,signal,sys\n"
                   "from pathlib import Path\n"
                   "Path(sys.argv[1]).write_text(str(os.getpid()))\n"
                   "print(sys.argv[2],flush=True)\n"
                   "signal.pause()")
        with tempfile.TemporaryDirectory() as folder:
            pid_file = Path(folder) / "pid"

            def start_as_worker(command, **kwargs):
                prefix = command[:command.index("/usr/bin/dns-sd")]
                child = prefix + [sys.executable, "-I", "-S", "-c", fixture, str(pid_file), self.reply()]
                return popen([sys.executable, "-I", "-S", "-c", ignore_term, *child], **kwargs)

            with patch.object(env.subprocess, "Popen", side_effect=start_as_worker):
                with env.system_dns_probe(self.domain) as probe:
                    self.assertEqual(probe.wait_result(4), "no_record")
                    self.assertEqual(probe.pid, int(pid_file.read_text()))
                self.assertEqual(probe.status, "no_record")

    def test_window_wait_uses_only_existing_query_and_handles_multiple_callbacks(self):
        from unittest.mock import MagicMock
        read_fd, write_fd = os.pipe()
        child = MagicMock(pid=123, returncode=-env.signal.SIGTERM)
        child.poll.return_value = None
        with os.fdopen(read_fd, "r") as stream, os.fdopen(write_fd, "w", buffering=1) as output, \
                patch.object(env.subprocess, "Popen", return_value=child) as spawn:
            child.stdout = stream
            with env.system_dns_probe(self.domain) as probe:
                self.assertEqual(probe.wait_result(0.01), "pending")
                output.write(self.reply())
                self.assertEqual(probe.wait_result(1.0), "no_record")
                output.write(self.reply(address="192.0.2.10", suffix=""))
                output.close()
            self.assertEqual(probe.status, "source_error")
        spawn.assert_called_once()


class ClaudeInterfacesTests(unittest.TestCase):
    header = ",interface,state,\n"
    helper = env.APP + "Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"

    def snapshot(self, text, before=None, after=None):
        listing = f"  123 {self.helper}\n  22 /Applications/Claude.app.bak/impostor"
        def read(*args):
            if args[0] == "/bin/ps":
                return listing
            self.assertEqual(args, ("/usr/bin/nettop", "-n", "-L", "1", "-J", "interface,state", "-p", "123"))
            if isinstance(text, Exception):
                raise text
            return text
        with patch.object(env, "read_cmd", side_effect=read), patch.object(
                env, "pid_path", side_effect=[self.helper if before is None else before,
                                             self.helper if after is None else after]):
            return env.claude_interfaces()

    def test_tcp_udp_and_numeric_group_match_without_logging_identifiers(self):
        raw = (self.header + '"Claude Helper, Renderer.123",,,\n'
               "tcp4 192.0.2.2:50000<->192.0.2.8:443,utun4,Established,\n"
               "tcp4 192.0.2.2:50001<->192.0.2.8:443,en0,SynSent,\n"
               "udp6 [2001:db8::1]:50000<->[2001:db8::3]:443,en0,,\n"
               "udp4 192.0.2.2:50000<->*:*,en0,,\n"
               "udp6 [::]:50000<->[::]:0,en0,,\n"
               "Claude Helper.999,,,\n"
               "tcp4 192.0.2.5:50001<->192.0.2.4:443,en9,Established,\n")
        result = self.snapshot(raw)
        self.assertEqual(result["interfaces"], {"utun4": {"tcp": 1, "udp": 0}, "en0": {"tcp": 0, "udp": 1}})
        self.assertIn("已观察", result["status"])
        for private in ("192.0.2", "2001:db8", "123", "Renderer", "en9"):
            self.assertNotIn(private, json.dumps({k:v for k,v in result.items() if k!="sampled_at_utc"}))

    def test_foreign_and_reused_pids_excluded(self):
        raw = self.header + "Claude.123,,,\ntcp4 192.0.2.2:1<->192.0.2.9:443,en0,Established,\n"
        for changed in ({"before": "/usr/bin/other"}, {"after": "/usr/bin/other"}):
            with self.subTest(changed=changed):
                result = self.snapshot(raw, **changed)
                self.assertEqual(result["interfaces"], {})
                self.assertIn("归属", result["status"])

    def test_confusing_rows_cannot_attribute_a_socket_or_leak_values(self):
        flow = "tcp4 192.0.2.2:9<->192.0.2.8:443"
        raw = (self.header + "Claude.123,,,\n" + flow + ",private-data,Established,\n"
               + "unexpected row\n" + flow + ",en5,Established,\n"
               + "Claude.123,,,\nudp4 192.0.2.1:9<->invalid,utun8,,\n")
        result = self.snapshot(raw)
        self.assertEqual(result["interfaces"], {})
        self.assertIn("不完整", result["status"])
        self.assertNotIn("private-data", str(result))

    def test_empty_sample_and_command_or_parse_failure_distinguished(self):
        for text, expected in [(self.header, "未观察到"), (self.header+"Claude.123,,,\n", "未观察到"),
                               ("bad headers", "无法解析"), (OSError("secret"), "工具未能完成")]:
            with self.subTest(expected=expected):
                result = self.snapshot(text)
                self.assertIn(expected, result["status"])
                self.assertEqual(result["interfaces"], {})
                self.assertNotIn("secret", str(result))
        with patch.object(env, "read_cmd", return_value="  1 /sbin/launchd") as read:
            self.assertIn("未观察到 Claude 桌面进程", env.claude_interfaces()["status"])
            read.assert_called_once()


class SavedReportTests(unittest.TestCase):
    def test_full_report_reopened_without_node_secrets(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(env, "ROOT", Path(tmp) / "体检 工作区"), \
             patch.object(env, "request_json", side_effect=[
                 {"ip":"1.1.1.1"},{"ip":"1.1.1.1","org":"Hosting", "country_code":"US"}]), \
             patch.object(env.runtime, "describe", return_value={"system":"Darwin","architecture":"arm64","python":"3.9"}), \
             patch.object(env, "binary", return_value=Path(tmp) / "示例 内核"), \
             patch.object(env, "egress_probes", return_value={"ipv6":{"status":"route_rejected"}}), \
             patch.object(env, "read_cmd", return_value="sing-box version stub"), \
             patch.object(env, "system_timezone", return_value="Asia/Tokyo"), \
             patch.object(env, "system_language", return_value="ja-JP"), \
             patch.object(env, "zone_countries", return_value={"JP"}), \
             patch.object(env, "claude_interfaces", return_value={
                 "status":"已观察到可归属的套接字","scope":"一次快照","interfaces":{"utun7":{"tcp":2,"udp":0}}}), \
             patch.object(env, "dns_check", return_value={"servers":[],"routes":[],"assessment":"未知"}), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            result = env.report({"outbounds":[{"password":"DO-NOT-LOG"}]}, save=True)
            (path,) = (env.ROOT / "logs").glob("*.json")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn("DO-NOT-LOG", raw)
            self.assertEqual(json.loads(raw), result)
            self.assertEqual(result["egress_probes"]["ipv6"]["status"], "route_rejected")
            self.assertEqual(result["runtime"]["sing_box_version"], "sing-box version stub")
            self.assertIn("高风险", out.getvalue())
            self.assertIn("国家冲突", out.getvalue())
            self.assertIn("utun7  TCP 2", out.getvalue())
            self.assertEqual(result["claude_interfaces"]["interfaces"]["utun7"]["tcp"], 2)


class VPNCaptureTests(unittest.TestCase):
    def setUp(self):
        self.peer = SimpleNamespace(local_address="192.0.2.6", local_port=49391,
                                    remote_address="198.51.100.12", remote_port=1194,
                                    protocol="udp", pid=32, path="/fixture/vpn")
        self.identity = SimpleNamespace(name="utun7", address="192.0.2.22")
        self.plan = SimpleNamespace(interface="utun7", physical="en3", outer_peers=(self.peer,))
        self.cap = env.VPNWireCapture(["en3", "en5"], self.identity, self.plan)
        self.cap.started, self.cap.finished = 1710000000.0, 1710000000.9
        self.cap.verifier_path = "/fixture/verifier"
        self.row = ("1710000000.123456 (proc vpn:32) IP 192.0.2.6.49391 > "
                    "198.51.100.12.1194: UDP, length 512\n")

    def test_only_positive_physical_control_is_the_scoped_outer_flow(self):
        near_misses = [self.row.replace("49391", "49392"), self.row.replace(".1194:", ".1195:"),
                       self.row.replace("100.12", "100.13"), self.row.replace("2.6.", "2.7."),
                       self.row.replace("vpn:32", "other:33"), self.row.replace("UDP, length", "tcp"),
                       self.row.replace("0000.123456", "0000.999999"),
                       self.row.replace("1710000000.123456", "bad timestamp")]
        with patch.object(env, "packet_owner", return_value="other"), patch.object(env, "pid_path",
                         side_effect=lambda pid: self.peer.path if pid == self.peer.pid else "/fixture/other"):
            for row in near_misses:
                self.cap._physical_packet(row)
            self.assertFalse(self.cap.physical.control_seen)
            self.cap._physical_packet(self.row)
            self.assertTrue(self.cap.physical.control_seen)
            self.assertEqual(self.cap.outer_packets, 1)
        with patch.object(env, "packet_owner", return_value="other"), patch.object(env, "pid_path",
                         return_value="/fixture/reused-pid"):
            self.cap._physical_packet(self.row)
            self.assertEqual(self.cap.outer_packets, 1)

    def test_unknown_or_leaking_physical_packets_cannot_be_positive_controls(self):
        with patch.object(env, "packet_owner", return_value="unknown"):
            self.cap._physical_packet(self.row)
            self.assertEqual(self.cap.physical.unknown, 1)
        with patch.object(env, "packet_owner", return_value="claude"):
            self.cap._physical_packet(self.row.replace(".1194:", ".53:"))
            self.assertEqual((self.cap.physical.leaks, self.cap.physical.clear_dns), (1, 1))
        with patch.object(env, "packet_owner", return_value="other"):
            self.cap._physical_packet(self.row.replace("UDP, length 512", "[|ip]"))
            self.assertEqual(self.cap.physical.unknown, 2)
        self.assertFalse(self.cap.physical.control_seen)

    def test_inner_proof_requires_owned_verifier_synchronized_with_bound_tls(self):
        with patch.object(env.os, "getpid", return_value=47), patch.object(env, "packet_owner", return_value="other"), \
             patch.object(env, "pid_path", return_value=self.cap.verifier_path):
            self.cap._inner_packet(self.row)
            self.assertFalse(self.cap.inner.control_seen)
            self.cap._inner_packet(self.row.replace("vpn:32", "verifier:47"))
            self.assertTrue(self.cap.inner.control_seen)
        with patch.object(env.runtime, "require_vpn", create=True):
            with self.assertRaisesRegex(RuntimeError, "TLS"):
                self.cap.validate()
            self.cap.proved_tls = True
            with self.assertRaisesRegex(RuntimeError, "传输连接"):
                self.cap.validate()

    def test_capture_is_prepared_before_probe_and_closes_acquired_resources(self):
        from unittest.mock import MagicMock
        sock = MagicMock()
        sock.__enter__.return_value = sock
        sock.getsockname.return_value = ("192.0.2.22", 52403)
        events = []
        def enter(stream):
            events.append(stream.names)
            if stream is self.cap.inner:
                raise RuntimeError("fixture")
            return stream
        with patch.object(env.runtime, "bound_vpn_socket", return_value=sock, create=True), \
             patch.object(env, "pid_path", return_value=self.cap.verifier_path), \
             patch.object(env.WireCapture, "__enter__", enter), patch.object(env.WireCapture, "__exit__") as close:
            with self.assertRaisesRegex(RuntimeError, "fixture"):
                with self.cap:
                    self.fail("unready capture must not yield")
            self.assertEqual(events, [["en3"], ["utun7"]])
            self.assertIn("src port 52403", self.cap.inner.expression)
            self.assertIn("src host 192.0.2.22", self.cap.inner.expression)
            self.assertIn("dst port 443", self.cap.inner.expression)
            self.assertIn("tcp[13] & 2", self.cap.inner.expression)
            close.assert_called_once()
            sock.__exit__.assert_called_once()
            sock.connect.assert_not_called()

    def test_strict_results_require_capture_health_on_all_physical_interfaces(self):
        self.cap.inner.control_seen = self.cap.physical.control_seen = self.cap.proved_tls = True
        for stream in self.cap.streams:
            stream.samples = stream.captured = 1
            stream.drops = [0]
            stream.stdout_eof = stream.stderr_eof = True
            stream.proc = Mock(returncode=0)
            stream.threads = []
        self.cap.other.samples = self.cap.other.captured = 0
        with patch.object(env.runtime, "require_vpn", create=True):
            self.cap.validate()  # an unused additional interface may be quiet
            for stream in self.cap.streams:
                for failure in [{"drops":[1]}, {"drops":[]}, {"unknown":1}, {"clear_dns":1}, {"leaks":1}]:
                    with self.subTest(failure=failure), patch.dict(stream.__dict__, failure), self.assertRaises(RuntimeError):
                        self.cap.validate()
            self.cap.inner.proc.returncode = 1
            with self.assertRaises(RuntimeError):
                self.cap.validate()

    def capture_output(self, stream, packets, stats, resolve=None):
        stream.proc = Mock(returncode=0)
        stream.threads = []
        stream.proc.stdout = io.StringIO(packets)
        stream.proc.stderr = io.StringIO(stats)
        with patch.object(env, "pid_path", side_effect=resolve or (lambda _: "/fixture/client")):
            stream._packets()
        stream._status()

    def test_one_inner_packet_and_tcpdump_trailing_newline_are_one_sample(self):
        import os
        line = (f"1710000000.123456 (proc verifier:{os.getpid()}) IP "
                f"{self.identity.address}.52403 > {env.DOH_IP}.443: tcp 0\n")
        self.capture_output(self.cap.inner, line + "\n", "1 packet captured\n0 packets dropped by kernel\n",
                            lambda _: self.cap.verifier_path)
        self.cap.inner.validate()
        result = self.cap.inner.snapshot()
        self.assertEqual((result["role"], result["samples"], result["captured"], result["blank_lines"],
                          result["control_seen"], result["unknown"]), ("vpn_inner", 1, 1, 1, True, 0))

    def test_empty_secondary_capture_and_no_stats_are_distinct(self):
        empty = self.cap.other
        self.capture_output(empty, "\n", "0 packets captured\n0 packets dropped by kernel\n")
        empty.validate(require_control=False)
        for stats in ("0 packets dropped by kernel\n", "1 packet captured\n0 packets dropped by kernel\n",
                      "0 packets captured\n0 packets captured\n0 packets dropped by kernel\n"):
            with self.subTest(stats=stats):
                bad = env.WireCapture(["en5"], "other_physical")
                self.capture_output(bad, "\n", stats)
                with self.assertRaises(env.CaptureEvidenceError) as failure:
                    bad.validate(require_control=False)
                self.assertFalse(failure.exception.evidence["capture_ok"])
                self.assertEqual(failure.exception.cause, "capture_incomplete")

    def test_samples_before_and_after_reject_are_counted_but_never_claimed_as_leaks(self):
        stream = self.cap.other
        stream.prepare_window()
        stream.begin_window(1710000000.0)
        suffix = " (proc owner:42) IP 192.0.2.1.4567 > 192.0.2.4.443: tcp 0\n"
        packets = "".join(stamp + suffix for stamp in
                          ("1709999999.999999", "1710000000.000000", "1710000009.999999", "1710000010.000001"))
        self.capture_output(stream, packets, "4 packets captured\n0 packets dropped by kernel\n",
                            lambda _: env.APP + "Contents/MacOS/Claude")
        s = stream.snapshot()
        self.assertEqual((s["samples"], s["captured"], s["leaks"]), (4, 4, 2))
        self.assertTrue(s["capture_ok"])
        self.assertEqual((s["teardown"]["before_window"], s["teardown"]["after_cutoff"]), (1, 1))
        self.assertTrue(env.valid_capture_teardown(s["teardown"]))
        with self.assertRaises(env.CaptureEvidenceError) as e:
            stream.validate()
        self.assertEqual(e.exception.cause, "claude_leak")

    def test_armed_but_not_yet_rejecting_and_unparseable_timestamps(self):
        stream = self.cap.physical
        stream.prepare_window()
        self.capture_output(stream, self.row + "bad timestamp\n", "2 packets captured\n0 packets dropped by kernel\n")
        self.assertEqual(stream.before_window, 1)
        self.assertEqual((stream.format_unknown, stream.unknown), (1, 1))
        with self.assertRaises(env.CaptureEvidenceError):
            stream.validate(require_control=False)

    def test_group_open_publishes_one_boundary_before_reader_can_classify_edge_packet(self):
        import threading
        clamp, release, reading = threading.Event(), threading.Event(), threading.Event()
        def read_clock():
            clamp.set()
            if not release.wait(2):
                raise AssertionError("start marker was never released")
            return 1710000000.0
        class Sample(io.StringIO):
            def __next__(self):
                value = super().__next__()
                reading.set()
                return value
        stream = self.cap.other
        stream.proc = Mock(stdout=Sample("1710000000.000000 fixture\n"), returncode=0)
        stream.record_packet = Mock()
        self.cap.prepare_window()
        with patch.object(env.time, "time", side_effect=read_clock):
            marker = threading.Thread(target=self.cap.begin_window)
            reader = threading.Thread(target=stream._packets)
            marker.start()
            try:
                self.assertTrue(clamp.wait(1))
                reader.start()
                self.assertTrue(reading.wait(1))
            finally:
                release.set()
                marker.join(2)
                if reader.ident is not None:
                    reader.join(2)
        self.assertEqual([(wire._window_start, wire._cutoff) for wire in self.cap.streams],
                         [(1710000000.0, 1710000010.0)] * len(self.cap.streams))
        self.assertEqual(stream.before_window, 0)
        stream.record_packet.assert_called_once()

    def test_native_stats_failure_and_missing_kernel_counter_are_distinct(self):
        for text, missing, stats_error in (("pcap_stats: private-driver-message\n", True, True),
                                           ("0 packets captured\n0 packets dropped by interface\n", True, False),
                                           ("pcap_stats: private-driver-message\n0 packets captured\n"
                                            "0 packets dropped by kernel\n", False, True)):
            with self.subTest(text=text):
                stream = env.WireCapture(["en0"])
                self.capture_output(stream, "", text + "unrecognized-private-text\n")
                with self.assertRaises(env.CaptureEvidenceError) as caught:
                    stream.validate(require_control=False)
                e = caught.exception.evidence
                detail = e["teardown"]
                self.assertEqual((detail["counters_missing"], detail["stats_error"]), (missing, stats_error))
                self.assertEqual(detail["stderr_unrecognized"], 1)
                self.assertTrue(detail["stderr_eof"] and detail["stdout_eof"])
                self.assertNotIn("private", json.dumps(e))

    def test_all_streams_receive_stop_before_any_slow_process_can_block_restoration(self):
        import threading
        unblock = threading.Event()
        def wait(proc):
            def complete(timeout):
                if not unblock.wait(timeout):
                    raise env.subprocess.TimeoutExpired("fixture", timeout)
                proc.returncode = 0
                return 0
            return complete
        for wire in self.cap.streams:
            wire.proc = Mock(returncode=None)
            wire.proc.poll.return_value = None
            wire.proc.wait.side_effect = wait(wire.proc)
        try:
            self.cap.request_stop(1710000010.0)
            for wire in self.cap.streams:
                wire.proc.send_signal.assert_called_once_with(env.signal.SIGINT)
                self.assertEqual(wire._cutoff, 1710000010.0)
        finally:
            unblock.set()
            for wire in self.cap.streams:
                wire.__exit__()
        for wire in self.cap.streams:
            detail = wire.snapshot()["teardown"]
            self.assertEqual(detail["returncode"], 0)
            self.assertTrue(detail["stop_requested"])
            self.assertFalse(detail["forced_kill"])

    def test_forced_kill_and_clean_eof_are_not_zero_drop_evidence(self):
        stream = self.cap.inner
        self.capture_output(stream, "", "")
        stream.proc.returncode = None
        stream.proc.poll.return_value = None
        def wait(timeout=None):
            if timeout is not None:
                raise env.subprocess.TimeoutExpired("fixture", timeout)
            stream.proc.returncode = -9
        stream.proc.wait.side_effect = wait
        stream.__exit__()
        detail = stream.snapshot()["teardown"]
        self.assertTrue(detail["forced_kill"] and detail["stdout_eof"] and detail["stderr_eof"])
        self.assertTrue(detail["counters_missing"])
        self.assertEqual(detail["returncode"], -9)
        self.assertFalse(stream.snapshot()["capture_ok"])
        self.assertTrue(env.valid_capture_teardown(detail))
        self.assertFalse(env.valid_capture_teardown({**detail, "returncode": True}))
        self.assertFalse(env.valid_capture_teardown({**detail, "raw": "private text"}))

    @unittest.skipIf(sys.platform == "win32", "POSIX capture child")
    def test_inert_child_emits_statistics_on_first_or_fallback_graceful_signal(self):
        real_popen = env.subprocess.Popen
        child = """
import signal, sys
def finish(*_):
    print("0 packets captured", file=sys.stderr)
    print("0 packets dropped by kernel", file=sys.stderr, flush=True)
    raise SystemExit(0)
signal.signal(signal.SIGINT, signal.SIG_IGN if sys.argv[1] == "fallback" else finish)
signal.signal(signal.SIGTERM, finish)
print("tcpdump: listening on fixture", file=sys.stderr, flush=True)
while True:
    signal.pause()
"""
        for mode in ("interrupt", "fallback"):
            def launch(argv, **kwargs):
                self.assertIn("-tt", argv)
                binary = argv.index("/usr/sbin/tcpdump")
                return real_popen([*argv[:binary], sys.executable, "-I", "-B", "-c", child, mode], **kwargs)
            with self.subTest(mode=mode):
                stream = env.WireCapture(["fixture"], "other_physical")
                stream.interrupt_grace = 0.1
                with patch.object(env.subprocess, "Popen", side_effect=launch), stream:
                    stream.request_stop()
                stream.validate(require_control=False)
                detail = stream.snapshot()["teardown"]
                self.assertEqual(detail["returncode"], 0)
                self.assertTrue(detail["stop_requested"] and detail["stdout_eof"] and detail["stderr_eof"])
                self.assertFalse(detail["forced_kill"] or detail["counters_missing"])
                self.assertEqual(detail["graceful_retry"], mode == "fallback")

    @unittest.skipUnless(hasattr(env.signal, "pthread_sigmask"), "POSIX capture signal masks")
    def test_three_captures_finish_under_protected_worker_without_mutating_parent(self):
        self.run_capture_worker("check_protected_capture_children")

    @unittest.skipUnless(sys.platform == "darwin" and Path("/usr/sbin/tcpdump").is_file(),
                         "offline replay using the macOS system binary")
    def test_offline_apple_tcpdump_interrupts_before_eof_after_mask_reset(self):
        self.run_capture_worker("check_offline_apple_tcpdump")

    def run_capture_worker(self, method):
        # Keep SIG_IGN and the blocked mask confined to a separate test worker.
        code = ("import sys; sys.path.insert(0, sys.argv[1]); "
                "from test_env_check import VPNCaptureTests; "
                "test = VPNCaptureTests(); test.setUp(); getattr(test, sys.argv[2])()")
        result = env.subprocess.run([sys.executable, "-I", "-B", "-c", code, str(Path(__file__).parent), method],
                                    capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)

    def check_protected_capture_children(self):
        stops = {env.signal.SIGINT, env.signal.SIGTERM}
        for signum in stops:
            env.signal.signal(signum, env.signal.SIG_IGN)
        env.signal.pthread_sigmask(env.signal.SIG_BLOCK, stops)
        child = """
import signal, sys
stops = {signal.SIGINT, signal.SIGTERM}
assert not (signal.pthread_sigmask(signal.SIG_BLOCK, []) & stops)
assert all(signal.getsignal(sig) != signal.SIG_IGN for sig in stops)
def finish(*_):
    print("0 packets captured", file=sys.stderr)
    print("0 packets dropped by kernel", file=sys.stderr, flush=True)
    raise SystemExit(0)
for sig in stops:
    signal.signal(sig, finish)
print("tcpdump: listening on offline fixture", file=sys.stderr, flush=True)
while True:
    signal.pause()
"""
        real_popen = env.subprocess.Popen
        def launch(argv, **kwargs):
            binary = argv.index("/usr/sbin/tcpdump")
            return real_popen([*argv[:binary], sys.executable, "-I", "-B", "-c", child], **kwargs)

        with patch.object(env.subprocess, "Popen", side_effect=launch), contextlib.ExitStack() as stack:
            for stream in self.cap.streams:
                stack.enter_context(stream)
            self.cap.request_stop()
        for stream in self.cap.streams:
            stream.validate(require_control=False)
            snapshot = stream.snapshot()
            detail = snapshot["teardown"]
            self.assertEqual((snapshot["captured"], snapshot["drops"]), (0, 0))
            self.assertEqual((detail["capture_launch_mask"], detail["returncode"]), ("both", 0))
            self.assertTrue(detail["stop_requested"] and detail["stdout_eof"] and detail["stderr_eof"])
            self.assertFalse(detail["graceful_retry"] or detail["forced_kill"] or detail["counters_missing"])
        self.assertTrue(env.signal.pthread_sigmask(env.signal.SIG_BLOCK, []) >= stops)
        self.assertTrue(all(env.signal.getsignal(s) == env.signal.SIG_IGN for s in stops))

    def check_offline_apple_tcpdump(self):
        import select
        import signal
        import struct
        import time

        # Feed enough offline Ethernet records that EOF cannot end a healthy
        # process during the bounded, rate-limited drain. Never open an interface.
        count = 65536
        packet = (bytes(12) + bytes.fromhex("08004500001c0001000040110000c0000201c0000202")
                  + struct.pack("!4H", 12345, 54321, 8, 0))
        record = struct.pack("<4I", 1700000000, 1, len(packet), len(packet)) + packet
        stops = {signal.SIGINT, signal.SIGTERM}
        for sig in stops:
            signal.signal(sig, signal.SIG_IGN)
        signal.pthread_sigmask(signal.SIG_BLOCK, stops)
        with tempfile.NamedTemporaryFile() as pcap:
            pcap.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            pcap.write(record * count)
            pcap.flush()
            native = ["/usr/sbin/tcpdump", "-nn", "-tt", "-l", "-r", pcap.name]
            for launch, should_exit in ((native, False), (env._capture_command(native), True)):
                with env.subprocess.Popen(launch, stdout=env.subprocess.PIPE, stderr=env.subprocess.PIPE,
                                          stdin=env.subprocess.DEVNULL, bufsize=0) as child:
                    try:
                        self.assertTrue(select.select([child.stdout], [], [], 3)[0])
                        data = os.read(child.stdout.fileno(), 4096)
                        self.assertIn(b"192.0.2.1.", data)
                        rows = data.count(b"\n")
                        for sig in (signal.SIGINT, signal.SIGTERM):
                            child.send_signal(sig)
                            deadline = time.monotonic() + 0.35
                            while child.poll() is None and time.monotonic() < deadline:
                                if select.select([child.stdout], [], [], 0.01)[0]:
                                    rows += os.read(child.stdout.fileno(), 4096).count(b"\n")
                                time.sleep(0.002)
                            if child.poll() is not None:
                                break
                        self.assertLess(rows, count // 2)
                        self.assertEqual(child.poll(), 0 if should_exit else None)
                    finally:
                        if child.poll() is None:
                            child.kill()
                        child.wait(timeout=3)
                    if not should_exit:
                        self.assertEqual(child.returncode, -signal.SIGKILL)

    def test_nonempty_unknown_row_cannot_be_discarded_or_double_counted(self):
        stream = self.cap.physical
        self.capture_output(stream, self.row + "[|ip]\n \t\n\n", "3 packets captured\n0 packets dropped by kernel\n",
                            lambda _: self.peer.path)
        with self.assertRaises(env.CaptureEvidenceError) as failure:
            stream.validate()
        data = failure.exception.evidence
        self.assertEqual((data["role"], data["samples"], data["unknown"], data["format_unknown"],
                          data["owner_missing"], data["blank_lines"]), ("vpn_outer", 3, 2, 2, 2, 1))
        self.assertTrue(data["capture_ok"])
        self.assertTrue(data["control_seen"])
        for private in (self.peer.local_address, self.peer.remote_address, self.peer.path, "49391"):
            self.assertNotIn(private, json.dumps(data))

    def test_every_unresolved_physical_https_packet_still_fails(self):
        for metadata, pid_gone in (("proc gone:23", True), ("proc :0, eproc :0", False), ("", False)):
            with self.subTest(metadata=metadata):
                stream = env.WireCapture(["en0"])
                packet = f"({metadata}) IP 192.0.2.1.4567 > 192.0.2.4.443: tcp 0\n"
                self.capture_output(stream, packet, "1 packet captured\n0 packets dropped by kernel\n",
                                    lambda _: "")
                with self.assertRaises(env.CaptureEvidenceError) as caught:
                    stream.validate(require_control=False)
                e = caught.exception.evidence
                self.assertEqual(e["unknown"], 1)
                self.assertEqual(e["path_unresolved"], int(pid_gone))
                self.assertEqual(e["owner_missing"], int(not pid_gone))

    def test_physical_leak_is_reported_even_when_tunnel_or_control_evidence_is_missing(self):
        for stream in (self.cap.physical, self.cap.other):
            for stat, cause in (("leaks", "claude_leak"), ("clear_dns", "clear_dns")):
                with self.subTest(role=stream.role, stat=stat), patch.object(stream, stat, 1), \
                     patch.object(env.runtime, "require_vpn", side_effect=RuntimeError("lost tunnel")), \
                     self.assertRaises(env.CaptureEvidenceError) as failure:
                    self.cap.validate()
                self.assertEqual((failure.exception.cause, failure.exception.evidence["role"]),
                                 (cause, stream.role))

    def test_ambiguous_owner_metadata_never_excludes_claude(self):
        for metadata in ("proc one,two:32", "proc x:32) IP fake:41", "proc label:2:42",
                         "proc old:41, proc new:43", "proc x:41, malformed field"):
            line = f"({metadata}) IP 192.0.2.1.4567 > 192.0.2.4.443: tcp 0"
            self.assertEqual(env.packet_owner(line, lambda _: "/fixture/innocent"), "unknown")

    def test_control_uses_only_prebound_numeric_socket_and_checks_tls_source(self):
        from unittest.mock import MagicMock
        self.cap.sock = Mock()
        ctx = MagicMock()
        tls = ctx.wrap_socket.return_value.__enter__.return_value
        tls.getsockname.return_value = (self.identity.address, 52102)
        with patch.object(env.runtime, "require_vpn", create=True) as pin, \
             patch.object(env.ssl, "create_default_context", return_value=ctx), \
             patch.object(env.socket, "create_connection", side_effect=AssertionError):
            self.cap.control_probe()
            self.cap.sock.connect.assert_called_once_with((env.DOH_IP, 443))
            ctx.wrap_socket.assert_called_once_with(self.cap.sock, server_hostname="cloudflare-dns.com")
            self.assertTrue(self.cap.proved_tls)
            self.assertEqual(pin.call_count, 2)
            tls.getsockname.return_value = ("192.0.2.33", 52102)
            self.cap.control_probe()
            self.assertFalse(self.cap.proved_tls)
            self.cap.sock.connect.side_effect = OSError("fixture")
            with self.assertRaisesRegex(RuntimeError, "绑定 TLS"):
                self.cap.control_probe()

    @unittest.skipUnless(sys.platform == "darwin", "需要 macOS tcpdump 的 PKTAP 读取器")
    def test_apple_tcpdump_decodes_synthetic_outer_transport_offline(self):
        import socket
        import struct
        peer = self.peer
        udp = struct.pack("!HHHH", peer.local_port, peer.remote_port, 16, 0) + b"x" * 8
        ipv4 = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                           socket.inet_aton(peer.local_address), socket.inet_aton(peer.remote_address))
        frame = bytes(12) + b"\x08\x00" + ipv4 + udp
        # Darwin's classic little-endian PKTAP v1 packet prefix, outbound Ethernet.
        fields = struct.Struct("<III24sIIIIi17s3xIHH i17s3xIII16s16s4x")
        prefix = fields.pack(fields.size, 1, 1, b"en3", 2, 2, 14, 0, peer.pid, b"vpn",
                             0, 6, 0, 0, b"", 17, 0, 0, b"", b"")
        nbytes = len(frame) + len(prefix)
        # Apple's tcpdump reads its DLT_USER2=149 PKTAP format from regular .pcap files.
        header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 149)
        record = struct.pack("<IIII", 1710000000, 123456, nbytes, nbytes) + prefix + frame
        with tempfile.NamedTemporaryFile(suffix=".pcap") as f:
            f.write(header + record)
            f.flush()
            capture = self.cap.physical
            decoded = env.subprocess.check_output(
                ["/usr/sbin/tcpdump", "-r", f.name, "-nn", *capture.display, "-k", "NP",
                 "-Q", "dir=out", capture.expression], stderr=env.subprocess.DEVNULL,
                text=True, timeout=5)
        self.assertIn("proc vpn:32", decoded)
        self.assertEqual(env.packet_owner(decoded, resolve=lambda pid: peer.path), "other")
        with patch.object(env, "packet_owner", return_value="other"), patch.object(env, "pid_path", return_value=peer.path):
            self.cap._physical_packet(decoded)
        self.assertTrue(capture.control_seen)


class CandidateProbeTests(unittest.TestCase):
    def test_probe_config_is_single_outbound_local_authenticated_and_restricted(self):
        node = {"type": "trojan", "tag": "candidate", "server": "gateway.test",
                "server_port": 443, "password": "sample", "tls": {"enabled": True}}
        config = env.probe_config(node, "sample-auth")
        self.assertEqual(config["outbounds"], [{**node, "tag": "probe-node"}])
        inbound, = config["inbounds"]
        self.assertEqual((inbound["type"], inbound["listen"], inbound["listen_port"]), ("http", "127.0.0.1", 0))
        self.assertEqual(inbound["users"], [{"username": "probe", "password": "sample-auth"}])
        self.assertNotIn("experimental", config)
        self.assertEqual(config["route"]["final"], "probe-node")
        self.assertEqual(config["route"]["rules"][0]["domain"], ["api64.ipify.org"])
        self.assertEqual(config["route"]["rules"][-1]["action"], "reject")

    def test_five_protocols_static_native_syntax(self):
        try:
            exe = env.binary()
        except (ValueError, RuntimeError):
            self.skipTest("未安装 sing-box")
        for node in json.loads((env.ROOT / "nodes.example.json").read_text(encoding="utf-8"))["outbounds"]:
            node["server"] = "gateway.test"
            if "username" in node:
                node["username"] = "fixture"
            if "password" in node:
                node["password"] = "fixture"
            with self.subTest(protocol=node["type"]):
                cfg = env.probe_config(node, "test")
                result = env.subprocess.run([str(exe), "check", "-c", "stdin"], capture_output=True,
                                            input=json.dumps(cfg).encode(), timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_rejected_candidate_never_spawns_and_never_exposes_details(self):
        with patch.object(env.config_builder, "safe_candidate", side_effect=ValueError("SECRET"), create=True), \
             patch.object(env.subprocess, "Popen") as launch:
            with self.assertRaises(RuntimeError) as ctx:
                env.probe_node({}, Path("sing-box"))
        launch.assert_not_called()
        self.assertNotIn("SECRET", str(ctx.exception))

    def test_listener_port_is_taken_only_from_our_http_inbound(self):
        rows = (b"inbound/tun[probe-in]: tcp server started at 127.0.0.1:1024\n"
                b"inbound/http[probe-in]: tcp server started at 0.0.0.0:8070\n"
                b"INFO inbound/http[probe-in]: tcp server started at 127.0.0.1:59234\n")
        ports = env.queue.Queue()
        env._probe_listener(io.BytesIO(rows), ports)
        self.assertEqual(ports.get_nowait(), 59234)
        self.assertTrue(ports.empty())

    def test_origin_tls_and_proxy_credentials_are_separate(self):
        with patch.object(env.http.client, "HTTPSConnection") as https:
            conn = https.return_value
            conn.getresponse.return_value.status = 200
            conn.getresponse.return_value.read.return_value = b'{"ip":"1.1.1.1"}'
            self.assertEqual(env._probe_https(39211, "secret"), "1.1.1.1")
            self.assertEqual(https.call_args.args[:2], ("127.0.0.1", 39211))
            ctx = https.call_args.kwargs["context"]
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.verify_mode, env.ssl.CERT_REQUIRED)
            self.assertEqual(conn.set_tunnel.call_args.args[:2], ("api64.ipify.org", 443))
            self.assertTrue(conn.set_tunnel.call_args.args[2]["Proxy-Authorization"].startswith("Basic "))
            origin_headers = conn.request.call_args.kwargs["headers"]
            self.assertEqual(origin_headers["Host"], "api64.ipify.org")
            self.assertNotIn("Proxy-Authorization", origin_headers)
            conn.close.assert_called_once()

    def test_redirect_private_ip_and_oversize_body_cannot_pass(self):
        for status, body in ((302, b""), (200, b'{"ip":"127.0.0.1"}'), (200, b"x" * 2049)):
            with self.subTest(status=status, body=body[:10]), patch.object(env.http.client, "HTTPSConnection") as https:
                response = https.return_value.getresponse.return_value
                response.status, response.read.return_value = status, body
                with self.assertRaises(ValueError):
                    env._probe_https(38102, "secret")
                https.return_value.close.assert_called_once()

    def test_failure_reaps_owned_child_and_no_secret_on_disk_or_command_line(self):
        from unittest.mock import MagicMock
        proc = MagicMock()
        proc.__enter__.return_value = proc
        proc.stdout = io.BytesIO(b"INFO inbound/http[probe-in]: tcp server started at 127.0.0.1:31415\n")
        proc.poll.return_value = None
        directories = []
        def spawn(argv, **opts):
            self.assertEqual(argv[1:], ["run", "-c", "stdin"])
            self.assertNotIn("SECRET", repr(argv))
            directories.append(Path(opts["cwd"]))
            self.assertEqual(list(directories[-1].iterdir()), [])
            return proc
        with patch.object(env, "probe_config", return_value={"test": "SECRET"}), \
             patch.object(env.subprocess, "Popen", side_effect=spawn), \
             patch.object(env, "_probe_https", side_effect=OSError("SECRET")):
            with self.assertRaises(RuntimeError) as ctx:
                env.probe_node({}, "sing-box")
        self.assertNotIn("SECRET", str(ctx.exception))
        self.assertIn(b"SECRET", proc.stdin.write.call_args.args[0])
        self.assertFalse(directories[0].exists())
        proc.terminate.assert_called_once()
        proc.wait.assert_called_once_with(2)


class ProbePhaseTests(unittest.TestCase):
    def child(self):
        from unittest.mock import MagicMock
        proc = MagicMock()
        proc.__enter__.return_value = proc
        proc.poll.return_value = None
        proc.stdout = io.BytesIO(b"INFO inbound/http[probe-in]: tcp server started at 127.0.0.1:39214\n")
        return proc

    @contextlib.contextmanager
    def fixture(self):
        proc = self.child()
        with patch.object(env, "probe_config", return_value={"opaque": "fixture-secret"}), \
                patch.object(env.subprocess, "Popen", return_value=proc), \
                patch.object(env.http.client, "HTTPSConnection") as constructor:
            conn = constructor.return_value
            conn.getresponse.return_value.status = 200
            conn.getresponse.return_value.read.return_value = b'{"ip":"1.1.1.1"}'
            yield proc, conn

    def test_success_records_every_phase_and_accepts_slow_connect_inside_budget(self):
        clock = [100.]
        with self.fixture() as (_, conn), patch.object(env.time, "monotonic", side_effect=lambda: clock[0]):
            def slow_connect():
                clock[0] += 5.4
            conn._tunnel.side_effect = slow_connect
            rows = []
            self.assertEqual(env.probe_node({}, "unused", trace=rows, deadline=112.), "1.1.1.1")
            raw = conn._create_connection.return_value
            self.assertEqual(raw.settimeout.call_args_list[0].args, (12.,))
            conn._context.wrap_socket.assert_called_once_with(raw, server_hostname=env._PROBE_HOST)
            self.assertLessEqual(conn.sock.settimeout.call_args.args[0], 6.61)
        self.assertEqual([r["phase"] for r in rows], list(env.PROBE_PHASES))
        self.assertTrue(all(r["code"] == "ok" for r in rows))
        self.assertTrue(env.valid_probe_trace(rows))
        self.assertAlmostEqual(rows[4]["elapsed_ms"], 5400, delta=1)
        self.assertNotIn("fixture-secret", repr(rows))

    def test_early_expired_budget_does_not_launch_a_process(self):
        rows = []
        with patch.object(env.subprocess, "Popen") as start, self.assertRaises(env.ProbeError) as err:
            env.probe_node({}, "unused", trace=rows, deadline=env.time.monotonic() - 1)
        start.assert_not_called()
        self.assertEqual((err.exception.phase, err.exception.code), ("config", "deadline"))
        self.assertTrue(env.valid_probe_trace(rows))

    def test_trace_distinguishes_local_connect_connect_reply_tls_and_origin(self):
        cases = [
            ("local_connect", "refused", lambda c: c._create_connection, ConnectionRefusedError("fixture-secret")),
            ("proxy_connect", "proxy_auth", lambda c: c._tunnel, OSError("Tunnel connection failed: 407 fixture-secret")),
            ("proxy_connect", "proxy_rejected", lambda c: c._tunnel, OSError("Tunnel connection failed: 502 fixture-secret")),
            ("proxy_connect", "reset", lambda c: c._tunnel, ConnectionResetError("fixture-secret")),
            ("target_tls", "tls_cert", lambda c: c._context.wrap_socket, env.ssl.SSLCertVerificationError("fixture-secret")),
            ("target_response", "timeout", lambda c: c.getresponse, TimeoutError("fixture-secret")),
        ]
        for phase, code, operation, failure in cases:
            with self.subTest(phase=phase, code=code), self.fixture() as (proc, conn):
                operation(conn).side_effect = failure
                rows = []
                with self.assertRaises(env.ProbeError) as err:
                    env.probe_node({}, "unused", trace=rows)
                self.assertEqual((err.exception.phase, err.exception.code), (phase, code))
                self.assertEqual((rows[-1]["phase"], rows[-1]["status"], rows[-1]["code"]), (phase, "failed", code))
                self.assertTrue(env.valid_probe_trace(rows))
                self.assertNotIn("fixture-secret", str(err.exception) + repr(rows))
                proc.terminate.assert_called_once()

    def test_shared_deadline_cannot_be_extended_by_finishing_a_slow_phase(self):
        clock = [20.]
        with self.fixture() as (_, conn), patch.object(env.time, "monotonic", side_effect=lambda: clock[0]):
            def exhaust_budget():
                clock[0] += 7.
            conn._tunnel.side_effect = exhaust_budget
            rows = []
            with self.assertRaises(env.ProbeError) as err:
                env.probe_node({}, "unused", trace=rows, deadline=26.)
            self.assertEqual((err.exception.phase, err.exception.code), ("proxy_connect", "deadline"))
            conn._context.wrap_socket.assert_not_called()

    def test_listener_and_unexpected_child_exit_are_distinct(self):
        with self.fixture() as (proc, conn):
            proc.stdout = io.BytesIO(b"fixture-secret\n")
            rows = []
            with self.assertRaises(env.ProbeError) as err:
                env.probe_node({}, "unused", trace=rows)
            self.assertEqual((err.exception.phase, err.exception.code), ("listener", "no_listener"))
            self.assertTrue(env.valid_probe_trace(rows))
            conn.request.assert_not_called()
        with self.fixture() as (proc, conn):
            proc.poll.side_effect = [None, 1, 1]
            conn._tunnel.side_effect = ConnectionResetError("fixture-secret")
            rows = []
            with self.assertRaises(env.ProbeError) as err:
                env.probe_node({}, "unused", trace=rows)
            self.assertEqual((err.exception.phase, err.exception.code), ("child_exit", "exited"))
            self.assertEqual([(r["phase"], r["code"]) for r in rows[-2:]],
                             [("proxy_connect", "reset"), ("child_exit", "exited")])
            self.assertTrue(env.valid_probe_trace(rows))

    def test_received_report_rejects_free_text_bad_types_and_reordered_phases(self):
        ok = {"phase": "config", "status": "ok", "elapsed_ms": 0, "code": "ok"}
        for rows in ([dict(ok, debug="sensitive")], [dict(ok, phase="not_a_phase")],
                     [dict(ok, code=[])], [dict(ok, status="failed")], [dict(ok, elapsed_ms=True)],
                     [ok, ok], [dict(ok, phase="target_tls"), ok],
                     [dict(ok, status="failed", code="invalid_config"), dict(ok, phase="child_exit")]):
            with self.subTest(rows=rows):
                self.assertFalse(env.valid_probe_trace(rows))

    def test_real_http_client_parses_connect_before_tls_and_sends_no_origin_credentials(self):
        # Exercise the actual stdlib CONNECT/HTTP parser; replace only socket transport and TLS.
        class ScriptedSocket:
            def __init__(self, responses):
                self.responses = iter(responses)
                self.writes = []

            def settimeout(self, timeout):
                if not 0 < timeout <= 15:
                    raise AssertionError("套接字未使用总时限")

            def sendall(self, data):
                self.writes.append(bytes(data))

            def makefile(self, *args):
                return io.BytesIO(next(self.responses))

            def close(self):
                pass

        origin_body = b'{"ip":"1.1.1.1"}'
        origin = ScriptedSocket([b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
                                 + str(len(origin_body)).encode("ascii") + b"\r\n\r\n" + origin_body])
        local = ScriptedSocket([b"HTTP/1.1 200 Connection Established\r\n\r\n"])
        def handshake(ctx, sock, server_hostname):
            self.assertIs(sock, local)
            self.assertEqual(server_hostname, env._PROBE_HOST)
            self.assertTrue(ctx.check_hostname)
            self.assertEqual(ctx.verify_mode, env.ssl.CERT_REQUIRED)
            self.assertIn(b"Proxy-Authorization: Basic", b"".join(local.writes))
            return origin
        with patch.object(env.socket, "create_connection", return_value=local) as dial, \
                patch.object(env.ssl.SSLContext, "wrap_socket", autospec=True, side_effect=handshake):
            self.assertEqual(env._probe_https(39214, "fixture"), "1.1.1.1")
        self.assertEqual(dial.call_args.args[0], ("127.0.0.1", 39214))
        self.assertIn(b"GET /?format=json", b"".join(origin.writes))
        self.assertNotIn(b"Proxy-Authorization", b"".join(origin.writes))



class WindowsVPNDiscoveryTests(unittest.TestCase):
    """Synthetic routing compartments; no TUN, system route, or remote endpoint changes."""

    @staticmethod
    def snapshot(*, overlay=False, scoped=False, halves=True):
        import runtime
        def adapter(i, name, kind, physical=False):
            return dict(i=i, n=name, g="{00000000-0000-4000-8000-%012d}" % i,
                        t=kind, hw=physical, physical=physical, vms=False)
        def route(i, prefix, hop="0.0.0.0", metric=2):
            return dict(i=i, p=prefix, h=hop, m=metric)
        a = [adapter(3, "Ethernet", 6, True), adapter(9, "隧道 A", 53)]
        ips = [dict(i=3, a="192.168.10.5", p=24), dict(i=9, a="10.8.0.2", p=24)]
        rs = [route(3, "0.0.0.0/0", "192.168.10.1", 25), route(3, "192.168.10.0/24"),
              route(9, "10.8.0.0/24"), route(3, "fe80::/64", "::")]
        broad = ["0.0.0.0/1", "128.0.0.0/1"] if halves else ["0.0.0.0/0"]
        rs.extend(route(9, p) for p in broad)
        best = [dict(to=to, i=9, a="10.8.0.2", p=broad[-1] if k else broad[0])
                for k, to in enumerate(("1.1.1.1", "208.67.222.222"))]
        data = dict(adapters=a, ips=ips, routes=rs, ifs=[dict(i=3, family=2, metric=10),
            dict(i=9, family=2, metric=5)], dns=[dict(i=9, family=2, servers=["10.8.0.1"])],
            native=[], selected=best[:], scoped=best[:] if scoped or overlay else [])
        if overlay:
            a.append(adapter(19, "ClaudeCare", 53))
            ips.extend((dict(i=19, a="172.19.0.1", p=30), dict(i=19, a="fdfe:dcba:9876::1", p=126)))
            data["ifs"].append(dict(i=19, family=2, metric=0))
            data["dns"].append(dict(i=19, family=2, servers=["172.19.0.2"]))
            for base, hop in (("0.0.0.0/0", "0.0.0.0"), ("::/0", "::")):
                rs.extend(route(19, str(n), hop) for n in runtime.ipaddress.ip_network(base).subnets(new_prefix=2))
            rs.append(route(19, "10.8.0.1/32"))
            data["selected"] = [dict(to=r["to"], i=19, a="172.19.0.1", p=p)
                                for r, p in zip(best, ("0.0.0.0/2", "192.0.0.0/2"))]
            data["selected"].append(dict(to="2606:4700:4700::1111", i=19, a="fdfe:dcba:9876::1", p="::/2"))
        return data

    def test_route_identity_and_metrics_cover_both_halves_without_product_names(self):
        import runtime
        for kind, halves in ((53, True), (131, False), (23, False)):
            data = self.snapshot(halves=halves)
            data["adapters"][1].update(t=kind, n="本机 隧道 %d" % kind)
            query = Mock(return_value=json.dumps(data))
            plan = runtime.win_vpn_discover(query=query)
            self.assertEqual((plan.index, plan.address, plan.physical_indices), (9, "10.8.0.2", (3,)))
            self.assertEqual(plan.resolvers, ("10.8.0.1",))
            self.assertEqual(query.call_args.kwargs["variables"]["CARE_VPN_PROJECT_INDEX"], "0")
            self.assertIn("Find-NetRoute -RemoteIPAddress", query.call_args.args[0])
        equal = self.snapshot(halves=False)
        equal["routes"][0]["m"] = 2
        equal["ifs"][0]["metric"] = 5
        with self.assertRaisesRegex(RuntimeError, "优先级"):
            runtime._win_vpn_plan(equal)

    def test_ambiguous_physical_hyperv_loopback_and_split_routes_fail_closed(self):
        import runtime
        def wrong_port(d): d["selected"][1]["i"] = 3
        def unknown_source(d): d["ips"][1]["a"] = "10.8.0.3"
        def vms(d): d["adapters"][1]["vms"] = True
        def ethernet(d): d["adapters"][1]["t"] = 6
        def loopback(d): d["adapters"][1]["t"] = 24
        def physical(d): d["adapters"][1]["physical"] = True
        def project(d): d["adapters"][1]["n"] = "ClaudeCare"
        def split(d): d["routes"].pop()
        def missing_underlay(d): d["routes"].pop(0)
        def duplicate(d): d["adapters"].append({**d["adapters"][1], "i": 11})
        for edit in (wrong_port, unknown_source, vms, ethernet, loopback, physical, project, split,
                     missing_underlay, duplicate):
            with self.subTest(edit=edit.__name__):
                data = self.snapshot()
                edit(data)
                with self.assertRaises(RuntimeError):
                    runtime._win_vpn_plan(data)

    def test_only_numerically_identified_native_outer_can_remain_on_physical_interface(self):
        import runtime
        data = self.snapshot()
        data["routes"].append(dict(i=3, p="9.9.9.9/32", h="192.168.10.1", m=1))
        for native in ([], [dict(n="another", remote="9.9.9.9")],
                       [dict(n="隧道 A", remote="vpn.example.invalid")]):
            data["native"] = native
            with self.assertRaisesRegex(RuntimeError, "公网路由"):
                runtime._win_vpn_plan(data)
        data["native"] = [dict(n="隧道 A", remote="9.9.9.9")]
        data["adapters"][1]["t"] = 6
        self.assertEqual(runtime._win_vpn_plan(data).outer_addresses, ("9.9.9.9",))
        for prefix in ("8.8.8.8/32", "64.0.0.0/2", "2000::/3"):
            d = self.snapshot()
            d["routes"].append(dict(i=3, p=prefix, h="::" if ":" in prefix else "192.168.10.1", m=1))
            with self.assertRaisesRegex(RuntimeError, "公网路由"):
                runtime._win_vpn_plan(d)

    def test_stable_nonproject_baseline_addresses_overlay_routes_and_switches(self):
        import runtime
        base = runtime._win_vpn_plan(self.snapshot())
        good = self.snapshot(overlay=True)
        query = Mock(return_value=json.dumps(good))
        self.assertEqual(runtime.win_vpn_revalidate(base, overlay_index=19, query=query), base)
        self.assertEqual(query.call_args.kwargs["variables"], dict(CARE_VPN_BOUND_INDEX="9", CARE_VPN_PROJECT_INDEX="19"))
        def drop_dns_route(d): d["routes"].pop()
        def wrong_ipv6(d): d["selected"][-1]["i"] = 3
        def switched(d): d["adapters"][1]["g"] = "{00000000-0000-4000-8000-000000000333}"
        def change_underlay(d): d["adapters"][0]["g"] = "{00000000-0000-4000-8000-000000000444}"
        def change_dns(d): d["dns"][0]["servers"].append("10.8.0.8")
        def new_gateway(d): d["routes"][0]["h"] = "192.168.10.250"
        def changed_tun(d): d["ips"][-1]["a"] = "fd00::1"
        for edit in (drop_dns_route, wrong_ipv6, switched, change_underlay, change_dns, new_gateway, changed_tun):
            with self.subTest(edit=edit.__name__):
                d = self.snapshot(overlay=True)
                edit(d)
                with self.assertRaises(RuntimeError):
                    runtime.win_vpn_revalidate(base, overlay_index=19, query=Mock(return_value=json.dumps(d)))
        d = self.snapshot()
        d["routes"].append(dict(i=9, p="172.19.0.0/16", h="0.0.0.0", m=0))
        self.assertEqual(runtime._win_vpn_plan(d).tun_addresses[0], "10.242.203.1/30")

    def test_binding_source_tls_peer_and_egress_are_independent_evidence(self):
        import struct
        import runtime
        plan = runtime._win_vpn_plan(self.snapshot())
        raw, tls = unittest.mock.MagicMock(), unittest.mock.MagicMock()
        raw.__enter__.return_value = raw
        raw.getsockopt.return_value = struct.pack("!I", plan.index)
        raw.getsockname.return_value = (plan.address, 42000)
        tls.__enter__.return_value = tls
        tls.recv.side_effect = [b"HTTP/1.0 200 OK\r\n\r\nip=1.1.1.1\n", b""]
        with patch.object(runtime.socket, "socket", return_value=raw), \
                patch.object(runtime.ssl, "create_default_context") as context:
            context.return_value.wrap_socket.return_value = tls
            self.assertEqual(runtime._win_trace(plan), ("1.1.1.1", plan.address))
            raw.bind.assert_called_once_with((plan.address, 0))
            raw.setsockopt.assert_called_once_with(runtime.socket.IPPROTO_IP, getattr(runtime.socket, "IP_UNICAST_IF", 31),
                                                   struct.pack("!I",plan.index))
            raw.connect.assert_called_once_with(("1.1.1.1", 443))
            context.return_value.wrap_socket.assert_called_once_with(raw, server_hostname="one.one.one.one",
                                                                    do_handshake_on_connect=False)
        for origin, source, ok in (("1.1.1.1", plan.address, True), ("9.9.9.9", plan.address, False),
                                   ("1.1.1.1", "192.168.10.5", False)):
            with patch.object(runtime, "win_vpn_revalidate") as identity, \
                    patch.object(runtime, "_win_trace", side_effect=[("1.1.1.1",plan.address),(origin,source)]):
                if ok:
                    self.assertTrue(runtime.win_vpn_verify_egress(plan))
                    self.assertEqual(identity.call_count, 2)
                else:
                    with self.assertRaises(RuntimeError): runtime.win_vpn_verify_egress(plan)

    def test_local_overview_distinguishes_ready_opaque_split_unknown_and_failed_reads(self):
        import runtime
        def classify(data):
            with patch.object(runtime, "_win_trace", side_effect=AssertionError("no network probe")):
                public = runtime.win_connection_overview(query=Mock(return_value=json.dumps(data)))
            self.assertEqual(set(public), {"state", "message", "can_preflight"})
            self.assertEqual(public["can_preflight"], public["state"] == "preflight_ready")
            for private in ("隧道 A", "192.168.", "10.8.0.", "208.67.", "secret.example"):
                self.assertNotIn(private, json.dumps(public, ensure_ascii=False))
            return public["state"]
        self.assertEqual(classify(self.snapshot()), "preflight_ready")
        opaque = self.snapshot()
        opaque["routes"].append(dict(i=3,p="9.9.9.9/32",h="192.168.10.1",m=1))
        self.assertEqual(classify(opaque), "full_unverified")
        scoped = self.snapshot()
        scoped["adapters"][1]["n"] = "secret.example"
        for row in scoped["selected"]:
            row.update(i=3, a="192.168.10.5", p="0.0.0.0/0")
        scoped["routes"] = scoped["routes"][:4]
        self.assertEqual(classify(scoped), "unconfirmed")
        scoped["routes"].append(dict(i=9,p="172.21.0.0/16",h="10.8.0.1",m=2))
        self.assertEqual(classify(scoped), "split")
        scoped["adapters"].pop()
        self.assertEqual(classify(scoped), "no_interface")
        self.assertEqual(classify({"selected": []}), "query_error")
        q = Mock(side_effect=RuntimeError("secret.example"))
        self.assertNotIn("secret.example", str(runtime.win_connection_overview(query=q)))

    def test_generic_vpn_tap_driver_tcp_outer_and_confirmed_udp_outer(self):
        import runtime
        tap = self.snapshot()
        tap["adapters"][1].update(t=6, tun_drv=True)
        self.assertEqual(runtime._win_vpn_plan(tap).index, 9)
        tap_untrusted = self.snapshot()
        tap_untrusted["adapters"][1].update(t=6, tun_drv=False)
        with self.assertRaisesRegex(RuntimeError, "以太型"):
            runtime._win_vpn_plan(tap_untrusted)

        tcp_vpn = self.snapshot()
        tcp_vpn["routes"].append(dict(i=3, p="8.8.4.4/32", h="192.168.10.1", m=1))
        tcp_vpn["tcp_peers"] = [dict(ip="8.8.4.4", proc="openvpn.exe")]
        self.assertEqual(runtime._win_vpn_plan(tcp_vpn).outer_addresses, ("8.8.4.4",))

        browser_spoof = self.snapshot()
        browser_spoof["routes"].append(dict(i=3, p="8.8.4.4/32", h="192.168.10.1", m=1))
        browser_spoof["tcp_peers"] = [dict(ip="8.8.4.4", proc="Claude.exe")]
        with self.assertRaises(runtime.OuterRouteConfirmationRequired):
            runtime._win_vpn_plan(browser_spoof)

        udp_vpn = self.snapshot(scoped=True)
        udp_vpn["routes"].append(dict(i=3, p="9.9.9.9/32", h="192.168.10.1", m=1))
        with self.assertRaises(runtime.OuterRouteConfirmationRequired) as ctx:
            runtime._win_vpn_plan(udp_vpn)
        self.assertEqual(ctx.exception.candidates, ("9.9.9.9",))
        admitted = runtime._win_vpn_plan(udp_vpn, confirmed_outer=("9.9.9.9",))
        self.assertEqual(admitted.outer_addresses, ("9.9.9.9",))
        # Revalidation preserves admitted outer addresses and rejects any newly added /32 bypass.
        self.assertEqual(runtime._win_vpn_plan(udp_vpn, expected=admitted), admitted)
        udp_vpn["routes"].append(dict(i=3, p="8.8.8.8/32", h="192.168.10.1", m=1))
        with self.assertRaisesRegex(RuntimeError, "公网路由"):
            runtime._win_vpn_plan(udp_vpn, expected=admitted)
        with self.assertRaisesRegex(RuntimeError, "无效"):
            runtime._win_vpn_plan(udp_vpn, confirmed_outer=("1.1.1.1",))

        # Ordinary non-VPN processes with TCP sockets do NOT auto-admit outer /32 routes.
        cli_spoof = self.snapshot()
        cli_spoof["routes"].append(dict(i=3, p="8.8.4.4/32", h="192.168.10.1", m=1))
        cli_spoof["tcp_peers"] = [dict(ip="8.8.4.4", proc="curl.exe")]
        with self.assertRaises(runtime.OuterRouteConfirmationRequired):
            runtime._win_vpn_plan(cli_spoof)

    def test_windows_loopback_v6_sinks_openvpn_connect_and_overlay_revalidation(self):
        import runtime
        def loopback_snapshot(*, overlay=False, fwd=False, sink_mismatch=False):
            d = self.snapshot(scoped=True, overlay=overlay)
            d["adapters"].insert(0, {
                "i": 1, "n": "Loopback Pseudo-Interface 1",
                "g": "{00000000-0000-4000-8000-000000000001}",
                "t": 24, "hw": False, "physical": False, "vms": False, "tun_drv": False,
            })
            d["adapters"][2]["tun_drv"] = True
            d["ifs"].append({"i": 1, "family": 23, "metric": 75, "fwd": fwd})
            d["ips"].append({"i": 1, "a": "::1", "p": 128})
            d["routes"].extend([
                {"i": 1, "p": "::1/128", "h": "::", "m": 256},
                {"i": 1, "p": "fe80::/64", "h": "::", "m": 256},
                {"i": 1, "p": "2000::/4", "h": "::", "m": 256},
                {"i": 1, "p": "3000::/4", "h": "::", "m": 256},
                {"i": 3, "p": "9.9.9.9/32", "h": "192.168.10.1", "m": 1},
            ])
            if not overlay:
                d["v6_sinks"] = [
                    {"p": "2000::/4", "i": 3 if sink_mismatch else 1, "matched": "2000::/4", "h": "::"},
                    {"p": "3000::/4", "i": 1, "matched": "3000::/4", "h": "::"},
                ]
            else:
                d["v6_sinks"] = [
                    {"p": "2000::/4", "i": 1, "matched": "2000::/4", "h": "::"},
                    {"p": "3000::/4", "i": 3 if sink_mismatch else 1, "matched": "3000::/4", "h": "::"},
                ]
                d["selected"][-1] = {"to": "2606:4700:4700::1111", "i": 1, "a": "::1", "p": "2000::/4"}
            return d

        base = loopback_snapshot()
        with self.assertRaises(runtime.OuterRouteConfirmationRequired) as ctx:
            runtime._win_vpn_plan(base)
        self.assertEqual(ctx.exception.candidates, ("9.9.9.9",))
        self.assertIsNotNone(ctx.exception.binding)
        overview = runtime.win_connection_overview(query=Mock(return_value=json.dumps(base)))
        self.assertEqual(overview["state"], "full_unverified")
        self.assertNotIn("9.9.9.9", overview["message"])

        admitted = runtime._win_vpn_plan(base, confirmed_outer=("9.9.9.9",))
        self.assertEqual(admitted.outer_addresses, ("9.9.9.9",))
        over = loopback_snapshot(overlay=True)
        self.assertEqual(runtime._win_vpn_plan(over, expected=admitted, overlay=19), admitted)

        # Counterexamples must fail closed.
        missing_sinks = loopback_snapshot()
        del missing_sinks["v6_sinks"]
        with self.assertRaisesRegex(RuntimeError, "公网路由"):
            runtime._win_vpn_plan(missing_sinks, confirmed_outer=("9.9.9.9",))
        missing_v6_if = loopback_snapshot()
        missing_v6_if["ifs"] = [r for r in missing_v6_if["ifs"] if not (r["i"] == 1 and r["family"] == 23)]
        with self.assertRaisesRegex(RuntimeError, "公网路由"):
            runtime._win_vpn_plan(missing_v6_if, confirmed_outer=("9.9.9.9",))
        fwd_on = loopback_snapshot(fwd=True)
        with self.assertRaisesRegex(RuntimeError, "公网路由"):
            runtime._win_vpn_plan(fwd_on, confirmed_outer=("9.9.9.9",))
        if overlay_wrong := loopback_snapshot(overlay=True):
            overlay_wrong["selected"][-1]["i"] = 3
            with self.assertRaisesRegex(RuntimeError, "预期网卡|路由表"):
                runtime._win_vpn_plan(overlay_wrong, expected=admitted, overlay=19)
        overlay_3000_mismatch = loopback_snapshot(overlay=True, sink_mismatch=True)
        with self.assertRaisesRegex(RuntimeError, "公网路由"):
            runtime._win_vpn_plan(overlay_3000_mismatch, expected=admitted, overlay=19)
        overlay_uninstalled_match = loopback_snapshot(overlay=True)
        overlay_uninstalled_match["v6_sinks"][0] = {"p": "2000::/4", "i": 19, "matched": "2000::/4", "h": "::"}
        with self.assertRaisesRegex(RuntimeError, "公网路由"):
            runtime._win_vpn_plan(overlay_uninstalled_match, expected=admitted, overlay=19)
        mismatch = loopback_snapshot(sink_mismatch=True)
        with self.assertRaisesRegex(RuntimeError, "公网路由"):
            runtime._win_vpn_plan(mismatch, confirmed_outer=("9.9.9.9",))
        phys_shadow = loopback_snapshot()
        phys_shadow["routes"].append({"i": 3, "p": "2000::/5", "h": "::", "m": 1})
        with self.assertRaisesRegex(RuntimeError, "公网路由"):
            runtime._win_vpn_plan(phys_shadow, confirmed_outer=("9.9.9.9",))

    @unittest.skipUnless(sys.platform == "win32", "requires the Windows network cmdlets")
    def test_actual_windows_snapshot_reads_only_current_compartment(self):
        import runtime
        data = runtime._win_vpn_read()
        self.assertTrue(data["adapters"])
        self.assertEqual({r["to"] for r in data["selected"]}, {"1.1.1.1", "208.67.222.222"})
        self.assertTrue(all(r["i"] > 0 and r["a"] for r in data["selected"]))
