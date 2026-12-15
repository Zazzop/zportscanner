"""Tests for zportscanner. They only ever touch localhost."""

import contextlib
import csv as csvmod
import io
import json
import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import zportscanner as zp  # noqa: E402


class Listener:
    """A TCP server on 127.0.0.1 that optionally sends a banner."""

    def __init__(self, banner: bytes = b""):
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            with conn:
                if self.banner:
                    try:
                        conn.sendall(self.banner)
                    except OSError:
                        pass

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=2)
        self.sock.close()


def free_port() -> int:
    """A port that was free a moment ago and is now closed."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


LOCALHOST = zp.Target(host="127.0.0.1", family=socket.AF_INET,
                      sockaddr=("127.0.0.1", 0))


class ParsePortsTests(unittest.TestCase):
    def test_single_list_and_range(self):
        self.assertEqual(zp.parse_ports("80"), [80])
        self.assertEqual(zp.parse_ports("443, 22,80"), [22, 80, 443])
        self.assertEqual(zp.parse_ports("20-23"), [20, 21, 22, 23])
        self.assertEqual(zp.parse_ports("20-22,21,80"), [20, 21, 22, 80])

    def test_keywords(self):
        self.assertEqual(len(zp.parse_ports("all")), 65535)
        self.assertEqual(zp.parse_ports("-"), zp.parse_ports("1-65535"))
        top = zp.parse_ports("top")
        self.assertIn(22, top)
        self.assertEqual(top, sorted(set(zp.TOP_PORTS)))

    def test_invalid_specs(self):
        for spec in ["", "0", "65536", "abc", "100-50", "1-", "80,x", "-5"]:
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    zp.parse_ports(spec)


class ResolveTests(unittest.TestCase):
    def test_ip_literal(self):
        target = zp.resolve_target("127.0.0.1")
        self.assertEqual(target.ip, "127.0.0.1")
        self.assertEqual(target.family, socket.AF_INET)
        self.assertEqual(target.address_for(8080), ("127.0.0.1", 8080))

    def test_unresolvable_host(self):
        with self.assertRaises(socket.gaierror):
            zp.resolve_target("no-such-host.invalid")


class ScanTests(unittest.TestCase):
    def test_finds_open_and_skips_closed(self):
        closed = free_port()
        with Listener() as server:
            results = zp.scan(LOCALHOST, [server.port, closed], timeout=1)
        self.assertEqual([r.port for r in results], [server.port])

    def test_results_sorted_and_callbacks(self):
        with Listener() as a, Listener() as b:
            ports = sorted([a.port, b.port, free_port()], reverse=True)
            opened, progress = [], []
            results = zp.scan(
                LOCALHOST, ports, timeout=1, workers=2,
                on_open=opened.append,
                on_progress=lambda done, total: progress.append((done, total)),
            )
        self.assertEqual([r.port for r in results], sorted([a.port, b.port]))
        self.assertEqual(len(opened), 2)
        self.assertEqual(progress[-1], (3, 3))

    def test_banner(self):
        with Listener(banner=b"SSH-2.0-TestServer\r\nextra\r\n") as server:
            results = zp.scan(LOCALHOST, [server.port], timeout=1, grab_banner=True)
        self.assertEqual(results[0].banner, "SSH-2.0-TestServer")

    def test_empty_port_list(self):
        self.assertEqual(zp.scan(LOCALHOST, []), [])


class OutputTests(unittest.TestCase):
    results = [zp.PortResult(22, "ssh", "SSH-2.0"), zp.PortResult(80, "http")]

    def write(self, name, fmt=None):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, name)
        zp.write_results(path, zp.detect_format(path, fmt), LOCALHOST,
                         self.results, scanned=100, elapsed=0.5)
        with open(path, encoding="utf-8") as f:
            return f.read()

    def test_txt(self):
        self.assertEqual(self.write("out.txt"), "22\n80\n")

    def test_json(self):
        data = json.loads(self.write("out.json"))
        self.assertEqual(data["ports_scanned"], 100)
        self.assertEqual([p["port"] for p in data["open_ports"]], [22, 80])
        self.assertEqual(data["open_ports"][0]["banner"], "SSH-2.0")

    def test_csv(self):
        rows = list(csvmod.reader(io.StringIO(self.write("out.csv"))))
        self.assertEqual(rows[0], ["host", "ip", "port", "service", "product",
                                   "version", "os", "max_cvss", "cves", "banner"])
        # PortResult(22, "ssh", "SSH-2.0") has no fingerprint/vuln data.
        self.assertEqual(rows[1], ["127.0.0.1", "127.0.0.1", "22", "ssh",
                                   "", "", "", "", "", "SSH-2.0"])

    def test_format_flag_overrides_extension(self):
        self.assertEqual(zp.detect_format("results.log", None), "txt")
        self.assertEqual(zp.detect_format("results.txt", "json"), "json")


class CliTests(unittest.TestCase):
    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = zp.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_scan_and_write_json(self):
        path = os.path.join(tempfile.mkdtemp(), "scan.json")
        with Listener() as server:
            code, out, _ = self.run_main(
                ["127.0.0.1", "-p", str(server.port), "-o", path])
        self.assertEqual(code, 0)
        self.assertIn(f"{server.port}/tcp  open", out)
        with open(path, encoding="utf-8") as f:
            self.assertEqual(json.load(f)["open_ports"][0]["port"], server.port)

    def test_quiet_prints_only_ports(self):
        with Listener() as server:
            code, out, _ = self.run_main(["127.0.0.1", "-q", "-p", str(server.port)])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), str(server.port))

    def test_bad_arguments(self):
        for argv in (["127.0.0.1", "-p", "70000"],
                     ["127.0.0.1", "-p", "90-10"],
                     ["127.0.0.1", "-t", "0"],
                     ["127.0.0.1", "-w", "abc"]):
            with self.subTest(argv=argv):
                code, _, err = self.run_main(argv)
                self.assertEqual(code, 2)
                self.assertIn("error", err)

    def test_unresolvable_host(self):
        code, _, err = self.run_main(["no-such-host.invalid", "-p", "80"])
        self.assertEqual(code, 1)
        self.assertIn("could not resolve", err)

    def test_interactive_mode(self):
        cwd = os.getcwd()
        os.chdir(tempfile.mkdtemp())
        try:
            with Listener() as server:
                answers = iter(["", "127.0.0.1", "abc", str(server.port),
                                str(server.port)])
                original_input = zp.input if hasattr(zp, "input") else None
                zp.input = lambda _prompt: next(answers)
                try:
                    code, out, _ = self.run_main([])
                finally:
                    if original_input is None:
                        del zp.input
            self.assertEqual(code, 0)
            self.assertIn("Please try again", out)
            with open(zp.DEFAULT_INTERACTIVE_OUTPUT, encoding="utf-8") as f:
                self.assertEqual(f.read(), f"{server.port}\n")
        finally:
            os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
