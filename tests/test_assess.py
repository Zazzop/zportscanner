"""Offline tests for the assessment feature (fingerprint + vuln lookup).

None of these tests touch the network. The one end-to-end test uses a local
listener on 127.0.0.1 and either skips the CVE lookup or monkeypatches it.
"""

import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import zportscanner as zp  # noqa: E402
import zp_fingerprint as fpm  # noqa: E402
import zp_vulns as vz  # noqa: E402


LOCALHOST = zp.Target(host="127.0.0.1", family=socket.AF_INET,
                      sockaddr=("127.0.0.1", 0))


class BannerListener:
    """A 127.0.0.1 TCP server that sends a fixed banner, then closes."""

    def __init__(self, banner: bytes):
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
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
                try:
                    conn.sendall(self.banner)
                    time.sleep(0.05)
                except OSError:
                    pass

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=2)
        self.sock.close()


# --------------------------------------------------------------------------- #
# Fingerprint signatures
# --------------------------------------------------------------------------- #
class FingerprintTests(unittest.TestCase):
    def test_openssh_ubuntu(self):
        fp = fpm.fingerprint_banner("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3")
        self.assertEqual(fp.product, "OpenSSH")
        self.assertEqual(fp.version, "8.2p1")
        self.assertEqual((fp.cpe_vendor, fp.cpe_product), ("openbsd", "openssh"))
        self.assertEqual(fp.os_hint, "Ubuntu Linux")
        self.assertEqual(fp.cpe,
                         "cpe:2.3:a:openbsd:openssh:8.2p1:*:*:*:*:*:*:*")
        self.assertTrue(fp.identified)

    def test_openssh_debian(self):
        fp = fpm.fingerprint_banner("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u2")
        self.assertEqual(fp.product, "OpenSSH")
        self.assertEqual(fp.version, "9.2p1")
        self.assertEqual(fp.os_hint, "Debian Linux")

    def test_apache(self):
        fp = fpm.fingerprint_banner("Apache/2.4.49 (Unix)")
        self.assertEqual(fp.product, "Apache httpd")
        self.assertEqual(fp.version, "2.4.49")
        self.assertEqual((fp.cpe_vendor, fp.cpe_product),
                         ("apache", "http_server"))

    def test_nginx(self):
        fp = fpm.fingerprint_banner("nginx/1.18.0")
        self.assertEqual(fp.product, "nginx")
        self.assertEqual(fp.version, "1.18.0")
        self.assertEqual((fp.cpe_vendor, fp.cpe_product), ("nginx", "nginx"))

    def test_vsftpd(self):
        fp = fpm.fingerprint_banner("220 (vsFTPd 3.0.3)")
        self.assertEqual(fp.product, "vsftpd")
        self.assertEqual(fp.version, "3.0.3")

    def test_iis(self):
        fp = fpm.fingerprint_banner("Microsoft-IIS/10.0")
        self.assertEqual(fp.product, "Microsoft IIS")
        self.assertEqual(fp.version, "10.0")
        self.assertEqual(fp.os_hint, "Windows")

    def test_proftpd(self):
        fp = fpm.fingerprint_banner("220 ProFTPD 1.3.5 Server ready")
        self.assertEqual(fp.product, "ProFTPD")
        self.assertEqual(fp.version, "1.3.5")

    def test_exim(self):
        fp = fpm.fingerprint_banner("220 mail ESMTP Exim 4.94 ready")
        self.assertEqual(fp.product, "Exim")
        self.assertEqual(fp.version, "4.94")

    def test_unknown_banner(self):
        fp = fpm.fingerprint_banner("some random text")
        self.assertFalse(fp.identified)
        self.assertEqual(fp.cpe, "")


# --------------------------------------------------------------------------- #
# Version parsing and range matching
# --------------------------------------------------------------------------- #
class VersionTupleTests(unittest.TestCase):
    def test_tuples(self):
        self.assertEqual(vz._ver_tuple("8.2p1"), (8, 2))
        self.assertEqual(vz._ver_tuple("9.3"), (9, 3))
        self.assertEqual(vz._ver_tuple("1.2.3"), (1, 2, 3))
        self.assertEqual(vz._ver_tuple(""), ())
        self.assertEqual(vz._ver_tuple("notaversion"), ())


class MatchBoundsTests(unittest.TestCase):
    def test_end_excluding(self):
        m = {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
             "versionEndExcluding": "9.3", "vulnerable": True}
        self.assertIs(vz._match_bounds((8, 2), m), True)
        self.assertIs(vz._match_bounds((9, 3), m), False)

    def test_start_and_end(self):
        m = {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "8.0", "versionEndExcluding": "8.9",
             "vulnerable": True}
        self.assertIs(vz._match_bounds((8, 2), m), True)
        self.assertIs(vz._match_bounds((7, 9), m), False)

    def test_exact_version(self):
        m = {"criteria": "cpe:2.3:a:openbsd:openssh:1.2:*:*:*:*:*:*:*",
             "vulnerable": True}
        self.assertIs(vz._match_bounds((8, 2), m), False)
        self.assertIs(vz._match_bounds((1, 2), m), True)

    def test_wildcard_no_bounds(self):
        m = {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
             "vulnerable": True}
        self.assertIsNone(vz._match_bounds((8, 2), m))


def _cve(*cpe_matches):
    """Build a minimal NVD-shaped cve dict from cpeMatch entries."""
    return {"configurations": [{"nodes": [{"cpeMatch": list(cpe_matches)}]}]}


class VersionAppliesTests(unittest.TestCase):
    def test_exact_old_versions_dropped(self):
        cve = _cve(
            {"criteria": "cpe:2.3:a:openbsd:openssh:1.2:*:*:*:*:*:*:*",
             "vulnerable": True},
            {"criteria": "cpe:2.3:a:openbsd:openssh:2.1:*:*:*:*:*:*:*",
             "vulnerable": True},
        )
        applies, conf = vz._version_applies(cve, "openssh", "8.2p1")
        self.assertFalse(applies)
        self.assertEqual(conf, "")

    def test_range_in_range(self):
        cve = _cve(
            {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
             "versionEndExcluding": "9.3", "vulnerable": True},
        )
        applies, conf = vz._version_applies(cve, "openssh", "8.2p1")
        self.assertTrue(applies)
        self.assertEqual(conf, "in-range")

    def test_product_absent(self):
        cve = _cve(
            {"criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*",
             "vulnerable": True},
        )
        applies, conf = vz._version_applies(cve, "openssh", "8.2p1")
        self.assertTrue(applies)
        self.assertEqual(conf, "version-unconfirmed")

    def test_only_wildcard(self):
        cve = _cve(
            {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
             "vulnerable": True},
        )
        applies, conf = vz._version_applies(cve, "openssh", "8.2p1")
        self.assertTrue(applies)
        self.assertEqual(conf, "version-unconfirmed")

    def test_no_product_given(self):
        applies, conf = vz._version_applies(_cve(), "", "8.2p1")
        self.assertTrue(applies)
        self.assertEqual(conf, "version-unconfirmed")


class ParseVulnsTests(unittest.TestCase):
    def _nvd(self):
        return {"vulnerabilities": [
            {"cve": {
                "id": "CVE-2023-IN",
                "metrics": {"cvssMetricV31": [{"cvssData": {
                    "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
                "descriptions": [{"lang": "en", "value": "In-range issue."}],
                "references": [{"url": "https://example.com/a"},
                               {"url": "https://example.com/a"}],
                "configurations": [{"nodes": [{"cpeMatch": [
                    {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                     "versionEndExcluding": "9.3", "vulnerable": True}]}]}],
            }},
            {"cve": {
                "id": "CVE-2000-OLD",
                "metrics": {"cvssMetricV2": [{"cvssData": {
                    "baseScore": 10.0}}]},
                "descriptions": [{"lang": "en", "value": "Old exact version."}],
                "references": [],
                "configurations": [{"nodes": [{"cpeMatch": [
                    {"criteria": "cpe:2.3:a:openbsd:openssh:1.2:*:*:*:*:*:*:*",
                     "vulnerable": True}]}]}],
            }},
        ]}

    def test_only_in_range_survives(self):
        vulns = vz._parse_vulns(self._nvd(), "openssh", "8.2p1")
        self.assertEqual([v.cve_id for v in vulns], ["CVE-2023-IN"])
        v = vulns[0]
        self.assertEqual(v.cvss, 9.8)
        self.assertEqual(v.severity, "CRITICAL")
        self.assertEqual(v.confidence, "in-range")
        # References de-duplicated.
        self.assertEqual(v.references, ["https://example.com/a"])

    def test_v2_severity_derived(self):
        # A v2-only CVE that is in range keeps a derived severity.
        data = {"vulnerabilities": [{"cve": {
            "id": "CVE-X",
            "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 7.5}}]},
            "descriptions": [{"lang": "en", "value": "x"}],
            "references": [],
            "configurations": [{"nodes": [{"cpeMatch": [
                {"criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                 "versionEndExcluding": "9.9", "vulnerable": True}]}]}],
        }}]}
        vulns = vz._parse_vulns(data, "openssh", "8.2p1")
        self.assertEqual(vulns[0].severity, "HIGH")


# --------------------------------------------------------------------------- #
# Verification snippet (safe / read-only)
# --------------------------------------------------------------------------- #
DANGEROUS = ("rm ", "DROP ", "shutdown", "/exploit", "payload=")


class VerificationTests(unittest.TestCase):
    def _vuln(self):
        return vz.Vuln(cve_id="CVE-2023-38408", cvss=9.8, severity="CRITICAL",
                       description="x", url="https://nvd/CVE-2023-38408")

    def test_generic_port_banner_check(self):
        fp = fpm.Fingerprint(product="OpenSSH", version="8.2p1",
                             cpe_vendor="openbsd", cpe_product="openssh",
                             source="banner")
        v = vz.verification("10.0.0.5", 22, fp, self._vuln())
        self.assertFalse(v["destructive"])
        self.assertIn("8.2p1", v["snippet"])
        self.assertIn("socket", v["snippet"])
        for tok in DANGEROUS:
            self.assertNotIn(tok, v["snippet"])

    def test_http_port_curl_check(self):
        fp = fpm.Fingerprint(product="Apache httpd", version="2.4.49",
                             cpe_vendor="apache", cpe_product="http_server",
                             source="http")
        v = vz.verification("10.0.0.5", 80, fp, self._vuln())
        self.assertFalse(v["destructive"])
        self.assertIn("2.4.49", v["snippet"])
        self.assertIn("curl", v["snippet"])
        for tok in DANGEROUS:
            self.assertNotIn(tok, v["snippet"])


# --------------------------------------------------------------------------- #
# End-to-end assessment (no network)
# --------------------------------------------------------------------------- #
class AssessEndToEndTests(unittest.TestCase):
    BANNER = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3\r\n"

    def test_fingerprint_only_no_lookup(self):
        with BannerListener(self.BANNER) as srv:
            results = zp.scan(LOCALHOST, [srv.port], timeout=1,
                              grab_banner=True)
            warnings = zp.assess_open_ports(
                LOCALHOST, results, timeout=1, do_lookup=False)
        self.assertEqual(warnings, [])
        r = results[0]
        self.assertEqual(r.product, "OpenSSH")
        self.assertEqual(r.version, "8.2p1")
        self.assertEqual(r.os_hint, "Ubuntu Linux")
        self.assertEqual(r.vulns, [])

    def test_lookup_path_monkeypatched(self):
        fixed = [vz.Vuln(cve_id="CVE-2023-38408", cvss=9.8, severity="CRITICAL",
                         description="PKCS#11 RCE", confidence="in-range",
                         url="https://nvd/CVE-2023-38408")]

        def fake_lookup(self, fp, max_results=8, min_cvss=0.0):
            return fixed

        original = vz.NVDClient.lookup
        vz.NVDClient.lookup = fake_lookup
        try:
            with BannerListener(self.BANNER) as srv:
                results = zp.scan(LOCALHOST, [srv.port], timeout=1,
                                  grab_banner=True)
                warnings = zp.assess_open_ports(
                    LOCALHOST, results, timeout=1, do_lookup=True,
                    include_poc=True)
        finally:
            vz.NVDClient.lookup = original
        self.assertEqual(warnings, [])
        r = results[0]
        self.assertEqual(len(r.vulns), 1)
        entry = r.vulns[0]
        self.assertEqual(entry["cve"], "CVE-2023-38408")
        self.assertEqual(entry["confidence"], "in-range")
        self.assertIn("verification", entry)
        self.assertFalse(entry["verification"]["destructive"])
        self.assertIn("8.2p1", entry["verification"]["snippet"])


if __name__ == "__main__":
    unittest.main()
