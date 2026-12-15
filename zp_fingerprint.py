"""Service and OS fingerprinting for zportscanner.

Detection is passive where possible (read the banner the service sends) and
otherwise uses small, read-only probes (an HTTP ``HEAD``, a TLS handshake).
Nothing here sends a payload that changes state on the target.
"""

from __future__ import annotations

import re
import socket
import ssl
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

# A product we can look up in a vulnerability database. The CPE vendor/product
# let us build a precise ``cpe:2.3:a:<vendor>:<product>:<version>`` match.
@dataclass
class Fingerprint:
    product: str = ""            # human name, e.g. "OpenSSH"
    version: str = ""            # e.g. "8.2p1"
    cpe_vendor: str = ""         # e.g. "openbsd"
    cpe_product: str = ""        # e.g. "openssh"
    os_hint: str = ""            # e.g. "Ubuntu Linux"
    extra: str = ""              # anything else worth showing (TLS version, CN)
    source: str = ""             # "banner", "http", "tls"

    @property
    def identified(self) -> bool:
        return bool(self.product)

    @property
    def cpe(self) -> str:
        if not (self.cpe_vendor and self.cpe_product):
            return ""
        version = self.version or "*"
        return f"cpe:2.3:a:{self.cpe_vendor}:{self.cpe_product}:{version}:*:*:*:*:*:*:*"

    def label(self) -> str:
        bits = [b for b in (self.product, self.version) if b]
        text = " ".join(bits) if bits else ""
        if self.os_hint:
            text = f"{text} ({self.os_hint})" if text else self.os_hint
        if self.extra:
            text = f"{text} [{self.extra}]" if text else self.extra
        return text


# --------------------------------------------------------------------------- #
# Banner signatures
# --------------------------------------------------------------------------- #
# Each entry: (compiled regex, product, cpe_vendor, cpe_product). The first
# capture group, if any, is the version. Order matters: more specific first.
_SIG = [
    (r"OpenSSH[_/]([\w.]+)", "OpenSSH", "openbsd", "openssh"),
    (r"\bProFTPD\s+([\w.]+)", "ProFTPD", "proftpd", "proftpd"),
    (r"\bPure-FTPd\b", "Pure-FTPd", "pureftpd", "pure-ftpd"),
    (r"\bvsFTPd\s+([\w.]+)", "vsftpd", "vsftpd", "vsftpd"),
    (r"\bFileZilla Server(?:\s+version)?\s+([\w.]+)", "FileZilla Server",
     "filezilla-project", "filezilla_server"),
    (r"\bnginx/?([\w.]+)?", "nginx", "nginx", "nginx"),
    (r"Apache/([\w.]+)", "Apache httpd", "apache", "http_server"),
    (r"Apache(?:\b)", "Apache httpd", "apache", "http_server"),
    (r"Microsoft-IIS/([\w.]+)", "Microsoft IIS", "microsoft", "internet_information_services"),
    (r"\blighttpd/([\w.]+)", "lighttpd", "lighttpd", "lighttpd"),
    (r"\bPostfix\b", "Postfix", "postfix", "postfix"),
    (r"\bExim\s+([\w.]+)", "Exim", "exim", "exim"),
    (r"\bSendmail\b.*?\s([\d.]+)", "Sendmail", "proofpoint", "sendmail"),
    (r"\b(?:MariaDB)[- ]([\w.]+)", "MariaDB", "mariadb", "mariadb"),
    (r"\b([\d.]+)-MariaDB", "MariaDB", "mariadb", "mariadb"),
    (r"\bmysql_native_password", "MySQL", "oracle", "mysql"),
    (r"\b([\d.]+)\b.*mysql", "MySQL", "oracle", "mysql"),
    (r"Redis.{0,40}?version[:= ]+([\w.]+)", "Redis", "redis", "redis"),
    (r"\bProxmox\b", "Proxmox", "proxmox", "proxmox_ve"),
    (r"\bDropbear(?:_|\s+sshd_)?([\w.]+)?", "Dropbear SSH", "dropbear_ssh_project", "dropbear_ssh"),
]
_COMPILED = [(re.compile(p, re.IGNORECASE), name, v, pr) for p, name, v, pr in _SIG]

# OS tokens that appear inside banners (mostly OpenSSH's suffix).
_OS_TOKENS = [
    (r"Ubuntu", "Ubuntu Linux"),
    (r"Debian", "Debian Linux"),
    (r"Raspbian", "Raspbian Linux"),
    (r"FreeBSD", "FreeBSD"),
    (r"CentOS", "CentOS Linux"),
    (r"Red\s*Hat|RHEL|el\d", "Red Hat Linux"),
    (r"Win(?:dows|32|64|NT)|Microsoft-IIS", "Windows"),
    (r"Darwin|Mac\s*OS", "macOS"),
    (r"Alpine", "Alpine Linux"),
]
_OS_COMPILED = [(re.compile(p, re.IGNORECASE), name) for p, name in _OS_TOKENS]


def _os_from_text(text: str) -> str:
    for rx, name in _OS_COMPILED:
        if rx.search(text):
            return name
    return ""


def fingerprint_banner(banner: str, source: str = "banner") -> Fingerprint:
    """Match a raw banner string against the known service signatures."""
    fp = Fingerprint(source=source)
    if not banner:
        return fp
    for rx, name, vendor, product in _COMPILED:
        m = rx.search(banner)
        if not m:
            continue
        fp.product = name
        fp.cpe_vendor, fp.cpe_product = vendor, product
        if m.groups() and m.group(1):
            fp.version = m.group(1)
        break
    fp.os_hint = _os_from_text(banner)
    return fp


# --------------------------------------------------------------------------- #
# Active, read-only probes
# --------------------------------------------------------------------------- #
_HTTP_PORTS = {80, 81, 591, 2080, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9090}
_TLS_PORTS = {443, 465, 563, 636, 853, 989, 990, 993, 995, 8443, 9443}

# A deliberately minimal, read-only request. HEAD asks for headers only.
_HTTP_HEAD = (
    "HEAD / HTTP/1.0\r\n"
    "Host: {host}\r\n"
    "User-Agent: zportscanner\r\n"
    "Connection: close\r\n\r\n"
)
_SERVER_RE = re.compile(r"^Server:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_POWERED_RE = re.compile(r"^X-Powered-By:\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def _recv_some(sock: socket.socket, timeout: float, limit: int = 4096) -> bytes:
    sock.settimeout(timeout)
    chunks, total = [], 0
    try:
        while total < limit:
            data = sock.recv(min(2048, limit - total))
            if not data:
                break
            chunks.append(data)
            total += len(data)
    except OSError:
        pass
    return b"".join(chunks)


def probe_http(host: str, address, family: int, timeout: float) -> Optional[Fingerprint]:
    """Send a read-only HTTP HEAD and read the Server header."""
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex(address) != 0:
                return None
            sock.sendall(_HTTP_HEAD.format(host=host).encode())
            raw = _recv_some(sock, timeout).decode("utf-8", "replace")
    except OSError:
        return None
    if not raw:
        return None
    server = _SERVER_RE.search(raw)
    powered = _POWERED_RE.search(raw)
    header_line = server.group(1).strip() if server else ""
    fp = fingerprint_banner(header_line, source="http")
    if not fp.identified and header_line:
        fp.product = header_line.split("/")[0].split()[0] if header_line else ""
        fp.extra = header_line
    if powered and powered.group(1).strip():
        extra = f"X-Powered-By: {powered.group(1).strip()}"
        fp.extra = f"{fp.extra}; {extra}" if fp.extra else extra
    if not fp.os_hint:
        fp.os_hint = _os_from_text(raw)
    return fp if (fp.identified or fp.extra) else None


def probe_tls(host: str, address, family: int, timeout: float) -> Optional[Fingerprint]:
    """Do a TLS handshake (no data sent) and read the version and cert CN."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(timeout)
            if raw.connect_ex(address) != 0:
                return None
            with ctx.wrap_socket(raw, server_hostname=host if _is_name(host) else None) as tls:
                version = tls.version() or ""
                cert = tls.getpeercert()
    except (OSError, ssl.SSLError, ValueError):
        return None
    fp = Fingerprint(source="tls")
    cn = ""
    if cert:
        for rdn in cert.get("subject", ()):  # type: ignore[union-attr]
            for key, value in rdn:
                if key == "commonName":
                    cn = value
    parts = [p for p in (version, (f"CN={cn}" if cn else "")) if p]
    fp.extra = " ".join(parts)
    return fp if fp.extra else None


def _is_name(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return False
    except OSError:
        return ":" not in host


def fingerprint_port(
    host: str,
    address,
    family: int,
    port: int,
    banner: str,
    timeout: float,
) -> Fingerprint:
    """Best-effort fingerprint for one open port.

    Starts from any banner already grabbed, then adds a read-only probe for
    HTTP and TLS ports when the banner alone was not enough.
    """
    fp = fingerprint_banner(banner) if banner else Fingerprint()

    if port in _TLS_PORTS:
        tls = probe_tls(host, address, family, timeout)
        if tls:
            # A TLS port usually speaks HTTP underneath; try to read Server too.
            inner = _probe_https(host, address, family, timeout)
            if inner and inner.identified:
                inner.extra = " ".join(p for p in (tls.extra, inner.extra) if p)
                return inner
            if not fp.identified:
                fp = tls
            else:
                fp.extra = " ".join(p for p in (tls.extra, fp.extra) if p)
            return fp

    if not fp.identified and port in _HTTP_PORTS:
        http = probe_http(host, address, family, timeout)
        if http:
            return http

    return fp


def _probe_https(host: str, address, family: int, timeout: float) -> Optional[Fingerprint]:
    """HTTP HEAD over TLS, to read the Server header of an HTTPS service."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(timeout)
            if raw.connect_ex(address) != 0:
                return None
            name = host if _is_name(host) else None
            with ctx.wrap_socket(raw, server_hostname=name) as tls:
                tls.sendall(_HTTP_HEAD.format(host=host).encode())
                data = _recv_some(tls, timeout).decode("utf-8", "replace")
    except (OSError, ssl.SSLError, ValueError):
        return None
    server = _SERVER_RE.search(data)
    if not server:
        return None
    fp = fingerprint_banner(server.group(1).strip(), source="tls")
    if not fp.identified:
        fp.product = server.group(1).strip()
    return fp
