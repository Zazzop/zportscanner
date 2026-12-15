#!/usr/bin/env python3
"""zportscanner - a fast, dependency-free TCP connect port scanner.

Only scan hosts you own or have explicit permission to test.
"""

from __future__ import annotations

import argparse
import csv
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

__version__ = "2.1.0"

MIN_PORT = 1
MAX_PORT = 65535
DEFAULT_PORTS = "1-1024"
DEFAULT_TIMEOUT = 1.0
DEFAULT_WORKERS = 200
DEFAULT_INTERACTIVE_OUTPUT = "open_ports.txt"
OUTPUT_FORMATS = ("txt", "json", "csv")

# Commonly exposed TCP ports, used by the "top" keyword in a port spec.
TOP_PORTS = (
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1521, 1720, 1723, 1755, 1900, 2000, 2001,
    2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051,
    5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6379,
    6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999,
    10000, 27017, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
)

# Names for common ports that the OS services database often lacks
# (the Windows one in particular is small).
FALLBACK_SERVICES = {
    902: "vmware-auth", 912: "vmware-authd", 1433: "ms-sql-s",
    1521: "oracle", 2375: "docker", 2376: "docker-tls", 3000: "http-dev",
    3306: "mysql", 3389: "ms-wbt-server", 5000: "upnp/http-dev",
    5357: "wsdapi", 5432: "postgresql", 5900: "vnc", 5985: "winrm",
    5986: "winrm-https", 6379: "redis", 6443: "kubernetes-api",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
    9000: "http-alt", 9090: "http-alt", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}

Address = Tuple  # a socket address tuple as returned by getaddrinfo


@dataclass(frozen=True)
class Target:
    """A resolved scan target."""

    host: str
    family: int
    sockaddr: Address

    @property
    def ip(self) -> str:
        return self.sockaddr[0]

    def address_for(self, port: int) -> Address:
        # Keep IPv6 flowinfo/scope id; only swap the port.
        return (self.sockaddr[0], port) + tuple(self.sockaddr[2:])


@dataclass
class PortResult:
    port: int
    service: str = "unknown"
    banner: str = ""
    product: str = ""
    version: str = ""
    os_hint: str = ""
    cpe: str = ""
    extra: str = ""
    vulns: List[dict] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Parsing and resolution
# --------------------------------------------------------------------------- #
def _parse_port(text: str) -> int:
    text = text.strip()
    if not text.isdigit():
        raise ValueError(f"invalid port: {text!r}")
    port = int(text)
    if not MIN_PORT <= port <= MAX_PORT:
        raise ValueError(f"port out of range ({MIN_PORT}-{MAX_PORT}): {port}")
    return port


def parse_ports(spec: str) -> List[int]:
    """Turn a port spec into a sorted list of unique ports.

    Accepted forms, combinable with commas:
      ``80``  ``1-1024``  ``22,80,443``  ``top`` (common ports)  ``all`` or ``-``
    """
    ports = set()
    tokens = [t.strip() for t in spec.split(",")]
    if not any(tokens):
        raise ValueError("empty port specification")
    for token in tokens:
        if not token:
            continue
        lowered = token.lower()
        if lowered in ("all", "-"):
            ports.update(range(MIN_PORT, MAX_PORT + 1))
        elif lowered == "top":
            ports.update(TOP_PORTS)
        elif "-" in token:
            start_text, _, end_text = token.partition("-")
            start, end = _parse_port(start_text), _parse_port(end_text)
            if start > end:
                raise ValueError(f"start port is greater than end port: {token}")
            ports.update(range(start, end + 1))
        else:
            ports.add(_parse_port(token))
    return sorted(ports)


def resolve_target(host: str, ipv6: bool = False) -> Target:
    """Resolve ``host`` once, preferring IPv4 unless ``ipv6`` is set.

    Raises ``socket.gaierror`` if the name cannot be resolved.
    """
    family = socket.AF_INET6 if ipv6 else socket.AF_UNSPEC
    infos = socket.getaddrinfo(host, None, family, socket.SOCK_STREAM)
    if not ipv6:
        infos.sort(key=lambda info: info[0] != socket.AF_INET)
    fam, _, _, _, sockaddr = infos[0]
    return Target(host=host, family=fam, sockaddr=sockaddr)


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return FALLBACK_SERVICES.get(port, "unknown")


# --------------------------------------------------------------------------- #
# Scanning
# --------------------------------------------------------------------------- #
def _read_banner(sock: socket.socket, timeout: float) -> str:
    sock.settimeout(timeout)
    try:
        data = sock.recv(1024)
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace").strip()
    first_line = text.splitlines()[0] if text else ""
    return first_line[:120]


def check_port(
    target: Target, port: int, timeout: float, grab_banner: bool = False
) -> Optional[PortResult]:
    """Return a PortResult if ``port`` accepts a TCP connection, else None."""
    try:
        with socket.socket(target.family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex(target.address_for(port)) != 0:
                return None
            banner = _read_banner(sock, timeout) if grab_banner else ""
    except OSError:
        return None
    return PortResult(port=port, banner=banner)


def scan(
    target: Target,
    ports: Sequence[int],
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    grab_banner: bool = False,
    on_open: Optional[Callable[[PortResult], None]] = None,
    on_progress: Optional[Callable[[int, int], None]] = None,
) -> List[PortResult]:
    """Scan ``ports`` on ``target`` with a bounded thread pool.

    Results are returned sorted by port number.
    """
    if not ports:
        return []
    results: List[PortResult] = []
    total = len(ports)
    executor = ThreadPoolExecutor(max_workers=max(1, min(workers, total)))
    try:
        futures = [
            executor.submit(check_port, target, port, timeout, grab_banner)
            for port in ports
        ]
        for done, future in enumerate(as_completed(futures), start=1):
            result = future.result()
            if result is not None:
                result.service = service_name(result.port)
                results.append(result)
                if on_open:
                    on_open(result)
            if on_progress:
                on_progress(done, total)
    finally:
        # On Ctrl+C, drop queued work instead of waiting for every port.
        executor.shutdown(wait=False, cancel_futures=True)
    results.sort(key=lambda r: r.port)
    return results


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def detect_format(path: str, requested: Optional[str]) -> str:
    if requested:
        return requested
    suffix = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    return suffix if suffix in OUTPUT_FORMATS else "txt"


def write_results(
    path: str,
    fmt: str,
    target: Target,
    results: Iterable[PortResult],
    scanned: int,
    elapsed: float,
) -> None:
    results = list(results)
    if fmt == "json":
        payload = {
            "scanner": f"zportscanner {__version__}",
            "host": target.host,
            "ip": target.ip,
            "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ports_scanned": scanned,
            "elapsed_seconds": round(elapsed, 3),
            "open_ports": [asdict(r) for r in results],
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
            f.write("\n")
    elif fmt == "csv":
        with open(path, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["host", "ip", "port", "service", "product",
                             "version", "os", "max_cvss", "cves", "banner"])
            for r in results:
                cves = ";".join(v.get("cve", "") for v in r.vulns)
                scores = [v.get("cvss") for v in r.vulns if v.get("cvss") is not None]
                max_cvss = max(scores) if scores else ""
                writer.writerow([target.host, target.ip, r.port, r.service,
                                 r.product, r.version, r.os_hint, max_cvss,
                                 cves, r.banner])
    else:
        # Plain text: one port per line, same as the original script.
        with open(path, "w", encoding="utf-8") as f:
            for r in results:
                f.write(f"{r.port}\n")


def format_result(result: PortResult) -> str:
    line = f"{result.port:>5}/tcp  open  {result.service}"
    detail = result.extra or result.banner
    label = " ".join(x for x in (result.product, result.version) if x)
    if result.os_hint:
        label = f"{label} ({result.os_hint})" if label else result.os_hint
    if label:
        line += f"  | {label}"
    elif detail:
        line += f"  | {detail}"
    return line


# --------------------------------------------------------------------------- #
# Assessment: fingerprint open ports and look up known vulnerabilities
# --------------------------------------------------------------------------- #
def assess_open_ports(
    target: "Target",
    results: Sequence[PortResult],
    timeout: float,
    do_lookup: bool = True,
    api_key: Optional[str] = None,
    max_cves: int = 8,
    min_cvss: float = 0.0,
    include_poc: bool = False,
    on_message: Optional[Callable[[str], None]] = None,
) -> List[str]:
    """Fingerprint each open port and attach candidate CVEs in place.

    Returns a list of non-fatal warnings (e.g. a failed NVD lookup).
    """
    import zp_fingerprint as fpmod  # local import: only needed for assessment
    warnings: List[str] = []
    client = None
    if do_lookup:
        try:
            import zp_vulns as vulns
            client = vulns.NVDClient(api_key=api_key, timeout=max(timeout, 25.0))
        except Exception as exc:  # pragma: no cover - import guard
            warnings.append(f"vulnerability lookup unavailable: {exc}")
            do_lookup = False

    for r in results:
        fp = fpmod.fingerprint_port(
            target.host, target.address_for(r.port), target.family,
            r.port, r.banner, timeout,
        )
        r.product, r.version = fp.product, fp.version
        r.os_hint, r.cpe, r.extra = fp.os_hint, fp.cpe, fp.extra
        if on_message:
            on_message(format_result(r))
        if not (do_lookup and client and fp.identified):
            continue
        try:
            found = client.lookup(fp, max_results=max_cves, min_cvss=min_cvss)
        except Exception as exc:
            warnings.append(f"port {r.port}: {exc}")
            continue
        for v in found:
            entry = v.to_dict()
            if include_poc:
                import zp_vulns as vulns
                entry["verification"] = vulns.verification(
                    target.host, r.port, fp, v)
            r.vulns.append(entry)
            if on_message:
                score = f"{v.cvss}" if v.cvss is not None else "n/a"
                sev = f" {v.severity}" if v.severity else ""
                flag = "in-range" if v.confidence == "in-range" else "version?"
                on_message(
                    f"         - {v.cve_id}  CVSS {score}{sev}  [{flag}]  {v.url}")
                if include_poc and entry.get("verification"):
                    for ln in entry["verification"]["snippet"].splitlines():
                        on_message(f"             {ln}")
    return warnings


class Progress:
    """A throttled one-line progress indicator on stderr."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled
        self._last = 0.0

    def update(self, done: int, total: int) -> None:
        if not self.enabled:
            return
        now = time.monotonic()
        if done != total and now - self._last < 0.1:
            return
        self._last = now
        sys.stderr.write(f"\r  scanned {done}/{total} ({done * 100 // total}%)")
        sys.stderr.flush()

    def clear(self) -> None:
        if self.enabled:
            sys.stderr.write("\r" + " " * 40 + "\r")
            sys.stderr.flush()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _ports_arg(value: str) -> List[int]:
    try:
        return parse_ports(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}") from None
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {value!r}") from None
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zportscanner",
        description="Fast TCP connect port scanner. Run without arguments "
        "for interactive mode.",
        epilog="Only scan hosts you own or have permission to test.",
    )
    parser.add_argument("host", help="target hostname or IP address")
    parser.add_argument(
        "-p", "--ports", type=_ports_arg, default=parse_ports(DEFAULT_PORTS),
        metavar="SPEC",
        help="ports to scan, e.g. 80 | 1-1024 | 22,80,443 | top | all "
        f"(default: {DEFAULT_PORTS})",
    )
    parser.add_argument(
        "-t", "--timeout", type=_positive_float, default=DEFAULT_TIMEOUT,
        metavar="SEC",
        help=f"connect timeout per port in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "-w", "--workers", type=_positive_int, default=DEFAULT_WORKERS,
        metavar="N",
        help=f"number of concurrent connections (default: {DEFAULT_WORKERS})",
    )
    parser.add_argument(
        "-b", "--banner", action="store_true",
        help="try to read a service banner from open ports",
    )
    parser.add_argument(
        "-6", "--ipv6", action="store_true", help="resolve and scan over IPv6",
    )
    assess = parser.add_argument_group("assessment (authorized testing only)")
    assess.add_argument(
        "-A", "--assess", action="store_true",
        help="fingerprint open services and look up known CVEs (implies -b)",
    )
    assess.add_argument(
        "--no-vuln-lookup", action="store_true",
        help="with -A, fingerprint only; do not query the CVE database",
    )
    assess.add_argument(
        "--poc", action="store_true",
        help="with -A, include a safe, read-only verification snippet per CVE",
    )
    assess.add_argument(
        "--max-cves", type=_positive_int, default=8, metavar="N",
        help="most CVEs to report per service, by CVSS (default: 8)",
    )
    assess.add_argument(
        "--min-cvss", type=float, default=0.0, metavar="SCORE",
        help="ignore CVEs below this CVSS base score (default: 0)",
    )
    assess.add_argument(
        "--nvd-api-key", metavar="KEY", default=None,
        help="NVD API key for higher rate limits (or set NVD_API_KEY)",
    )
    parser.add_argument(
        "-o", "--output", metavar="FILE",
        help="write results to FILE (format taken from the extension: "
        ".txt, .json or .csv)",
    )
    parser.add_argument(
        "-f", "--format", choices=OUTPUT_FORMATS,
        help="output file format, overrides the file extension",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true",
        help="print only the open port numbers",
    )
    parser.add_argument(
        "-V", "--version", action="version", version=f"%(prog)s {__version__}",
    )
    return parser


def _prompt(question: str, parse: Callable[[str], object]):
    while True:
        answer = input(question).strip()
        try:
            return parse(answer)
        except ValueError as exc:
            print(f"  {exc}. Please try again.")


def interactive_args() -> argparse.Namespace:
    """Ask for the target the way the original script did."""

    def parse_host(text: str) -> str:
        if not text:
            raise ValueError("host cannot be empty")
        return text

    host = _prompt("Enter the target host to scan: ", parse_host)
    start = _prompt("Enter the start port to scan: ", _parse_port)
    end = _prompt("Enter the end port to scan: ", _parse_port)
    if start > end:
        start, end = end, start
    return argparse.Namespace(
        host=host,
        ports=list(range(start, end + 1)),
        timeout=DEFAULT_TIMEOUT,
        workers=DEFAULT_WORKERS,
        banner=False,
        ipv6=False,
        output=DEFAULT_INTERACTIVE_OUTPUT,
        format=None,
        quiet=False,
        assess=False,
        no_vuln_lookup=False,
        poc=False,
        max_cves=8,
        min_cvss=0.0,
        nvd_api_key=None,
    )


def run(args: argparse.Namespace) -> int:
    try:
        target = resolve_target(args.host, ipv6=args.ipv6)
    except (socket.gaierror, UnicodeError) as exc:
        print(f"error: could not resolve host {args.host!r}: {exc}", file=sys.stderr)
        return 1

    ports = args.ports
    if not args.quiet:
        shown = target.host if target.host == target.ip else f"{target.host} ({target.ip})"
        print(f"Scanning {shown}: {len(ports)} port(s), "
              f"{args.workers} workers, {args.timeout}s timeout")

    progress = Progress(enabled=not args.quiet and sys.stderr.isatty())

    def on_open(result: PortResult) -> None:
        if not args.quiet:
            progress.clear()
            print(format_result(result))

    grab_banner = args.banner or args.assess
    started = time.monotonic()
    try:
        results = scan(
            target, ports, timeout=args.timeout, workers=args.workers,
            grab_banner=grab_banner, on_open=on_open, on_progress=progress.update,
        )
    except KeyboardInterrupt:
        progress.clear()
        print("\nScan interrupted.", file=sys.stderr)
        return 130
    elapsed = time.monotonic() - started
    progress.clear()

    if args.quiet:
        for r in results:
            print(r.port)
    else:
        print(f"Done in {elapsed:.2f}s: {len(results)} open of {len(ports)} scanned.")

    if args.assess and results:
        if not args.quiet:
            action = ("Fingerprinting services" if args.no_vuln_lookup
                      else "Fingerprinting services and querying NVD for CVEs")
            print(f"\n{action} on {len(results)} open port(s)...")
        try:
            warnings = assess_open_ports(
                target, results, timeout=max(args.timeout, 5.0),
                do_lookup=not args.no_vuln_lookup, api_key=args.nvd_api_key,
                max_cves=args.max_cves, min_cvss=args.min_cvss,
                include_poc=args.poc,
                on_message=(None if args.quiet else print),
            )
        except KeyboardInterrupt:
            print("\nAssessment interrupted.", file=sys.stderr)
            return 130
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
        if not args.quiet:
            total_cves = sum(len(r.vulns) for r in results)
            print(f"\nAssessment complete: {total_cves} candidate CVE(s) found. "
                  "Candidates need manual, authorized confirmation.")

    if args.output:
        fmt = detect_format(args.output, args.format)
        try:
            write_results(args.output, fmt, target, results, len(ports), elapsed)
        except OSError as exc:
            print(f"error: could not write {args.output}: {exc}", file=sys.stderr)
            return 1
        if not args.quiet:
            print(f"Results written to {args.output} ({fmt}).")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if not argv:
        try:
            args = interactive_args()
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled.", file=sys.stderr)
            return 130
    else:
        args = build_parser().parse_args(argv)
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
