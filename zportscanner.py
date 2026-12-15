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
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

__version__ = "2.0.0"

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
            writer.writerow(["host", "ip", "port", "service", "banner"])
            for r in results:
                writer.writerow([target.host, target.ip, r.port, r.service, r.banner])
    else:
        # Plain text: one port per line, same as the original script.
        with open(path, "w", encoding="utf-8") as f:
            for r in results:
                f.write(f"{r.port}\n")


def format_result(result: PortResult) -> str:
    line = f"{result.port:>5}/tcp  open  {result.service}"
    if result.banner:
        line += f"  | {result.banner}"
    return line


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

    started = time.monotonic()
    try:
        results = scan(
            target, ports, timeout=args.timeout, workers=args.workers,
            grab_banner=args.banner, on_open=on_open, on_progress=progress.update,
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
