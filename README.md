# zportscanner

[![tests](https://github.com/Zazzop/zportscanner/actions/workflows/tests.yml/badge.svg)](https://github.com/Zazzop/zportscanner/actions/workflows/tests.yml)

A fast, single-file TCP port scanner written in pure Python. No dependencies, no install step. It can also fingerprint the services it finds and look up known CVEs for them (see [Vulnerability assessment](#vulnerability-assessment--a)).

[Türkçe](README.tr.md)

> **Only scan and assess hosts you own or have written permission to test.** Scanning or probing other people's systems can be illegal where you live and is against most providers' terms of service. The vulnerability assessment (`-A`) and PoC (`--poc`) features are for authorized security testing only. Everything they report is a *candidate* that still needs manual, authorized confirmation.

## Features

- **Fast and safe on resources**: a bounded thread pool (200 connections by default), so even a full 1–65535 scan does not spawn 65k threads.
- **Flexible port lists**: `80`, `1-1024`, `22,80,443`, `top` (about 100 common ports), `all`, or any mix of them.
- **Service names** for open ports, plus optional **banner grabbing** (`-b`).
- **Vulnerability assessment** (`-A`): fingerprints each service (product, version, OS hint) and looks up known CVEs from the NVD, with optional read-only verification snippets (`--poc`).
- **Output to file** as plain text, JSON or CSV.
- **IPv4 and IPv6** (`-6`), hostnames resolved once up front.
- **Clean errors** for bad hosts, bad ports and Ctrl+C. No tracebacks.
- **Interactive mode**: run it with no arguments and it asks for the host and port range, just like the original version.

## Requirements

Python 3.10 or newer. Works on Windows, Linux and macOS.

## Quick start

```bash
git clone https://github.com/Zazzop/zportscanner.git
cd zportscanner
python zportscanner.py scanme.nmap.org -p top
```

`scanme.nmap.org` is a host the Nmap project set up so people can test scanners against it. Please keep scans against it light.

## Usage

```text
python zportscanner.py HOST [-p SPEC] [-t SEC] [-w N] [-b] [-6]
                            [-A] [--no-vuln-lookup] [--poc] [--max-cves N]
                            [--min-cvss SCORE] [--nvd-api-key KEY]
                            [-o FILE] [-f FORMAT] [-q]
```

| Option | Description | Default |
|---|---|---|
| `HOST` | Hostname or IP address to scan | (required) |
| `-p`, `--ports SPEC` | Ports to scan: `80`, `1-1024`, `22,80,443`, `top`, `all` | `1-1024` |
| `-t`, `--timeout SEC` | Connect timeout per port, in seconds | `1.0` |
| `-w`, `--workers N` | Number of connections run at the same time | `200` |
| `-b`, `--banner` | Read the first line the service sends | off |
| `-6`, `--ipv6` | Resolve and scan over IPv6 | off |
| `-o`, `--output FILE` | Save results; the format comes from the extension (`.txt`, `.json`, `.csv`) | none |
| `-f`, `--format` | Force the file format: `txt`, `json` or `csv` | from extension |
| `-q`, `--quiet` | Print only the open port numbers, one per line | off |
| `-V`, `--version` | Show the version | |

**Assessment options** (authorized testing only — see [Vulnerability assessment](#vulnerability-assessment--a)):

| Option | Description | Default |
|---|---|---|
| `-A`, `--assess` | Fingerprint open services and look up known CVEs (implies `-b`) | off |
| `--no-vuln-lookup` | With `-A`, fingerprint only; do not query the CVE database (works offline) | off |
| `--poc` | With `-A`, include a safe, read-only verification snippet per CVE | off |
| `--max-cves N` | Most CVEs to report per service, ranked by CVSS | `8` |
| `--min-cvss SCORE` | Ignore CVEs below this CVSS base score | `0` |
| `--nvd-api-key KEY` | NVD API key for higher rate limits (or set `NVD_API_KEY`) | none |

### Examples

```bash
# Common ports on your router
python zportscanner.py 192.168.1.1 -p top

# Every port on your own machine, quickly
python zportscanner.py 127.0.0.1 -p all -t 0.3 -w 1000

# A few ports with banners, saved as JSON
python zportscanner.py myserver.local -p 21,22,25,80,443 -b -o result.json

# Port numbers only, for piping into other tools
python zportscanner.py 10.0.0.5 -p 1-10000 -q > open.txt

# Fingerprint services and look up CVEs on a host you are authorized to test
python zportscanner.py 192.168.1.10 -p top -A --min-cvss 7 -o report.json

# Interactive mode (writes open_ports.txt, like the original script)
python zportscanner.py
```

### Sample output

```text
$ python zportscanner.py 127.0.0.1 -p 1-2000
Scanning 127.0.0.1: 2000 port(s), 200 workers, 1.0s timeout
  135/tcp  open  epmap
  445/tcp  open  microsoft-ds
  912/tcp  open  vmware-authd
  902/tcp  open  vmware-auth
Done in 10.19s: 4 open of 2000 scanned.
```

Open ports are printed as soon as they are found, so the order on screen can vary. Files are always sorted by port.

### Output formats

- **txt**: one port number per line (same as the original `open_ports.txt`).
- **json**: host, IP, time of the scan, ports scanned, how long it took, and each open port with its service and banner. Under `-A`, each open port also carries `product`, `version`, `os_hint`, `cpe` and a `vulns` list; each vuln has `cve`, `cvss`, `severity`, `confidence`, `description` and `references`, plus a `verification` block (method, note, read-only snippet) when `--poc` is set.
- **csv**: columns `host,ip,port,service,product,version,os,max_cvss,cves,banner`, ready for Excel or a spreadsheet (`product`, `version`, `os`, `max_cvss` and `cves` are filled only under `-A`).

## Tuning tips

- On a local network, `-t 0.3` and `-w 500` make scans much faster.
- Over the internet or a slow VPN, raise the timeout (`-t 2`) so slow ports are not missed.
- Firewalls that drop packets make every closed port cost the full timeout. If a scan is slow, that is usually why.

## How it works

This is a TCP *connect* scan: for every port it tries a full TCP handshake. A port that accepts the connection is reported as open. Ports that refuse, time out or are filtered are not listed. It needs no admin or root rights, but the target can see and log the connections.

## Vulnerability assessment (`-A`)

> **Authorized security testing only.** Run `-A` and `--poc` only against systems you own or have written permission to test. Everything reported is a *candidate* — confirm it manually before acting on it.

With `-A`, zportscanner does two extra things for each open port:

1. **Fingerprint the service.** It reads the service banner and, for HTTP and TLS ports, sends a small read-only probe (an HTTP `HEAD` request, or a TLS handshake) to recover the product, version and an OS hint — for example `OpenSSH 8.2p1 (Ubuntu Linux)`. These probes send no payloads and change nothing on the target.
2. **Look up known CVEs.** It queries the public [NVD](https://nvd.nist.gov/) 2.0 API for vulnerabilities affecting that product and version, and lists them worst-first by CVSS.

### Candidates, not confirmations

NVD matches on CPE version *ranges*, which are broad, so every CVE is reported as a candidate and tagged with a confidence level:

- **`in-range`** — the detected version falls inside a vulnerable range NVD lists for this product. These are shown first.
- **`version?`** (version-unconfirmed) — NVD maps the product but the exact version could not be checked against a range (missing version, wildcard entry, or a keyword match). Review these by hand.

A candidate means "worth investigating", not "exploitable". Confirming a real vulnerability always needs manual, authorized testing.

### `--poc`: read-only verification

`--poc` adds a short *verification* snippet to each finding. These snippets are **read-only exposure checks**: they reconnect, re-read the live banner or `Server` header, and assert the version still matches what was fingerprinted. They **do not exploit anything**, send no attack payloads, and are non-destructive — they only prove the vulnerable version is still exposed. Proving actual exploitability is a separate, manual, authorized step.

### Network and privacy

- Assessment needs internet access to reach NVD. Add `--no-vuln-lookup` to fingerprint only (fully offline).
- Only **product and version strings** are sent to NVD (e.g. `OpenSSH 8.2p1`). No hostname, path or personal data is sent, and the request uses a generic `User-Agent`.
- Without an API key, NVD rate-limits anonymous clients to about 5 requests per 30 seconds, so lookups are throttled automatically. For faster, higher-volume lookups, request a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) and pass it with `--nvd-api-key` or the `NVD_API_KEY` environment variable.

### Example

```bash
python zportscanner.py 192.168.1.10 -p 22 -A --min-cvss 9 --poc
```

```text
Scanning 192.168.1.10: 1 port(s), 200 workers, 1.0s timeout
   22/tcp  open  ssh  | SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3
Done in 0.05s: 1 open of 1 scanned.

Fingerprinting services and querying NVD for CVEs on 1 open port(s)...
   22/tcp  open  ssh  | OpenSSH 8.2p1 (Ubuntu Linux)
         - CVE-2023-38408  CVSS 9.8 CRITICAL  [in-range]  https://nvd.nist.gov/vuln/detail/CVE-2023-38408
             import socket
             s = socket.create_connection(('192.168.1.10', 22), timeout=5)
             s.settimeout(5)
             banner = s.recv(1024).decode('utf-8', 'replace').strip()
             s.close()
             print('banner:', banner)
             assert '8.2p1' in banner, 'version changed; re-fingerprint'
             # Confirms OpenSSH 8.2p1 is still exposed on 192.168.1.10:22.

Assessment complete: 1 candidate CVE(s) found. Candidates need manual, authorized confirmation.
```

## Running the tests

The project ships a test suite built on Python's standard-library `unittest` —
there is nothing extra to install. All **43 tests run fully offline**: they
never connect to the internet or to any external host. They use a short-lived
listener on `127.0.0.1`, hand-built NVD responses, and a monkeypatched CVE
lookup, so they are safe and fast to run anywhere.

### What is covered

| File | Tests | Area |
|---|---|---|
| `tests/test_zportscanner.py` | 18 | Port-spec parsing, host resolution, the scan engine, txt/json/csv output, and the CLI (incl. interactive mode) |
| `tests/test_assess.py` | 25 | Service fingerprinting, the NVD version-range filter, CVE parsing, the read-only verification snippets, and end-to-end assessment |

### Run them

```bash
# From the repository root. Run the whole suite:
python -m unittest discover -s tests

# Same, but list every test as it runs (verbose):
python -m unittest discover -s tests -v
```

A successful run ends with a line like `Ran 43 tests in 25.3s` followed by `OK`.
(The ~25 s is almost all the full-range scan test waiting on closed localhost
ports; it is expected.)

### Use cases

| Goal | Command |
|---|---|
| Run everything | `python -m unittest discover -s tests` |
| Verbose output | `python -m unittest discover -s tests -v` |
| Only the scanner tests | `python -m unittest tests.test_zportscanner` |
| Only the assessment tests | `python -m unittest tests.test_assess` |
| One test class | `python -m unittest tests.test_assess.FingerprintTests` |
| One single test | `python -m unittest tests.test_assess.VersionAppliesTests.test_range_in_range` |
| Every test whose name matches a keyword | `python -m unittest discover -s tests -k version` |
| Stop at the first failure | `python -m unittest discover -s tests -f` |
| Quick sanity check (does it import and parse?) | `python -m py_compile zportscanner.py zp_fingerprint.py zp_vulns.py` |

### Adding your own test

Drop a `test_*.py` file in `tests/`, put your checks in methods named
`test_*` inside a `unittest.TestCase` subclass, and `discover` picks it up
automatically. Follow the existing files: they add the repo root to
`sys.path` at the top so `import zportscanner` works when the file is run
from anywhere. If your test needs an open port, start a listener on
`127.0.0.1:0` (the OS picks a free port) rather than a fixed or external one —
keep every test offline.

### Continuous integration

GitHub Actions runs the full suite on every push and pull request, across a
matrix of **Ubuntu, Windows and macOS × Python 3.10 and 3.13** (six jobs). The
workflow is `.github/workflows/tests.yml`; the badge at the top of this README
reflects its latest result.

## Using it as a module

```python
import zportscanner as zp

target = zp.resolve_target("127.0.0.1")
for result in zp.scan(target, zp.parse_ports("top"), timeout=0.5):
    print(result.port, result.service)
```
