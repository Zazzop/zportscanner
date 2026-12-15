# zportscanner

[![tests](https://github.com/Zazzop/zportscanner/actions/workflows/tests.yml/badge.svg)](https://github.com/Zazzop/zportscanner/actions/workflows/tests.yml)

A fast, single-file TCP port scanner written in pure Python. No dependencies, no install step.

[Türkçe](README.tr.md)

> **Only scan hosts you own or have written permission to test.** Scanning other people's systems can be illegal where you live and is against most providers' terms of service.

## Features

- **Fast and safe on resources**: a bounded thread pool (200 connections by default), so even a full 1–65535 scan does not spawn 65k threads.
- **Flexible port lists**: `80`, `1-1024`, `22,80,443`, `top` (about 100 common ports), `all`, or any mix of them.
- **Service names** for open ports, plus optional **banner grabbing** (`-b`).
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
python zportscanner.py HOST [-p SPEC] [-t SEC] [-w N] [-b] [-6] [-o FILE] [-f FORMAT] [-q]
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
- **json**: host, IP, time of the scan, ports scanned, how long it took, and each open port with its service and banner.
- **csv**: columns `host,ip,port,service,banner`, ready for Excel or a spreadsheet.

## Tuning tips

- On a local network, `-t 0.3` and `-w 500` make scans much faster.
- Over the internet or a slow VPN, raise the timeout (`-t 2`) so slow ports are not missed.
- Firewalls that drop packets make every closed port cost the full timeout. If a scan is slow, that is usually why.

## How it works

This is a TCP *connect* scan: for every port it tries a full TCP handshake. A port that accepts the connection is reported as open. Ports that refuse, time out or are filtered are not listed. It needs no admin or root rights, but the target can see and log the connections.

## Running the tests

```bash
python -m unittest discover -s tests -v
```

The tests only connect to `127.0.0.1`. GitHub Actions runs them on Windows, Linux and macOS for every push.

## Using it as a module

```python
import zportscanner as zp

target = zp.resolve_target("127.0.0.1")
for result in zp.scan(target, zp.parse_ports("top"), timeout=0.5):
    print(result.port, result.service)
```
