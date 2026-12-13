# ReconX

A lab-only reconnaissance, scanning and enumeration command-line tool for the
Ethical Hacking Lab (CSC455-L). ReconX discovers hosts, scans ports, identifies
services, enumerates web and DNS information, flags known-vulnerable service versions
(for reporting only) and produces JSON, Markdown and HTML reports.

> Authorized lab use only. ReconX restricts targets to loopback, private (RFC1918)
> ranges and an explicit allowlist. Every run asks you to confirm authorization and is
> written to an audit log. ReconX never exploits a target, never collects credentials
> and never modifies a target. Use it only on systems you own or are explicitly
> permitted to test, inside an isolated network.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Verify the installation](#verify-the-installation)
- [Set up a safe lab](#set-up-a-safe-lab)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Common options](#common-options)
- [Scan profiles](#scan-profiles)
- [Scope and authorization](#scope-and-authorization)
- [Reports](#reports)
- [The audit log](#the-audit-log)
- [Running without installing](#running-without-installing)
- [Development and tests](#development-and-tests)
- [Project layout](#project-layout)
- [Troubleshooting](#troubleshooting)
- [Ethics and scope](#ethics-and-scope)

## Features

- Scope guard and audit log: refuses out-of-scope targets, confirms authorization, logs every action.
- Host discovery: finds live hosts in a subnet using TCP probes.
- Port scanner: multithreaded TCP connect scan with port ranges, a top-100 list and timeouts.
- Banner grabbing and service identification: reads banners and matches them to a signature file.
- Vulnerability hints: flags known-vulnerable versions with CVE references (no exploitation).
- Web enumeration: directory and file discovery, security-header checks, exposed-file detection.
- DNS enumeration: A, AAAA, MX, NS, TXT, CNAME and SOA lookups plus subdomain brute force.
- Reporting: JSON, Markdown and HTML.
- Scan profiles: quick, normal, thorough.

## Requirements

- Python 3.10 or newer (developed and tested on Python 3.14).
- pip, and ideally the venv module for a virtual environment.
- An isolated lab network and a target you own or are authorized to test.
- Operating system: Windows or Linux (the proposal targets Kali Linux; the tool is
  cross-platform because it uses plain TCP connections and needs no special privileges).

Python dependencies (installed for you in the steps below) are requests, dnspython,
rich and jinja2. Tests also use pytest.

## Installation

Use a virtual environment so the dependencies stay isolated from the rest of your system.

Windows (PowerShell):

```powershell
cd d:\Development\ReconX
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e .
```

Linux or macOS (bash):

```bash
cd /path/to/ReconX
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

`pip install -e .` installs ReconX in editable mode and creates the `reconx` command.
If you prefer not to install the package, install just the dependencies with
`pip install -r requirements.txt` and run the tool with `python -m reconx` (see
[Running without installing](#running-without-installing)).

## Verify the installation

```bash
reconx --version
reconx --help
```

Run a harmless scan against your own machine to confirm everything works:

```bash
reconx scan 127.0.0.1 --ports 1-1024 --yes
```

`127.0.0.1` is always in scope, and `--yes` confirms authorization without a prompt.
You should see an assessment summary and a hosts table.

## Set up a safe lab

ReconX is meant for an isolated lab. A common setup:

1. Create a host-only or internal virtual network in your hypervisor (for example
   VirtualBox host-only network `192.168.56.0/24`).
2. Run an intentionally vulnerable target on that network, such as Metasploitable 2,
   DVWA or OWASP Juice Shop.
3. Run ReconX from another machine on the same isolated network (for example Kali).

Private ranges like `192.168.56.0/24` are already in scope by default, so no extra
configuration is needed for a typical lab.

## Quick start

```bash
reconx scan 192.168.56.101 --ports top100 --banners --vulns
reconx auto 192.168.56.101 --profile thorough --report html --output report.html
reconx discover 192.168.56.0/24
reconx web http://192.168.56.101
reconx dns lab.local
```

Each command prints a result summary to the terminal. Add `--report` to also write a
file. You will be asked to confirm authorization unless you pass `--yes`.

## Commands

ReconX has five subcommands. Every command builds one assessment, prints it, and can
write a report.

### scan

Scan a single host for open ports, and optionally identify services and vulnerabilities.

```bash
reconx scan <target> [--ports SPEC] [--banners] [--vulns]
```

- `<target>`: an IP address or hostname.
- `--ports SPEC`: which ports to scan. `SPEC` can be `top100`, `all`, a range like
  `1-1024`, a list like `22,80,443`, or a mix like `22,80,8000-8100`. Defaults to the
  profile's port set.
- `--banners`: connect to each open port and read its banner to identify the service.
- `--vulns`: match identified versions against the local vulnerability database.

Example:

```bash
reconx scan 192.168.56.101 --ports top100 --banners --vulns
```

### auto

Run a full chained assessment: scope check, host discovery (for a network), port scan,
banners, vulnerability matching, and web and DNS enumeration as the profile allows.

```bash
reconx auto <target> [--profile quick|normal|thorough]
```

- `<target>`: an IP address, a hostname or a network in CIDR notation.

Example:

```bash
reconx auto 192.168.56.101 --profile thorough --report html --output report.html
```

### discover

Find live hosts in a network using TCP probes.

```bash
reconx discover <network>
```

- `<network>`: a network in CIDR notation, for example `192.168.56.0/24`. A single
  address also works. Very large ranges are refused; narrow to a /24 or similar.

Example:

```bash
reconx discover 192.168.56.0/24
```

### web

Enumerate a web service: read security headers, look for exposed sensitive files, and
brute force common paths from a wordlist.

```bash
reconx web <url>
```

- `<url>`: a base URL, for example `http://192.168.56.101` or `https://192.168.56.101:8443`.

Example:

```bash
reconx web http://192.168.56.101 --report markdown --output web.md
```

### dns

Enumerate DNS records and brute force subdomains.

```bash
reconx dns <domain>
```

- `<domain>`: a domain name, for example `lab.local`.

Example:

```bash
reconx dns lab.local
```

## Common options

These options work with every command.

| Option | Meaning |
| --- | --- |
| `--profile {quick,normal,thorough}` | Choose scan depth and speed. Default is `normal`. |
| `--report {json,markdown,md,html}` | Also write a report file in this format. |
| `--output PATH` | Where to write the report. If omitted, a timestamped file is created under `reports/`. |
| `--yes` | Assert authorization without the interactive prompt. Still recorded in the audit log. |
| `--allow-network CIDR` | Add a network to the allowed scope. Repeatable. |
| `--allow-host HOST` | Add a host or address to the allowed scope. Repeatable. |
| `--config PATH` | Load `allowed_networks`, `allowed_hosts` and `audit_log` from a JSON file. |
| `--audit-log PATH` | Write the audit log to a specific file. |
| `--no-color` | Disable coloured terminal output. |

Run `reconx <command> --help` to see the options for a specific command.

## Scan profiles

Profiles set the defaults for depth and speed. You can still override individual
settings with command options such as `--ports`.

| Profile | Ports | Banners | Vulnerabilities | Web enumeration | DNS enumeration |
| --- | --- | --- | --- | --- | --- |
| quick | top100 | no | no | no | no |
| normal | top100 | yes | yes | yes | no |
| thorough | 1-1024 | yes | yes | yes | yes |

## Scope and authorization

ReconX will only act on targets that are in scope. In scope by default means:

- Loopback: `127.0.0.0/8` and `::1`.
- Private IPv4: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`.
- Link local and IPv6 private ranges: `169.254.0.0/16`, `fe80::/10`, `fc00::/7`.

A hostname is resolved first and judged by the addresses it points to, so a name that
resolves to a public address is refused. A network target must be fully inside an
allowed range.

To add an authorized target that is not private by default, extend the scope:

```bash
reconx scan 203.0.113.10 --allow-network 203.0.113.0/24
reconx scan target.lab --allow-host target.lab
```

Or put it in a JSON config file and pass `--config`:

```json
{
  "allowed_networks": ["203.0.113.0/24"],
  "allowed_hosts": ["target.lab"],
  "audit_log": "logs/reconx-audit.jsonl"
}
```

```bash
reconx auto target.lab --config lab-scope.json
```

Before each run you are asked to confirm you are authorized. Answer `y` to proceed.
Pass `--yes` to skip the prompt in scripts; the decision is still logged. If there is
no interactive terminal and you did not pass `--yes`, the run is treated as declined.

Exit codes: 0 success, 1 a ReconX error, 2 no command given, 3 authorization declined,
4 target out of scope, 130 interrupted.

## Reports

Any command can write a report in addition to the terminal output:

```bash
reconx auto 192.168.56.101 --report html --output report.html
reconx scan 192.168.56.101 --banners --vulns --report json --output scan.json
reconx web http://192.168.56.101 --report markdown
```

- `json`: machine readable, with a `summary` block and the full assessment.
- `markdown`: a readable report with tables, good for notes and submissions.
- `html`: a single self-contained page (styling is inline, no external files) that
  opens in any browser.

If you pass `--report` without `--output`, ReconX writes a timestamped file under a
`reports/` directory, for example `reports/reconx-192.168.56.101-20261209-180308.html`.

## The audit log

Every authorization decision (authorized, declined or refused) and every completed
`auto` run is appended to an audit log. By default it is `logs/reconx-audit.jsonl`,
one JSON object per line. Override the location with `--audit-log` or the `audit_log`
key in a config file. Example line:

```json
{"timestamp": "2026-12-09T18:02:57+00:00", "operator": "you", "pid": 1234, "action": "authorize", "target": "192.168.56.101", "outcome": "authorized", "detail": {"method": "interactive-confirmation", "addresses": ["192.168.56.101"], "reasons": ["192.168.56.101 is within 192.168.0.0/16"]}}
```

The `logs/` and `reports/` directories are ignored by git.

## Running without installing

If you did not run `pip install -e .`, install the dependencies and run the tool as a
module:

```bash
pip install -r requirements.txt
python -m reconx scan 127.0.0.1 --ports top100 --yes
```

`python -m reconx ...` accepts exactly the same commands and options as `reconx ...`.

## Development and tests

```bash
pip install -r requirements-dev.txt
pytest
```

The test suite runs without a network connection and without installing the package.
There are 48 tests covering the scope guard, port parsing and live-socket scanning,
service signatures, vulnerability matching, web and DNS logic, reporting and the audit
log.

## Project layout

```text
reconx/        the package (core, scanners, reporting, console, cli, data)
tests/         the pytest suite
reports/       generated reports (git ignored)
logs/          audit log (git ignored)
```

## Troubleshooting

- "Out of scope" (exit 4): the target is not private and not allowlisted. Add it with
  `--allow-network` or `--allow-host` if you are authorized to test it.
- "Authorization declined" (exit 3): you answered no, or there was no interactive
  terminal and `--yes` was not given. Pass `--yes` for non-interactive use.
- "command not found: reconx": the virtual environment is not active, or you did not run
  `pip install -e .`. Activate the environment, or use `python -m reconx`.
- "Web enumeration requires the 'requests' package" or "DNS enumeration requires the
  'dnspython' package": install dependencies with `pip install -r requirements.txt`.
- A network scan says it is too large: narrow the range, for example to a /24.

## Ethics and scope

ReconX is a teaching tool. It is designed to be run only against systems you own or are
authorized to assess, within an isolated lab (for example Metasploitable 2, DVWA or
OWASP Juice Shop on a host-only network). The scope guard and audit log exist to keep
use inside those boundaries. ReconX does not exploit, does not collect credentials and
does not modify any target.
