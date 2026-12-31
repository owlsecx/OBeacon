<h1 align="center">🦉 OBeacon</h1>

<p align="center"><b>C2 Beacon Hunter — Interval Analysis</b><br/>
logs · Zeek · CSV · JSON · live sockets · beaconing score with explanation</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OBeacon/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Hunt beacons only in logs and on hosts you are authorised to monitor. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OBeacon is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OBeacon finds hosts that call home on a timer. It reads connection logs in many
formats (or watches this machine's live sockets), groups connections by
destination, and scores each group for beaconing — then explains *why* a
destination looks like a beacon.

---

## 💭 Why I built this

Beacon hunting usually means staring at timestamps and eyeballing whether the
gaps "look regular". Real C2 adds jitter and misses check-ins, so a naive
standard-deviation test is noisy. I wanted a tool that scores regularity
robustly (median absolute deviation), tolerates missed beacons (harmonic
periodicity), and — most importantly — prints a sentence saying what drove the
score, so I can trust or dismiss it quickly. It reads the logs I already have,
or the local `/proc/net/tcp`, and never phones anywhere itself. That is OBeacon.

— Khaled.s.Haddad

---

## ✨ Features

- **Log formats** — plain text, syslog, Apache/Nginx/proxy, Zeek conn.log
  (TSV + JSON), CSV with headers, JSON lines
- **Grouping** by destination, src→dst pair, or dst:port
- **Multi-factor score** — interval regularity (MAD), harmonic periodicity,
  Bowley skew, connection count, payload-size consistency, with an explanation
- **Sleep / jitter estimate** (Cobalt Strike-style), interval histogram and
  timeline sparkline per destination
- **Live socket monitor** — watches `/proc/net/tcp`, names the owning process
- Whole-directory analysis, allow-list (IPs / CIDRs / domains), private-IP filter
- Sample generator in 4 formats for testing
- Reports: TXT / JSON / HTML, clipboard, history, settings; full CLI (`--json`)
- Lines without a destination (cron jobs, status messages) are counted, never scored

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OBeacon` from the
[v2.0.0 release](https://github.com/owlsecx/OBeacon/releases/tag/v2.0.0):

```bash
chmod +x OBeacon
./OBeacon
```

**From source:**

```bash
git clone https://github.com/owlsecx/OBeacon.git
cd OBeacon
go build -o OBeacon .
./OBeacon
```

---

## 🚀 Usage

```bash
OBeacon                               # interactive menu
OBeacon --file conn.log --json
OBeacon --dir /var/log/ --group dstport --top 20
OBeacon --live -t 60                  # watch local sockets for 60s
OBeacon --sample demo.log --format zeek --beacon 60 --jitter 10

OBeacon --file conn.log --save beacons.html    # one self-contained page
```

---

## 🗂️ Project layout

A single Go module (`package main`), standard library only:

```
app.go
banner.go
cli.go
config.go
doc.go
engines.go
format.go
help.go
html.go
input.go
log_parsing.go
main.go
report_html.go
modules.go
scoring.go
settings.go
ui.go
```

---

## 🔍 Transparency

OBeacon is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses
only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBeacon/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
