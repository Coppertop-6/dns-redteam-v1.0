# DNS Red Team Suite

Automated DNS security assessment for authorized red team engagements. Single Python entry point orchestrates 9 tools — each in its own Docker container — through 5 phases, then maps findings to MITRE-tagged attack paths.

> ⚠️ **For authorized security assessments only.** Use only on systems you own or have explicit written permission to test.

---

## What it does

| Phase | Tools | Purpose |
|-------|-------|---------|
| **1 — Discovery** | subfinder, amass, puredns | Passive + bruteforce subdomain enumeration |
| **2 — Resolution** | dnsx | Bulk DNS resolution, live host filtering, record collection |
| **3 — Security Checks** | dnsrecon, fierce, spoofcheck, openresolver | Zone transfer, DNSSEC, SPF/DMARC/DKIM, open recursive resolvers |
| **4 — Takeover/Misconfig** | baddns, nuclei | Subdomain takeover detection, DNS misconfiguration templates |
| **5 — Reporting** | built-in | Console + JSON + HTML report with attack path chains |

## Attack paths detected

| Attack Path | MITRE | Severity |
|-------------|-------|----------|
| Zone Transfer (AXFR) — Infrastructure Mapping | T1590.002 | CRITICAL |
| NS Record Takeover — Full Zone Control | T1584.001 | CRITICAL |
| CNAME Subdomain Takeover | T1584.001 | HIGH |
| Email Spoofing / BEC | T1566.001 | HIGH |
| Wildcard DNS / ADIDNS Injection | T1557 | HIGH |
| Second-Order Subdomain Takeover | T1584.001 | HIGH |
| DNS Cache Poisoning (no DNSSEC) | T1557 | MEDIUM |
| DNS Amplification (open resolver) | T1498.002 | MEDIUM |

---

## Requirements

- **Linux** (tested on Kali, Debian, Ubuntu)
- **Docker** 20.10+ with daemon running
- **Python** 3.8+
- ~2 GB disk space for Docker images
- **Optional**: `dig` for open resolver detection (preinstalled on Kali)

---

## Installation

```bash
git clone <this-repo> dns-redteam
cd dns-redteam
chmod +x install.sh
./install.sh
```

The installer will:
1. Pull official images (subfinder, dnsx, nuclei, amass)
2. Build custom images (dnsrecon, baddns, fierce, puredns, spoofcheck)
3. Update nuclei templates
4. Verify all 9 images are ready

First run takes 5-15 minutes (puredns compiles massdns and Go binary from source).

### Docker permission setup

If `docker info` requires sudo, add yourself to the docker group:
```bash
sudo usermod -aG docker $USER
newgrp docker      # or log out and back in
```

---

## Usage

### Basic scan

```bash
python3 dns_redteam.py example.com
```

### Custom output directory

```bash
python3 dns_redteam.py example.com --output ./engagements
```

### Skip slow modules (faster scan)

```bash
python3 dns_redteam.py example.com --skip amass,puredns
```

### Use SecLists wordlist for thorough bruteforce

```bash
python3 dns_redteam.py example.com \
  --wordlist /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt
```

### Skip multiple modules

```bash
python3 dns_redteam.py example.com --skip amass,puredns,fierce,openresolver
```

---

## Output

Each scan creates a timestamped workspace:

```
results/
└── example.com_20250428_143022/
    ├── report.html          ← Main report (open in browser)
    ├── report.json          ← Machine-readable findings + attack paths
    ├── subfinder.txt        ← Raw subfinder output
    ├── amass.txt            ← Raw amass output
    ├── puredns.txt          ← Bruteforce results
    ├── all_subdomains.txt   ← Combined unique subdomains
    ├── live_subdomains.txt  ← DNS-resolved live hosts
    ├── dnsx.json            ← DNS records per host
    ├── dnsrecon.json        ← Zone transfer + record data
    ├── baddns.json          ← Takeover findings
    ├── nuclei.json          ← Nuclei findings
    ├── spoofcheck.txt       ← Email auth assessment
    ├── fierce.txt           ← fierce output
    ├── openresolver.txt     ← Open resolver results
    └── wordlist.txt         ← Wordlist used (for reproducibility)
```

The HTML report is self-contained (no internet required to view).

---

## Module reference

| Module | Purpose | Skip flag | Time |
|--------|---------|-----------|------|
| `subfinder` | Passive subdomain enum (40+ sources) | `--skip subfinder` | Fast (~30s) |
| `amass` | OSINT-heavy enum (CT logs, ASN, APIs) | `--skip amass` | Slow (3-6 min) |
| `puredns` | Bruteforce subdomain discovery | `--skip puredns` | Medium (1-3 min) |
| `dnsx` | DNS resolution (always runs) | — | Fast |
| `dnsrecon` | Zone transfer + DNSSEC + records | `--skip dnsrecon` | Fast |
| `fierce` | Secondary zone transfer check | `--skip fierce` | Fast |
| `baddns` | Subdomain takeover detection | `--skip baddns` | Medium |
| `nuclei` | DNS misconfiguration templates | `--skip nuclei` | Medium |
| `spoofcheck` | SPF / DMARC / DKIM checks | `--skip spoofcheck` | Fast |
| `openresolver` | Open recursive resolver detection | `--skip openresolver` | Fast |

---

## Architecture

Each tool runs in an isolated Docker container with `--network host` for proper DNS resolution. Containers are ephemeral (`--rm`); no persistent state between runs. The orchestrator parallelises tools where dependencies allow:

- **Phase 1**: subfinder + amass run concurrently; puredns runs after
- **Phase 3**: dnsrecon + fierce + spoofcheck + openresolver run concurrently
- **Phase 4**: baddns + nuclei run concurrently

---

## Troubleshooting

**"Docker daemon not running"**
```bash
sudo systemctl start docker && sudo systemctl enable docker
```

**"Missing Docker images"** — re-run installer or skip the affected modules:
```bash
./install.sh
# OR
python3 dns_redteam.py example.com --skip puredns,spoofcheck
```

**Build fails behind a proxy** — configure Docker daemon proxy:
```bash
sudo mkdir -p /etc/systemd/system/docker.service.d
sudo tee /etc/systemd/system/docker.service.d/proxy.conf << EOF
[Service]
Environment="HTTP_PROXY=http://proxy:port"
Environment="HTTPS_PROXY=http://proxy:port"
EOF
sudo systemctl daemon-reload && sudo systemctl restart docker
```

**No subdomains discovered** — check connectivity to public DNS:
```bash
dig @8.8.8.8 google.com
```

**Build logs** are saved to `/tmp/dns-rt-<name>.log` for failed images.

---

## Manual rebuild (if needed)

If `install.sh` fails for one module, build it directly:

```bash
docker build -t dns-rt-dnsrecon:latest   docker/dnsrecon
docker build -t dns-rt-baddns:latest     docker/baddns
docker build -t dns-rt-fierce:latest     docker/fierce
docker build -t dns-rt-puredns:latest    docker/puredns
docker build -t dns-rt-spoofcheck:latest docker/spoofcheck
```

---

## Credits

Built on top of:
- [ProjectDiscovery](https://projectdiscovery.io/) — subfinder, dnsx, nuclei
- [OWASP Amass](https://github.com/owasp-amass/amass)
- [BadDNS](https://github.com/blacklanternsecurity/baddns) by Black Lantern Security
- [puredns](https://github.com/d3mondev/puredns) by d3mondev
- [massdns](https://github.com/blechschmidt/massdns) by blechschmidt
- [dnsrecon](https://github.com/darkoperator/dnsrecon) by darkoperator
- [fierce](https://github.com/mschwager/fierce) by mschwager

## License

MIT — see LICENSE.

---

## Disclaimer

This tool is provided for authorized security testing only. The authors accept no liability for misuse. Always obtain written authorization before assessing any infrastructure you do not own. DNS reconnaissance, even passive, can violate computer misuse laws in some jurisdictions when conducted without permission.
