#!/usr/bin/env python3
"""
DNS Red Team Suite
Automated DNS security assessment for authorized red team engagements.

Usage:
    python3 dns_redteam.py example.com
    python3 dns_redteam.py example.com --output ./results --skip amass,puredns
    python3 dns_redteam.py example.com --wordlist /path/to/list.txt

Requirements:
    - Docker installed and running
    - Run ./install.sh first to build all images

Modules (each runs in its own Docker container):
    subfinder    - Passive subdomain enumeration
    amass        - OSINT subdomain enumeration
    puredns      - Bruteforce subdomain discovery
    dnsx         - DNS resolution & record collection
    dnsrecon     - Zone transfer + DNSSEC + record enumeration
    fierce       - Secondary zone transfer check
    baddns       - Subdomain takeover detection
    nuclei       - DNS misconfiguration templates
    spoofcheck   - SPF/DMARC email auth assessment
    openresolver - Open recursive resolver detection
"""

import argparse
import subprocess
import json
import os
import sys
import re
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# ── ANSI Colors ────────────────────────────────────────────────────────────────
R  = "\033[91m"; Y = "\033[93m"; G = "\033[92m"; B = "\033[94m"
C  = "\033[96m"; M = "\033[95m"; DM = "\033[2m"; BD = "\033[1m"; X = "\033[0m"

BANNER = f"""
{R}{BD}
  ██████╗ ███╗   ██╗███████╗    ██████╗ ████████╗    ███████╗██╗   ██╗██╗████████╗███████╗
  ██╔══██╗████╗  ██║██╔════╝    ██╔══██╗╚══██╔══╝    ██╔════╝██║   ██║██║╚══██╔══╝██╔════╝
  ██║  ██║██╔██╗ ██║███████╗    ██████╔╝   ██║       ███████╗██║   ██║██║   ██║   █████╗
  ██║  ██║██║╚██╗██║╚════██║    ██╔══██╗   ██║       ╚════██║██║   ██║██║   ██║   ██╔══╝
  ██████╔╝██║ ╚████║███████║    ██║  ██║   ██║       ███████║╚██████╔╝██║   ██║   ███████╗
  ╚═════╝ ╚═╝  ╚═══╝╚══════╝    ╚═╝  ╚═╝   ╚═╝       ╚══════╝ ╚═════╝ ╚═╝   ╚═╝   ╚══════╝
{X}  {C}DNS Red Team Suite{X} {DM}v1.0{X} | {Y}For authorized engagements only{X}
"""

# ── Attack Path Definitions ────────────────────────────────────────────────────
ATTACK_PATHS = {
    "zone_transfer": {
        "name": "Infrastructure Mapping via Zone Transfer (AXFR)",
        "mitre": "T1590.002 — DNS",
        "severity": "CRITICAL",
        "steps": [
            "Identify authoritative nameservers via NS record enumeration",
            "Perform AXFR zone transfer against each identified nameserver",
            "Extract full zone: A, CNAME, MX, NS, SRV, TXT records",
            "Map internal hostnames and IP address ranges from zone data",
            "Identify high-value targets: VPN gateways, admin panels, mail servers, internal APIs",
            "Cross-reference with other recon to build targeted attack surface map",
            "Chain findings to prioritise exploitation paths"
        ],
        "impact": "Complete DNS zone exposure. Full internal hostname/IP inventory without active scanning. Enables surgical targeting and dramatically reduces time-to-exploit."
    },
    "subdomain_takeover_cname": {
        "name": "Subdomain Takeover via Dangling CNAME",
        "mitre": "T1584.001 — Compromise Infrastructure",
        "severity": "HIGH",
        "steps": [
            "Identify subdomains with CNAME records pointing to deprovisioned third-party services",
            "Verify the target cloud resource is unclaimed (S3, Azure blob, GitHub Pages, Heroku, etc.)",
            "Register/claim the abandoned resource under attacker-controlled account",
            "Host malicious content or phishing page under the trusted subdomain",
            "Leverage trusted domain reputation to bypass email filters and browser warnings",
            "Execute credential phishing, malware delivery, or OAuth token theft"
        ],
        "impact": "Full control over content served from a trusted org subdomain. Enables convincing phishing, malware hosting, and session theft."
    },
    "subdomain_takeover_ns": {
        "name": "NS Record Takeover — Full Zone Control",
        "mitre": "T1584.001 — Compromise Infrastructure",
        "severity": "CRITICAL",
        "steps": [
            "Identify subdomains with NS records delegating to expired or unclaimed nameserver domains",
            "Register the unclaimed nameserver domain via any registrar",
            "Configure authoritative DNS service for the registered domain",
            "Respond authoritatively to all DNS queries for the affected subdomain and all children",
            "Intercept and manipulate DNS responses for the affected zone",
            "Execute MITM attacks, credential harvesting, or full subdomain phishing campaigns"
        ],
        "impact": "Complete DNS authority over the affected subdomain zone. Highest-severity DNS takeover — affects all child records."
    },
    "email_spoofing": {
        "name": "Email Spoofing / Business Email Compromise",
        "mitre": "T1566.001 — Spearphishing / T1036 — Masquerading",
        "severity": "HIGH",
        "steps": [
            "Identify domains with missing SPF, SPF +all, or SPF ~all (softfail)",
            "Identify domains with missing DMARC or DMARC p=none",
            "Configure spoofed mail infrastructure (Postfix + valid PTR, aligned HELO)",
            "Send spoofed emails appearing to originate from target domain",
            "Bypass spam filters using legitimate domain reputation and missing enforcement",
            "Execute BEC, credential phishing, or payload delivery"
        ],
        "impact": "Ability to impersonate the target domain in email with high deliverability. Enables BEC, executive impersonation, and phishing campaigns."
    },
    "dnssec_absent": {
        "name": "DNS Cache Poisoning / Response Spoofing",
        "mitre": "T1557 — Adversary-in-the-Middle",
        "severity": "MEDIUM",
        "steps": [
            "Confirm target domain has no DNSSEC (no DNSKEY/RRSIG/DS records)",
            "Position attacker on-path or exploit resolver vulnerabilities (e.g. SAD DNS)",
            "Inject forged DNS A/CNAME responses to poison upstream resolver cache",
            "Redirect victims querying the poisoned domain to attacker-controlled infrastructure",
            "Present valid TLS certificate (via Let's Encrypt domain validation abuse)",
            "Harvest credentials, deliver malware, or intercept sensitive traffic"
        ],
        "impact": "Without DNSSEC, DNS responses carry no cryptographic authenticity. Off-path cache poisoning is feasible (SAD DNS, PRNG prediction)."
    },
    "open_resolver": {
        "name": "DNS Amplification for DDoS",
        "mitre": "T1498.002 — Reflection Amplification",
        "severity": "MEDIUM",
        "steps": [
            "Identify open recursive resolvers within the target's nameserver IP space",
            "Craft DNS ANY or DNSSEC queries with spoofed victim source IP",
            "Leverage amplification factor (50–70x) from DNSSEC-enabled zones",
            "Flood victim IP with reflected, amplified DNS responses"
        ],
        "impact": "Target's DNS infrastructure weaponised for DDoS amplification. Legal and reputational exposure. Risk of IP range blacklisting."
    },
    "wildcard_dns": {
        "name": "Wildcard DNS / ADIDNS Injection",
        "mitre": "T1557 — Adversary-in-the-Middle",
        "severity": "HIGH",
        "steps": [
            "Confirm wildcard DNS record (*.domain.com) or ADIDNS write access (internal)",
            "Register wildcard record in AD-Integrated DNS if permissions allow",
            "Intercept LLMNR/NetBIOS name resolution for non-existent hostnames",
            "Deploy Responder to capture NetNTLM hashes from misrouted authentication",
            "Relay captured NTLM hashes to SMB/LDAP/HTTP targets via ntlmrelayx",
            "Escalate to domain admin via NTLM relay to LDAP for RBCD or shadow credentials"
        ],
        "impact": "Wildcard DNS enables interception of authentication to non-existent hostnames. Leads to credential capture and NTLM relay privilege escalation."
    },
    "second_order_takeover": {
        "name": "Second-Order Subdomain Takeover",
        "mitre": "T1584.001 — Compromise Infrastructure",
        "severity": "HIGH",
        "steps": [
            "Enumerate third-party domains trusted by target (CDN providers, analytics, support widgets)",
            "Check DNS records of those trusted third-party domains for dangling CNAME/NS",
            "Claim abandoned resources of trusted third-party services",
            "Serve malicious JS, scripts, or content via the compromised trusted dependency",
            "Achieve persistent code execution in target's web application context",
            "Steal session cookies, exfiltrate user data, or conduct supply-chain attacks"
        ],
        "impact": "Compromise of a trusted dependency enables persistent code execution within target's web application. Affects all users without directly attacking target infrastructure."
    }
}

SEVERITY_COLOR = {"CRITICAL": R+BD, "HIGH": R, "MEDIUM": Y, "LOW": C, "INFO": B}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Embedded fallback wordlist for when no external file is provided
EMBEDDED_WORDLIST = """www mail ftp smtp pop ns1 ns2 ns3 ns4 ns
webmail cpanel whm admin portal api dev test staging uat
vpn remote rdns autodiscover autoconfig imap m mobile app cdn
static assets img images media blog shop store docs wiki
help support git gitlab jenkins ci cd jira confluence internal
intranet extranet private corp backup monitor nagios zabbix
grafana smtp1 smtp2 mx mx1 mx2 exchange auth login sso oauth
ldap radius db database mysql postgres redis mongo dev1 dev2
test1 test2 stage1 stage2 prod production beta alpha preview
panel dashboard control manage sftp ssh jump bastion proxy
api1 api2 api3 gateway services fileserver files share nfs
mail1 mail2 calendar meetings crm erp finance accounting hr
health status ping uptime legacy old archive v1 v2 v3 cloud
s3 storage bucket survey forms events""".split()


# ── Docker Runner ──────────────────────────────────────────────────────────────
def docker_run(image, cmd_args, volumes=None, timeout=300, network="host"):
    """Execute a tool in a Docker container and return (stdout, stderr, returncode)."""
    cmd = ["docker", "run", "--rm", "--network", network]
    if volumes:
        for host_path, container_path in volumes.items():
            cmd += ["-v", f"{host_path}:{container_path}"]
    cmd.append(image)
    cmd.extend(cmd_args)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", f"[TIMEOUT] Container exceeded {timeout}s", 1
    except FileNotFoundError:
        return "", "Docker not found", 1
    except Exception as e:
        return "", str(e), 1


def check_docker():
    try:
        r = subprocess.run(["docker", "info"], capture_output=True, timeout=8)
        return r.returncode == 0
    except Exception:
        return False


def image_exists(image):
    r = subprocess.run(["docker", "image", "inspect", image], capture_output=True)
    return r.returncode == 0


# ── Logging ────────────────────────────────────────────────────────────────────
def log(msg, level="INFO", tool=None):
    ts = datetime.now().strftime("%H:%M:%S")
    prefix = f"{DM}[{ts}]{X}"
    if tool:
        prefix += f" {C}[{tool:12}]{X}"
    tags = {
        "CRIT": f"{R}{BD}[CRITICAL]{X}",
        "HIGH": f"{R}[HIGH]    {X}",
        "MED":  f"{Y}[MEDIUM]  {X}",
        "LOW":  f"{C}[LOW]     {X}",
        "FIND": f"{G}[FINDING] {X}",
        "ERR":  f"{R}[ERROR]   {X}",
        "OK":   f"{G}[OK]      {X}",
        "INFO": f"{DM}[INFO]    {X}",
    }
    print(f"{prefix} {tags.get(level, tags['INFO'])} {msg}")


# ═══════════════════════════════════════════════════════════════════════════════
# TOOL MODULES
# ═══════════════════════════════════════════════════════════════════════════════

def run_subfinder(domain, workspace):
    log("Passive subdomain enumeration starting...", "INFO", "subfinder")
    stdout, stderr, _ = docker_run(
        "projectdiscovery/subfinder:latest",
        ["-d", domain, "-silent", "-all"],
        timeout=180
    )
    subs = [s.strip() for s in stdout.splitlines() if s.strip() and domain in s]
    (workspace / "subfinder.txt").write_text("\n".join(subs))
    log(f"Found {len(subs)} subdomains", "OK", "subfinder")
    return [], subs


def run_amass(domain, workspace):
    log("OSINT subdomain enumeration starting...", "INFO", "amass")
    stdout, stderr, _ = docker_run(
        "caffix/amass:latest",
        ["enum", "-passive", "-d", domain, "-nocolor"],
        timeout=360
    )
    subs = [s.strip() for s in stdout.splitlines() if s.strip() and domain in s]
    (workspace / "amass.txt").write_text("\n".join(subs))
    log(f"Found {len(subs)} subdomains", "OK", "amass")
    return [], subs


def run_puredns(domain, workspace, wordlist_file):
    log(f"Bruteforce discovery...", "INFO", "puredns")
    wl = Path(wordlist_file) if wordlist_file != "embedded" else None
    if wl and wl.exists():
        import shutil
        shutil.copy(wl, workspace / "wordlist.txt")
    else:
        (workspace / "wordlist.txt").write_text("\n".join(EMBEDDED_WORDLIST))

    stdout, stderr, _ = docker_run(
        "dns-rt-puredns:latest",
        ["bruteforce", "/workspace/wordlist.txt", domain, "--quiet",
         "--resolvers", "/workspace/resolvers.txt"],
        volumes={str(workspace.absolute()): "/workspace"},
        timeout=600
    )
    subs = [s.strip() for s in stdout.splitlines() if s.strip() and domain in s]
    (workspace / "puredns.txt").write_text("\n".join(subs))
    log(f"Found {len(subs)} additional subdomains", "OK", "puredns")
    return [], subs


def run_dnsx(subdomains, workspace):
    if not subdomains:
        log("No subdomains to resolve", "INFO", "dnsx")
        return [], [], {}

    log(f"Resolving {len(subdomains)} subdomains...", "INFO", "dnsx")
    (workspace / "all_subdomains.txt").write_text("\n".join(sorted(set(subdomains))))

    stdout, _, _ = docker_run(
        "projectdiscovery/dnsx:latest",
        ["-l", "/workspace/all_subdomains.txt",
         "-a", "-cname", "-mx", "-ns", "-resp", "-json", "-silent"],
        volumes={str(workspace.absolute()): "/workspace"},
        timeout=300
    )

    (workspace / "dnsx.json").write_text(stdout)
    live, records = [], {}
    for line in stdout.splitlines():
        try:
            r = json.loads(line)
            h = r.get("host", "")
            if h:
                live.append(h)
                records[h] = r
        except Exception:
            pass

    (workspace / "live_subdomains.txt").write_text("\n".join(live))
    log(f"{len(live)} live hosts resolved", "OK", "dnsx")
    return [], live, records


def run_dnsrecon(domain, workspace):
    log("Checking zone transfers, DNSSEC, records...", "INFO", "dnsrecon")
    findings = []

    stdout, stderr, _ = docker_run(
        "dns-rt-dnsrecon:latest",
        ["-d", domain, "-t", "axfr,std", "--json", "/workspace/dnsrecon.json"],
        volumes={str(workspace.absolute()): "/workspace"},
        timeout=180
    )

    raw_json = (workspace / "dnsrecon.json")
    records = []
    if raw_json.exists():
        try:
            records = json.loads(raw_json.read_text())
        except Exception:
            pass

    combined = (stdout + stderr).lower()
    if "zone transfer was successful" in combined or "axfr for" in combined:
        axfr_records = [r for r in records if r.get("zone_server")]
        log(f"ZONE TRANSFER ALLOWED — {len(axfr_records)} records exposed", "CRIT", "dnsrecon")
        findings.append({
            "tool": "dnsrecon",
            "type": "zone_transfer",
            "severity": "CRITICAL",
            "target": domain,
            "detail": f"AXFR zone transfer allowed — {len(axfr_records)} DNS records fully exposed",
            "attack_paths": ["zone_transfer"],
            "mitre": "T1590.002",
            "raw": stdout[:800]
        })

    ns_tried = set()
    for r in records:
        ns = r.get("zone_server", "")
        if ns and ns not in ns_tried:
            ns_tried.add(ns)
            if r.get("zone_transfer") == "success":
                log(f"Zone transfer from {ns}", "CRIT", "dnsrecon")
                findings.append({
                    "tool": "dnsrecon",
                    "type": "zone_transfer",
                    "severity": "CRITICAL",
                    "target": ns,
                    "detail": f"AXFR zone transfer allowed on nameserver {ns}",
                    "attack_paths": ["zone_transfer"],
                    "mitre": "T1590.002",
                    "raw": json.dumps(r)
                })

    dnssec = any(r.get("type") in ("DNSKEY", "RRSIG", "DS") for r in records)
    if not dnssec:
        log("DNSSEC not configured", "MED", "dnsrecon")
        findings.append({
            "tool": "dnsrecon",
            "type": "dnssec_absent",
            "severity": "MEDIUM",
            "target": domain,
            "detail": "DNSSEC not configured — DNS responses carry no cryptographic authenticity",
            "attack_paths": ["dnssec_absent"],
            "mitre": "T1557",
            "raw": ""
        })

    wildcards = [r for r in records if str(r.get("name", "")).startswith("*")]
    if wildcards:
        wc = wildcards[0]
        log(f"Wildcard record: {wc.get('name')}", "MED", "dnsrecon")
        findings.append({
            "tool": "dnsrecon",
            "type": "wildcard_dns",
            "severity": "MEDIUM",
            "target": domain,
            "detail": f"Wildcard DNS record present: {wc.get('name')} → {wc.get('address', wc.get('target', '?'))}",
            "attack_paths": ["wildcard_dns"],
            "mitre": "T1557",
            "raw": json.dumps(wc)
        })

    if not findings:
        log("No critical DNS issues found", "OK", "dnsrecon")
    return findings


def run_fierce(domain, workspace):
    log("Running secondary zone transfer check...", "INFO", "fierce")
    stdout, stderr, _ = docker_run(
        "dns-rt-fierce:latest",
        ["--domain", domain, "--dns-servers", "8.8.8.8,1.1.1.1"],
        timeout=120
    )
    (workspace / "fierce.txt").write_text(stdout + stderr)
    findings = []
    combined = (stdout + stderr).lower()

    if "zone transfer" in combined and ("success" in combined or "records" in combined):
        log("Zone transfer confirmed by fierce", "CRIT", "fierce")
        findings.append({
            "tool": "fierce",
            "type": "zone_transfer",
            "severity": "CRITICAL",
            "target": domain,
            "detail": "Zone transfer allowed (independently confirmed by fierce)",
            "attack_paths": ["zone_transfer"],
            "mitre": "T1590.002",
            "raw": stdout[:600]
        })
    return findings


def run_baddns(live_hosts, workspace):
    if not live_hosts:
        log("No live hosts to check", "INFO", "baddns")
        return []

    log(f"Checking {len(live_hosts)} hosts for takeover...", "INFO", "baddns")
    (workspace / "live_subdomains.txt").write_text("\n".join(live_hosts))

    stdout, _, _ = docker_run(
        "dns-rt-baddns:latest",
        ["-dl", "/workspace/live_subdomains.txt", "--json"],
        volumes={str(workspace.absolute()): "/workspace"},
        timeout=300
    )

    (workspace / "baddns.json").write_text(stdout)
    findings = []

    for line in stdout.splitlines():
        try:
            r = json.loads(line)
            if not r.get("vulnerable"):
                continue
            host = r.get("host", "unknown")
            record_type = r.get("type", "cname").lower()
            service = r.get("service", r.get("provider", "Unknown service"))
            second_order = r.get("second_order", False)

            if record_type == "ns":
                sev, ap = "CRITICAL", "subdomain_takeover_ns"
            elif second_order:
                sev, ap = "HIGH", "second_order_takeover"
            else:
                sev, ap = "HIGH", "subdomain_takeover_cname"

            detail = f"{host} is vulnerable to {'second-order ' if second_order else ''}subdomain takeover ({record_type.upper()} pointing to unclaimed {service} resource)"
            log(f"TAKEOVER: {host} → {service} [{record_type.upper()}]",
                "CRIT" if sev == "CRITICAL" else "HIGH", "baddns")
            findings.append({
                "tool": "baddns",
                "type": f"subdomain_takeover_{record_type}",
                "severity": sev,
                "target": host,
                "detail": detail,
                "attack_paths": [ap],
                "mitre": "T1584.001",
                "raw": json.dumps(r)
            })
        except Exception:
            pass

    if findings:
        log(f"{len(findings)} takeover opportunities found", "FIND", "baddns")
    else:
        log("No takeover opportunities found", "OK", "baddns")
    return findings


def run_nuclei_dns(domain, live_hosts, workspace):
    log("Running DNS nuclei templates...", "INFO", "nuclei")
    targets = sorted(set([domain] + live_hosts))
    (workspace / "nuclei_targets.txt").write_text("\n".join(targets))

    stdout, _, _ = docker_run(
        "projectdiscovery/nuclei:latest",
        ["-l", "/workspace/nuclei_targets.txt",
         "-t", "dns/", "-json", "-silent",
         "-severity", "medium,high,critical"],
        volumes={str(workspace.absolute()): "/workspace"},
        timeout=360
    )

    (workspace / "nuclei.json").write_text(stdout)
    findings = []
    for line in stdout.splitlines():
        try:
            r = json.loads(line)
            tid = r.get("template-id", "")
            host = r.get("host", "")
            info = r.get("info", {})
            sev = info.get("severity", "medium").upper()
            name = info.get("name", tid)

            ap = []
            t = tid.lower()
            if "takeover" in t: ap = ["subdomain_takeover_cname"]
            elif "zone" in t:    ap = ["zone_transfer"]
            elif "dnssec" in t:  ap = ["dnssec_absent"]
            elif "spf" in t:     ap = ["email_spoofing"]
            elif "dmarc" in t:   ap = ["email_spoofing"]
            elif "wildcard" in t:ap = ["wildcard_dns"]

            sev_log = "CRIT" if sev == "CRITICAL" else ("HIGH" if sev == "HIGH" else "MED")
            log(f"{name} → {host}", sev_log, "nuclei")
            findings.append({
                "tool": "nuclei",
                "type": tid,
                "severity": sev,
                "target": host,
                "detail": f"{name}: {r.get('matched-at', host)}",
                "attack_paths": ap,
                "mitre": "T1590.002",
                "raw": json.dumps(r)
            })
        except Exception:
            pass

    log(f"{len(findings)} issues found", "OK" if not findings else "FIND", "nuclei")
    return findings


def run_spoofcheck(domain, workspace):
    log("Checking SPF / DMARC...", "INFO", "spoofcheck")
    stdout, stderr, _ = docker_run("dns-rt-spoofcheck:latest", [domain], timeout=60)
    output = stdout + stderr
    (workspace / "spoofcheck.txt").write_text(output)
    findings = []
    low = output.lower()

    if "no spf" in low:
        log("No SPF record found", "HIGH", "spoofcheck")
        findings.append({
            "tool": "spoofcheck", "type": "spf_absent", "severity": "HIGH",
            "target": domain,
            "detail": f"No SPF record — anyone can send email spoofed as @{domain}",
            "attack_paths": ["email_spoofing"], "mitre": "T1566.001", "raw": output[:400]
        })
    elif "+all" in output:
        log("SPF +all (anyone can send as this domain)", "CRIT", "spoofcheck")
        findings.append({
            "tool": "spoofcheck", "type": "spf_plus_all", "severity": "CRITICAL",
            "target": domain,
            "detail": "SPF uses '+all' — any server is authorised to send as this domain",
            "attack_paths": ["email_spoofing"], "mitre": "T1566.001", "raw": output[:400]
        })
    elif "softfail" in low or "~all" in output:
        log("SPF softfail — spoofed mail may still be delivered", "MED", "spoofcheck")
        findings.append({
            "tool": "spoofcheck", "type": "spf_softfail", "severity": "MEDIUM",
            "target": domain,
            "detail": "SPF uses '~all' (softfail) — spoofed emails may be accepted by permissive receivers",
            "attack_paths": ["email_spoofing"], "mitre": "T1566.001", "raw": output[:400]
        })

    if "no dmarc" in low:
        log("No DMARC record found", "HIGH", "spoofcheck")
        findings.append({
            "tool": "spoofcheck", "type": "dmarc_absent", "severity": "HIGH",
            "target": domain,
            "detail": "No DMARC record — spoofed emails will not be quarantined or rejected",
            "attack_paths": ["email_spoofing"], "mitre": "T1566.001", "raw": output[:400]
        })
    elif "p=none" in low:
        log("DMARC p=none (report-only, no enforcement)", "MED", "spoofcheck")
        findings.append({
            "tool": "spoofcheck", "type": "dmarc_none", "severity": "MEDIUM",
            "target": domain,
            "detail": "DMARC policy is p=none — spoofed emails are reported but NOT blocked",
            "attack_paths": ["email_spoofing"], "mitre": "T1566.001", "raw": output[:400]
        })

    if not findings:
        log("Email authentication looks well-configured", "OK", "spoofcheck")
    return findings


def check_open_resolver(domain, workspace):
    log("Testing nameservers for open resolver...", "INFO", "openresolver")
    findings = []
    try:
        r = subprocess.run(["dig", "+short", "NS", domain],
                           capture_output=True, text=True, timeout=10)
        ns_list = [n.strip().rstrip(".") for n in r.stdout.splitlines() if n.strip()]
    except Exception:
        log("dig not available — skipping", "INFO", "openresolver")
        return []

    for ns in ns_list[:4]:
        try:
            r = subprocess.run(["dig", f"@{ns}", "google.com", "A", "+time=3", "+tries=1"],
                               capture_output=True, text=True, timeout=8)
            if "ANSWER SECTION" in r.stdout:
                log(f"Open resolver: {ns}", "MED", "openresolver")
                findings.append({
                    "tool": "openresolver", "type": "open_resolver", "severity": "MEDIUM",
                    "target": ns,
                    "detail": f"{ns} is an open recursive resolver — can be weaponised for DNS amplification DDoS",
                    "attack_paths": ["open_resolver"], "mitre": "T1498.002", "raw": r.stdout[:300]
                })
        except Exception:
            pass

    if not findings:
        log("No open resolvers found", "OK", "openresolver")
    (workspace / "openresolver.txt").write_text(
        "\n".join(f.get("target","") for f in findings) or "none"
    )
    return findings


# ═══════════════════════════════════════════════════════════════════════════════
# ATTACK PATH MAPPER
# ═══════════════════════════════════════════════════════════════════════════════

def map_attack_paths(all_findings):
    triggered = {}
    for finding in all_findings:
        for ap_key in finding.get("attack_paths", []):
            if ap_key not in ATTACK_PATHS:
                continue
            if ap_key not in triggered:
                triggered[ap_key] = {**ATTACK_PATHS[ap_key], "findings": []}
            existing = {f["target"] for f in triggered[ap_key]["findings"]}
            if finding["target"] not in existing:
                triggered[ap_key]["findings"].append(finding)
    return dict(sorted(triggered.items(), key=lambda x: SEVERITY_ORDER.get(x[1]["severity"], 99)))


# ═══════════════════════════════════════════════════════════════════════════════
# REPORTERS
# ═══════════════════════════════════════════════════════════════════════════════

def print_console_report(all_findings, attack_paths, domain, duration, subdomains):
    display = sorted(
        [f for f in all_findings if f["severity"] != "INFO"],
        key=lambda x: SEVERITY_ORDER.get(x["severity"], 99)
    )
    counts = {s: 0 for s in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]}
    for f in all_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    width = 72
    print(f"\n{BD}{'═'*width}{X}")
    print(f"{BD}  DNS RED TEAM REPORT — {C}{domain}{X}")
    print(f"{BD}{'═'*width}{X}")
    print(f"  Subdomains discovered : {len(subdomains)}")
    print(f"  Total findings        : {len(display)}")
    print(f"  Scan duration         : {duration:.0f}s")
    print(f"{'─'*width}")

    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        if counts.get(sev, 0):
            col = SEVERITY_COLOR.get(sev, "")
            print(f"  {col}{sev:10}{X}  {counts[sev]} finding(s)")

    print(f"\n{BD}{'─'*width}{X}\n{BD}  FINDINGS{X}\n{'─'*width}")
    for f in display:
        col = SEVERITY_COLOR.get(f["severity"], "")
        mitre = f.get("mitre","")
        print(f"\n  {col}[{f['severity']}]{X} {f['detail']}")
        print(f"  {DM}  Tool: {f['tool']}  |  Target: {f['target']}  |  MITRE: {mitre}{X}")

    if attack_paths:
        print(f"\n{BD}{'─'*width}{X}\n{BD}  ATTACK PATHS{X}\n{'─'*width}")
        for key, ap in attack_paths.items():
            col = SEVERITY_COLOR.get(ap["severity"], "")
            sources = ", ".join(sorted({f["tool"] for f in ap["findings"]}))
            targets = ", ".join(sorted({f["target"] for f in ap["findings"]}))
            print(f"\n  {col}[{ap['severity']}]{X} {BD}{ap['name']}{X}")
            print(f"  {DM}  MITRE: {ap['mitre']}  |  Triggered by: {sources}{X}")
            print(f"  {DM}  Targets: {targets}{X}")
            print(f"\n  {BD}Steps:{X}")
            for i, step in enumerate(ap["steps"], 1):
                print(f"    {DM}{i}.{X} {step}")
            print(f"\n  {Y}Impact:{X} {ap['impact']}")

    print(f"\n{BD}{'═'*width}{X}\n")


def save_json_report(all_findings, attack_paths, domain, workspace, duration, subdomains):
    report = {
        "meta": {
            "target": domain,
            "timestamp": datetime.now().isoformat(),
            "duration_seconds": round(duration, 1),
            "tool": "DNS Red Team Suite v1.0"
        },
        "summary": {
            "subdomains_discovered": len(subdomains),
            "findings_by_severity": {
                s: len([f for f in all_findings if f["severity"] == s])
                for s in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]
            }
        },
        "findings": [f for f in all_findings if f["severity"] != "INFO"],
        "attack_paths": {
            k: {
                "name": v["name"], "severity": v["severity"], "mitre": v["mitre"],
                "steps": v["steps"], "impact": v["impact"],
                "triggered_by_targets": [f["target"] for f in v["findings"]],
                "triggered_by_tools": sorted({f["tool"] for f in v["findings"]})
            } for k, v in attack_paths.items()
        },
        "subdomains": sorted(subdomains)
    }
    out = workspace / "report.json"
    out.write_text(json.dumps(report, indent=2))
    return out


def save_html_report(all_findings, attack_paths, domain, workspace, duration, subdomains):
    display = sorted(
        [f for f in all_findings if f["severity"] != "INFO"],
        key=lambda x: SEVERITY_ORDER.get(x["severity"], 99)
    )
    counts = {s: len([f for f in display if f["severity"] == s])
              for s in ["CRITICAL","HIGH","MEDIUM","LOW"]}

    SEV_HEX = {"CRITICAL":"#ff2222","HIGH":"#ff6b35","MEDIUM":"#ffd700","LOW":"#00bcd4"}
    SEV_FG  = {"CRITICAL":"#fff","HIGH":"#fff","MEDIUM":"#111","LOW":"#fff"}

    def badge(sev):
        return f'<span class="badge" style="background:{SEV_HEX.get(sev,"#666")};color:{SEV_FG.get(sev,"#fff")}">{sev}</span>'

    findings_html = ""
    for f in display:
        bc = SEV_HEX.get(f["severity"],"#333")
        aps = " ".join(f'<code class="tag">{a}</code>' for a in f.get("attack_paths",[]))
        findings_html += f"""
      <div class="card" style="border-left:4px solid {bc}">
        <div class="card-header">
          {badge(f['severity'])}
          <span class="tool-tag">{f['tool']}</span>
          <code class="target">{f['target']}</code>
          {f'<span class="mitre">{f["mitre"]}</span>' if f.get("mitre") else ''}
        </div>
        <div class="detail">{f['detail']}</div>
        {f'<div class="tags">{aps}</div>' if aps else ''}
      </div>"""

    ap_html = ""
    for key, ap in attack_paths.items():
        bc = SEV_HEX.get(ap["severity"],"#333")
        steps_li = "".join(f"<li>{s}</li>" for s in ap["steps"])
        sources = ", ".join(sorted({f["tool"] for f in ap["findings"]}))
        tgts = ", ".join(sorted({f["target"] for f in ap["findings"]})[:6])
        ap_html += f"""
      <div class="ap-card" style="border-left:4px solid {bc}">
        <div class="ap-title">
          {badge(ap['severity'])}
          <strong>{ap['name']}</strong>
          <span class="mitre">{ap['mitre']}</span>
        </div>
        <div class="ap-meta">Triggered by: <strong>{sources}</strong> &nbsp;|&nbsp; Targets: <code>{tgts}</code></div>
        <ol class="steps">{steps_li}</ol>
        <div class="impact-box"><strong>Impact:</strong> {ap['impact']}</div>
      </div>"""

    sub_rows = "".join(f"<tr><td><code>{s}</code></td></tr>" for s in sorted(subdomains)[:200])
    if len(subdomains) > 200:
        sub_rows += f"<tr><td style='color:#555'>... and {len(subdomains)-200} more (see report.json)</td></tr>"

    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DNS Red Team — {domain}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',system-ui,monospace;background:#0a0a0f;color:#ddd;padding:2rem;line-height:1.5}}
h1{{color:#00bcd4;font-size:1.8rem;margin-bottom:.25rem}}
.subtitle{{color:#555;margin-bottom:.25rem;font-size:.9rem}}
.watermark{{color:#333;font-size:.8rem;margin-bottom:2rem}}
.summary{{display:flex;gap:1rem;margin-bottom:2.5rem;flex-wrap:wrap}}
.sum-card{{background:#12121a;border-radius:10px;padding:1.2rem 1.8rem;text-align:center;min-width:110px;border:1px solid #1e1e2e}}
.sum-count{{font-size:2.5rem;font-weight:700;line-height:1}}
.sum-label{{font-size:.75rem;color:#666;margin-top:.3rem;letter-spacing:.05em;text-transform:uppercase}}
.c-critical{{color:#ff2222}}.c-high{{color:#ff6b35}}.c-medium{{color:#ffd700}}.c-low{{color:#00bcd4}}
section{{margin-bottom:3rem}}
h2{{color:#888;font-size:.8rem;letter-spacing:.12em;text-transform:uppercase;border-bottom:1px solid #1e1e2e;padding-bottom:.5rem;margin-bottom:1.25rem}}
.card{{background:#12121a;border-radius:8px;padding:1rem 1.25rem;margin-bottom:.75rem;border:1px solid #1e1e2e}}
.card-header{{display:flex;align-items:center;gap:.6rem;flex-wrap:wrap;margin-bottom:.5rem}}
.badge{{padding:2px 8px;border-radius:4px;font-size:.72rem;font-weight:700;letter-spacing:.04em}}
.tool-tag{{background:#1e1e2e;color:#888;font-size:.75rem;padding:2px 6px;border-radius:3px}}
.target{{color:#00bcd4;font-size:.88rem;background:#0d1520;padding:2px 6px;border-radius:3px}}
.mitre{{background:#1a2a1a;color:#4caf50;font-size:.72rem;padding:2px 6px;border-radius:3px;font-family:monospace}}
.detail{{color:#ccc;font-size:.9rem;margin-bottom:.4rem}}
.tags{{margin-top:.4rem}}
.tag{{background:#1e1e2e;color:#7986cb;font-size:.72rem;padding:2px 6px;border-radius:3px;margin-right:.3rem;font-family:monospace}}
.ap-card{{background:#12121a;border-radius:8px;padding:1.25rem;margin-bottom:1rem;border:1px solid #1e1e2e}}
.ap-title{{display:flex;align-items:center;gap:.75rem;flex-wrap:wrap;margin-bottom:.5rem}}
.ap-meta{{color:#555;font-size:.8rem;margin-bottom:.75rem}}
.steps{{padding-left:1.5rem;margin-bottom:.75rem}}
.steps li{{color:#bbb;font-size:.88rem;margin-bottom:.3rem;padding-left:.25rem}}
.impact-box{{background:#0d0d0d;border-radius:6px;padding:.75rem;color:#ffd700;font-size:.88rem;border:1px solid #2a2a1a}}
table{{width:100%;border-collapse:collapse;font-size:.85rem}}
td{{padding:.3rem .5rem;border-bottom:1px solid #1a1a2a;color:#888}}
td:first-child{{color:#555}}
footer{{color:#333;font-size:.78rem;text-align:center;margin-top:4rem;border-top:1px solid #111;padding-top:1rem}}
</style></head>
<body>
<h1>DNS Red Team Report</h1>
<div class="subtitle">{domain}</div>
<div class="watermark">
  Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")} &nbsp;|&nbsp;
  Duration: {duration:.0f}s &nbsp;|&nbsp;
  {len(subdomains)} subdomains discovered &nbsp;|&nbsp;
  <strong style="color:#ff4444">For authorized red team use only</strong>
</div>
<div class="summary">
  <div class="sum-card"><div class="sum-count c-critical">{counts.get('CRITICAL',0)}</div><div class="sum-label">Critical</div></div>
  <div class="sum-card"><div class="sum-count c-high">{counts.get('HIGH',0)}</div><div class="sum-label">High</div></div>
  <div class="sum-card"><div class="sum-count c-medium">{counts.get('MEDIUM',0)}</div><div class="sum-label">Medium</div></div>
  <div class="sum-card"><div class="sum-count c-low">{counts.get('LOW',0)}</div><div class="sum-label">Low</div></div>
  <div class="sum-card"><div class="sum-count" style="color:#888">{len(subdomains)}</div><div class="sum-label">Subdomains</div></div>
  <div class="sum-card"><div class="sum-count" style="color:#888">{len(attack_paths)}</div><div class="sum-label">Attack Paths</div></div>
</div>
<section><h2>Findings</h2>{findings_html if findings_html else '<p style="color:#555;font-style:italic">No significant findings.</p>'}</section>
<section><h2>Attack Paths</h2>{ap_html if ap_html else '<p style="color:#555;font-style:italic">No attack paths triggered.</p>'}</section>
<section><h2>Discovered Subdomains ({len(subdomains)})</h2><table><tbody>{sub_rows}</tbody></table></section>
<footer>DNS Red Team Suite v1.0 &nbsp;|&nbsp; Authorized red team use only &nbsp;|&nbsp; All findings require manual verification before exploitation</footer>
</body></html>"""

    out = workspace / "report.html"
    out.write_text(html)
    return out


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════════════════════

def check_images(skip):
    required = {
        "projectdiscovery/subfinder:latest": "subfinder" not in skip,
        "projectdiscovery/dnsx:latest":      True,
        "projectdiscovery/nuclei:latest":    "nuclei" not in skip,
        "caffix/amass:latest":               "amass" not in skip,
        "dns-rt-dnsrecon:latest":            "dnsrecon" not in skip,
        "dns-rt-baddns:latest":              "baddns" not in skip,
        "dns-rt-puredns:latest":             "puredns" not in skip,
        "dns-rt-fierce:latest":              "fierce" not in skip,
        "dns-rt-spoofcheck:latest":          "spoofcheck" not in skip,
    }
    missing = [img for img, needed in required.items() if needed and not image_exists(img)]
    if missing:
        print(f"\n{Y}[!] Missing Docker images:{X}")
        for m in missing:
            print(f"    {R}✗{X} {m}")
        print(f"\n{Y}Run ./install.sh to build all images first.{X}")
        print(f"{Y}Or skip the related modules with --skip <module1,module2>{X}\n")
        return False
    return True


def run_assessment(domain, workspace, args):
    skip = [s.strip().lower() for s in args.skip.split(",") if s.strip()] if args.skip else []
    start = time.time()
    all_findings = []
    all_subdomains = set()

    print(f"\n  {BD}Target   :{X} {C}{domain}{X}")
    print(f"  {BD}Workspace:{X} {workspace}")
    print(f"  {BD}Skipping :{X} {', '.join(skip) or 'nothing'}")
    print(f"  {BD}Started  :{X} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"\n{'─'*72}")

    # Phase 1
    print(f"\n{M}{BD}[ PHASE 1 ] Subdomain Discovery{X}\n")
    with ThreadPoolExecutor(max_workers=3) as ex:
        futures = {}
        if "subfinder" not in skip:
            futures["subfinder"] = ex.submit(run_subfinder, domain, workspace)
        if "amass" not in skip:
            futures["amass"] = ex.submit(run_amass, domain, workspace)
        for name, fut in futures.items():
            try:
                findings, subs = fut.result()
                all_findings.extend(findings)
                all_subdomains.update(subs)
            except Exception as e:
                log(f"Module failed: {e}", "ERR", name)

    if "puredns" not in skip:
        try:
            findings, subs = run_puredns(domain, workspace, args.wordlist)
            all_findings.extend(findings)
            all_subdomains.update(subs)
        except Exception as e:
            log(f"Module failed: {e}", "ERR", "puredns")

    # Phase 2
    print(f"\n{M}{BD}[ PHASE 2 ] DNS Resolution{X}\n")
    live_hosts = []
    try:
        _, live_hosts, _ = run_dnsx(list(all_subdomains), workspace)
    except Exception as e:
        log(f"Module failed: {e}", "ERR", "dnsx")

    # Phase 3
    print(f"\n{M}{BD}[ PHASE 3 ] DNS Security Checks{X}\n")
    with ThreadPoolExecutor(max_workers=4) as ex:
        futures = {}
        if "dnsrecon" not in skip:
            futures["dnsrecon"] = ex.submit(run_dnsrecon, domain, workspace)
        if "fierce" not in skip:
            futures["fierce"] = ex.submit(run_fierce, domain, workspace)
        if "spoofcheck" not in skip:
            futures["spoofcheck"] = ex.submit(run_spoofcheck, domain, workspace)
        if "openresolver" not in skip:
            futures["openresolver"] = ex.submit(check_open_resolver, domain, workspace)
        for name, fut in futures.items():
            try:
                all_findings.extend(fut.result())
            except Exception as e:
                log(f"Module failed: {e}", "ERR", name)

    # Phase 4
    print(f"\n{M}{BD}[ PHASE 4 ] Takeover & Misconfiguration Detection{X}\n")
    with ThreadPoolExecutor(max_workers=2) as ex:
        futures = {}
        if "baddns" not in skip:
            futures["baddns"] = ex.submit(run_baddns, live_hosts, workspace)
        if "nuclei" not in skip:
            futures["nuclei"] = ex.submit(run_nuclei_dns, domain, live_hosts, workspace)
        for name, fut in futures.items():
            try:
                all_findings.extend(fut.result())
            except Exception as e:
                log(f"Module failed: {e}", "ERR", name)

    # Phase 5
    print(f"\n{M}{BD}[ PHASE 5 ] Attack Path Mapping & Reporting{X}\n")
    duration = time.time() - start
    attack_paths = map_attack_paths(all_findings)
    final_subdomains = list(all_subdomains)
    print_console_report(all_findings, attack_paths, domain, duration, final_subdomains)
    json_out = save_json_report(all_findings, attack_paths, domain, workspace, duration, final_subdomains)
    html_out = save_html_report(all_findings, attack_paths, domain, workspace, duration, final_subdomains)
    log(f"JSON  → {json_out}", "OK")
    log(f"HTML  → {html_out}", "OK")
    log(f"Workspace → {workspace}", "OK")


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(
        description="DNS Red Team Suite — Automated DNS Security Assessment",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 dns_redteam.py example.com
  python3 dns_redteam.py example.com --output ./engagements
  python3 dns_redteam.py example.com --skip amass,puredns
  python3 dns_redteam.py example.com --wordlist /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt

Modules: subfinder, amass, puredns, dnsrecon, fierce, baddns, nuclei, spoofcheck, openresolver
        """
    )
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument("--output",   default="./results", help="Output directory (default: ./results)")
    parser.add_argument("--wordlist", default="embedded",  help="Wordlist for puredns bruteforce")
    parser.add_argument("--skip",     default="",          help="Comma-separated modules to skip")

    args = parser.parse_args()
    domain = args.domain.strip().lower().rstrip(".")

    if not re.match(r'^[a-z0-9][a-z0-9\-\.]*\.[a-z]{2,}$', domain):
        print(f"{R}[!] Invalid domain: {domain}{X}")
        sys.exit(1)

    if not check_docker():
        print(f"{R}[!] Docker not available. Install Docker and ensure it is running.{X}")
        sys.exit(1)

    skip = [s.strip().lower() for s in args.skip.split(",") if s.strip()]
    if not check_images(skip):
        sys.exit(1)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    workspace = Path(args.output) / f"{domain}_{ts}"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "resolvers.txt").write_text(
        "8.8.8.8\n8.8.4.4\n1.1.1.1\n1.0.0.1\n9.9.9.9\n208.67.222.222\n"
    )

    run_assessment(domain, workspace, args)


if __name__ == "__main__":
    main()
