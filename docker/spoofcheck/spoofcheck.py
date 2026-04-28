#!/usr/bin/env python3
"""
spoofcheck — SPF/DMARC email authentication assessment
Custom replacement for BishopFox/spoofcheck (repo no longer available).
Outputs are parsed by the dns_redteam.py orchestrator.
"""

import sys
import dns.resolver


def get_txt(domain, prefix=""):
    """Fetch TXT records for a domain (optionally prefixed)."""
    try:
        target = f"{prefix}{domain}" if prefix else domain
        answers = dns.resolver.resolve(target, "TXT")
        return [b"".join(r.strings).decode() for r in answers]
    except Exception:
        return []


def check_spf(domain):
    """Check SPF record presence and policy."""
    spf = [r for r in get_txt(domain) if r.lower().startswith("v=spf1")]
    if not spf:
        print(f"[!] No SPF record found for {domain}")
        return

    rec = spf[0]
    print(f"[+] SPF: {rec}")

    if "+all" in rec:
        print(f"[!] CRITICAL: SPF uses +all (any server can send as {domain})")
    elif "-all" in rec:
        print(f"[+] SPF hardfail (-all) configured")
    elif "~all" in rec:
        print(f"[!] SPF softfail (~all) - spoofed mail may still be delivered")
    elif "?all" in rec:
        print(f"[!] SPF neutral (?all) - no enforcement")
    else:
        print(f"[!] SPF has no terminating 'all' - undefined behaviour")


def check_dmarc(domain):
    """Check DMARC record presence and policy."""
    dmarc = [r for r in get_txt(domain, "_dmarc.") if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        print(f"[!] No DMARC record found for {domain}")
        return

    rec = dmarc[0]
    print(f"[+] DMARC: {rec}")
    low = rec.lower()

    if "p=none" in low:
        print(f"[!] DMARC policy is p=none (report-only, no enforcement)")
    elif "p=quarantine" in low:
        print(f"[+] DMARC policy is p=quarantine")
    elif "p=reject" in low:
        print(f"[+] DMARC policy is p=reject (strongest)")

    # Subdomain policy
    if "sp=none" in low:
        print(f"[!] DMARC subdomain policy is sp=none (subdomains unprotected)")


def check_dkim_selectors(domain):
    """Check common DKIM selectors for presence (best-effort)."""
    common_selectors = [
        "default", "google", "selector1", "selector2",
        "k1", "mail", "dkim", "s1", "s2"
    ]
    found = []
    for sel in common_selectors:
        recs = get_txt(domain, f"{sel}._domainkey.")
        if recs:
            found.append(sel)
    if found:
        print(f"[+] DKIM selectors found: {', '.join(found)}")
    else:
        print(f"[*] No common DKIM selectors found (may use non-standard selectors)")


def main():
    if len(sys.argv) < 2:
        print("Usage: spoofcheck.py <domain>")
        sys.exit(1)

    domain = sys.argv[1].strip().lower().rstrip(".")
    print(f"[*] Checking {domain}\n")

    check_spf(domain)
    print()
    check_dmarc(domain)
    print()
    check_dkim_selectors(domain)


if __name__ == "__main__":
    main()
