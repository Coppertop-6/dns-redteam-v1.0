#!/usr/bin/env bash
# Example scan workflows for the DNS Red Team Suite
# Uncomment the scenario you want to run

cd "$(dirname "$0")/.."

TARGET="${1:-example.com}"

echo "[*] Running example scan against: $TARGET"
echo ""

# ─── Scenario 1: Quick scan (skip slow modules) ────────────────────────────────
python3 dns_redteam.py "$TARGET" --skip amass,puredns

# ─── Scenario 2: Full scan with SecLists wordlist ──────────────────────────────
# python3 dns_redteam.py "$TARGET" \
#   --wordlist /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt

# ─── Scenario 3: Email-only assessment ─────────────────────────────────────────
# python3 dns_redteam.py "$TARGET" \
#   --skip subfinder,amass,puredns,fierce,baddns,nuclei,openresolver

# ─── Scenario 4: Takeover hunting only ─────────────────────────────────────────
# python3 dns_redteam.py "$TARGET" \
#   --skip dnsrecon,fierce,spoofcheck,openresolver,puredns
