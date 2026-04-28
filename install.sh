#!/usr/bin/env bash
# DNS Red Team Suite — Installer
# Pulls official Docker images and builds custom tool containers.
# Usage: chmod +x install.sh && ./install.sh

set -e

R='\033[91m'; Y='\033[93m'; G='\033[92m'; C='\033[96m'; BD='\033[1m'; X='\033[0m'

ok()    { echo -e "  ${G}[OK]${X}    $1"; }
info()  { echo -e "  ${C}[*]${X}     $1"; }
warn()  { echo -e "  ${Y}[!]${X}     $1"; }
err()   { echo -e "  ${R}[ERR]${X}   $1"; exit 1; }

echo -e "${R}${BD}"
echo "  ╔════════════════════════════════════════════════════════════════╗"
echo "  ║         DNS Red Team Suite v1.0 — Installer                    ║"
echo "  ║         Authorized red team engagements only                   ║"
echo "  ╚════════════════════════════════════════════════════════════════╝"
echo -e "${X}"

# ── Prerequisites ─────────────────────────────────────────────────────────────
command -v docker &>/dev/null \
  || err "Docker not found. Install: https://docs.docker.com/engine/install/"

if ! docker info &>/dev/null; then
  if sudo -n docker info &>/dev/null; then
    warn "Docker requires sudo. Add yourself to the docker group:"
    warn "  sudo usermod -aG docker \$USER && newgrp docker"
    warn "Continuing with sudo for now..."
    DOCKER="sudo docker"
  else
    err "Docker daemon not running. Start with: sudo systemctl start docker"
  fi
else
  DOCKER="docker"
fi
ok "Docker is running"

# Verify project structure
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

for sub in dnsrecon baddns fierce puredns spoofcheck; do
  if [[ ! -f "docker/$sub/Dockerfile" ]]; then
    err "docker/$sub/Dockerfile missing — run from the project root"
  fi
done
ok "Project structure verified"

# ── Pull official images ──────────────────────────────────────────────────────
echo -e "\n${BD}Pulling official images...${X}\n"

OFFICIAL_IMAGES=(
  "projectdiscovery/subfinder:latest"
  "projectdiscovery/dnsx:latest"
  "projectdiscovery/nuclei:latest"
  "caffix/amass:latest"
)

for img in "${OFFICIAL_IMAGES[@]}"; do
  info "Pulling $img"
  if $DOCKER pull "$img" >/dev/null 2>&1; then
    ok "$img"
  else
    warn "Failed to pull $img (skip with --skip <module> at scan time)"
  fi
done

# ── Build custom images ───────────────────────────────────────────────────────
echo -e "\n${BD}Building custom tool images...${X}\n"

build() {
  local name=$1
  local context="docker/$name"
  info "Building dns-rt-${name}:latest"
  if $DOCKER build -t "dns-rt-${name}:latest" "$context" >/tmp/dns-rt-${name}.log 2>&1; then
    ok "dns-rt-${name}:latest"
  else
    warn "Failed: dns-rt-${name}:latest — see /tmp/dns-rt-${name}.log"
    tail -6 /tmp/dns-rt-${name}.log | sed 's/^/        /'
  fi
}

build dnsrecon
build baddns
build fierce
build spoofcheck
build puredns

# ── Update nuclei templates ───────────────────────────────────────────────────
echo -e "\n${BD}Updating nuclei templates...${X}\n"
info "Running nuclei -update-templates"
if $DOCKER run --rm projectdiscovery/nuclei:latest -update-templates >/dev/null 2>&1; then
  ok "Nuclei templates updated"
else
  warn "Template update failed — bundled templates will be used"
fi

# ── Verify ────────────────────────────────────────────────────────────────────
echo -e "\n${BD}Installed images:${X}\n"

ALL_IMAGES=(
  "${OFFICIAL_IMAGES[@]}"
  "dns-rt-dnsrecon:latest"
  "dns-rt-baddns:latest"
  "dns-rt-fierce:latest"
  "dns-rt-puredns:latest"
  "dns-rt-spoofcheck:latest"
)

missing=0
for img in "${ALL_IMAGES[@]}"; do
  if $DOCKER image inspect "$img" &>/dev/null; then
    ok "$img"
  else
    warn "$img MISSING"
    missing=$((missing + 1))
  fi
done

echo ""
if [[ $missing -eq 0 ]]; then
  echo -e "  ${G}${BD}✓ Installation complete!${X}"
  echo ""
  echo -e "  ${BD}Quick start:${X}"
  echo -e "    ${C}python3 dns_redteam.py example.com${X}"
  echo ""
  echo -e "  ${BD}Skip slow modules:${X}"
  echo -e "    ${C}python3 dns_redteam.py example.com --skip amass,puredns${X}"
  echo ""
  echo -e "  ${BD}Use SecLists wordlist:${X}"
  echo -e "    ${C}python3 dns_redteam.py example.com \\${X}"
  echo -e "    ${C}  --wordlist /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt${X}"
else
  echo -e "  ${Y}${BD}⚠ Installed with $missing missing image(s)${X}"
  echo -e "  Build logs: ${C}/tmp/dns-rt-<name>.log${X}"
  echo -e "  Skip failed modules: ${C}python3 dns_redteam.py example.com --skip <module>${X}"
fi
echo ""
