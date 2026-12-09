# Ranjith.rk AutoScan

Unified local Web, API, Network, and SSL/TLS security scanning pipeline for **authorized** targets.

## Included Tools
- **Nmap**: TCP port discovery, service/version detection (`-sV`), and SSL/TLS cipher enumeration (`ssl-enum-ciphers`, `ssl-cert`)
- **ffuf**: Directory & hidden path discovery
- **Katana**: Web endpoint crawling
- **Nuclei**: SSL/TLS checks (`ssl/`), known CVEs, exposures, and misconfigurations
- **OWASP ZAP**: Automation Framework web & OpenAPI scanning
- **OWASP OFFAT**: OpenAPI security fuzzing (when `-OpenApiFile` is supplied)

## Setup on a New Windows PC

```powershell
git clone https://github.com/YOUR_GITHUB_USERNAME/Ranjith.rk-autoscan.git
cd Ranjith.rk-autoscan
.\install.ps1
```
Then open a **new** PowerShell window so `PATH` changes take effect.

## Quick Start

```powershell
# Safe passive check on a domain (recommended first run)
.\run-scan.ps1 -Target "example.com" -PassiveOnly

# Full scan on staging / authorized domain or IP
.\run-scan.ps1 -Target "staging.example.com"

# Full 65,535-port Nmap + web + TLS scan
.\run-scan.ps1 -Target "192.168.1.25" -FullPorts

# Scan with OpenAPI spec + Bearer token
.\run-scan.ps1 -Target "https://api.example.com" -OpenApiFile ".\openapi.yaml" -AuthHeader "Authorization: Bearer YOUR_TOKEN"
```

Reports are saved under `reports\<timestamp>_<target>\` including `summary.html` and `SUMMARY.md`.

> **Disclaimer:** Run only against domains, IPs, and applications you own or have explicit written permission to test.
