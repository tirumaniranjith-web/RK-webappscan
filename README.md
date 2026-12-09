# RK-webscans

Unified **Web UI + PowerShell CLI** security scanning suite for **authorized** web applications (Blackbox & Greybox authenticated), APIs, WordPress sites, domains, and IP addresses—with **embedded screenshots** and **separate Microsoft Word (`.docx`) reports per tool**.

---

## Screenshots (Web UI Dashboard)

### 1. Launcher, Overview & One-Click Word (`.docx`) Downloads
![Web UI Overview and Word Downloads](docs/screenshots/ui-overview.png)

### 2. Per-Tool Result Tabs (Example: SSL/TLS Certificates & Cipher Suites)
![Web UI SSL/TLS and Ciphers Tab](docs/screenshots/ui-ssl-ciphers.png)

---

## What Is Included in This Repository

When you clone or download this repository, you get **both** the **Web UI** and **CLI scanner**:

| File / Folder | Purpose |
| :--- | :--- |
| `Launch_Security_UI.bat` | Double-click launcher that opens the Web UI in your browser (`http://127.0.0.1:8787`) |
| `ui/app.py` & `ui/index.html` | Local FastAPI Web Dashboard with live logs, per-tool tabs, and `.docx` downloads |
| `run-scan.ps1` | CLI orchestrator supporting domains, IPs, URLs, OpenAPI specs, and per-tool selection |
| `report_builder.py` | Generates separate per-tool Word (`.docx`) reports + Executive Summary |
| `install.ps1` | One-command Windows bootstrapper (installs Nuclei, Katana, ffuf, Nmap, OWASP ZAP, OFFAT, Python libs, and wordlists) |
| `zap-web-plan.yaml` & `zap-api-plan.yaml` | Standalone OWASP ZAP Automation Framework templates |

### Integrated Security Engines
* **Nmap**: TCP port discovery, service/version detection (`-sV`), HTTP methods audit (`http-methods`), and SSL/TLS cipher suite & certificate checks (`ssl-enum-ciphers`, `ssl-cert`)
* **ffuf**: Directory discovery & Admin/Auth forced browsing (`/admin`, `/auth/v1`, `/api/v1/auth`, etc.), grouped by HTTP status code (`200`, `301/302`, `401/403`, etc.) with automatic soft-404 noise filtering
* **Katana**: Fast endpoint crawler strictly scoped to the target domain (`-fs dn`)
* **Web Audit & JS Analyzer**: HTTP security header audit, Software/Version inventory, **WordPress + Plugin/Theme/User enumeration**, **JS bundle scanning for API endpoints & leaked keys/DB strings (masked)**, and **automated PNG screenshots**
* **Nuclei**: SSL/TLS template checks (`ssl/`) + tech/version detection + target-scoped CVE/exposure checks + WordPress/plugin templates + active DAST fuzzing (`-dast`)
* **OWASP ZAP (Deep Mode)**: Auto-selects a free local port (avoids `8080` conflicts), imports all discovered URLs, runs both Traditional Spider + Headless Chrome AJAX Spider (for SPAs), and supports Greybox Authenticated scanning via ZAP Replacer
* **Wapiti3**: Automated blackbox/greybox web vulnerability scanner (XSS, SQLi, Command Injection, File/LFI, SSRF, XXE, CRLF, Headers, CSP)
* **Burp Suite Integration**: Optional proxy forwarding (`-BurpProxy`) + Burp XML report importer (`-BurpReportFile`) for Burp Pro/Enterprise findings
* **Nikto** *(optional if installed)* & **OWASP OFFAT** *(OpenAPI security fuzzing)*

---

## How to Download & Set Up on Any Windows PC

### Option A: Clone with Git (Recommended)
```powershell
git clone https://github.com/tirumaniranjith-web/RK-webappscan.git
cd RK-webappscan
.\install.ps1
```

### Option B: Download ZIP from GitHub (No Git Required)
1. Click the green **`<> Code`** button at the top of this repository → **Download ZIP**.
2. Extract the ZIP folder (e.g., to `C:\SecurityScanner`).
3. Open PowerShell inside that folder and run:
   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
   .\install.ps1
   ```

After `install.ps1` finishes, **open a new PowerShell window** (so updated `PATH` entries take effect).

---

## How to Use

### Mode 1: Web UI Dashboard (No Commands Needed)
1. Double-click **`Launch_Security_UI.bat`** (or run `python ui\app.py`).
2. Your browser opens **`http://127.0.0.1:8787`**.
3. Enter your **Target Domain, IP, or URL** (e.g., `staging.example.com` or `192.168.1.25`).
4. Check the scanners you want (`Nmap`, `ffuf`, `Katana`, `Nuclei`, `OWASP ZAP`, `OFFAT`).
   * Keep **ZAP Passive-Only** checked for safe checks on live/production domains.
   * Uncheck **ZAP Passive-Only** only for staging/test environments where active fuzzing is authorized.
5. Click **Start Scan** and watch the live log.
6. Switch between tabs (**Overview & Word (.docx)**, **Nmap Ports & Versions**, **SSL/TLS & Ciphers**, **Directory Listing**, **Nuclei**, **OWASP ZAP**, **Nikto**, **OFFAT API**) and download any `.docx` report directly.

### Mode 2: PowerShell CLI
```powershell
# 1. Safe passive scan on an authorized domain (recommended first run)
.\run-scan.ps1 -Target "example.com" -PassiveOnly

# 2. Full active scan on a staging domain or IP
.\run-scan.ps1 -Target "staging.example.com"

# 3. Full 65,535-port Nmap + web + TLS scan
.\run-scan.ps1 -Target "192.168.1.25" -FullPorts

# 4. Run only specific tools
.\run-scan.ps1 -Target "example.com" -Tools "nmap,ffuf,nuclei"

# 5. Web + API scan with OpenAPI spec and Bearer token
.\run-scan.ps1 -Target "https://api.example.com" -OpenApiFile ".\openapi.yaml" -AuthHeader "Authorization: Bearer YOUR_TOKEN"
```

---

## Generated Word (`.docx`) Reports

Every scan creates a timestamped folder under `reports\<timestamp>_<target>\` containing separate Word documents:
* `00_Executive_Summary.docx` — overall tool coverage + High/Critical findings overview
* `01_Nmap_Port_Service_SSL_Report.docx` — open ports, service versions, TLS cipher grades, and certificate validity
* `02_Directory_Discovery_Report.docx` — discovered directories grouped by HTTP status code (`200`, `301`, `403`, etc.)
* `03_Nuclei_Report.docx` — SSL/TLS and web/CVE findings strictly scoped to your target domain
* `04_OWASP_ZAP_Report.docx` — ZAP alerts sorted by Risk/Confidence with affected URLs & solutions
* `05_Nikto_Report.docx` & `06_OFFAT_API_Report.docx` — created when Nikto or OFFAT runs

*(Scan results in `reports/` are excluded by `.gitignore` so private findings are never committed to GitHub.)*

---

> **Disclaimer:** Run security scans only against domains, IPs, and applications you own or have explicit written authorization to test.
