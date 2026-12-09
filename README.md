# RK-webappscan

Unified **Web UI + PowerShell CLI** security scanning suite for **authorized** web applications (Blackbox & Greybox authenticated), APIs, WordPress sites, domains, and IP addresses—with **automated visual evidence screenshots** and **separate Microsoft Word (`.docx`) reports per tool**.

---

## Screenshots (Web UI Dashboard)

### 1. Launcher, Overview KPIs & Separate Word (`.docx`) Downloads
![Web UI Overview and Word Downloads](docs/screenshots/ui-overview.png)

### 2. Greybox Authenticated Scan (Form Login / Cookie / Header) & Live Scan Status
![Greybox Auth and Live Scan Status](docs/screenshots/ui-greybox-live.png)

### 3. Per-Tool Analysis: SSL/TLS Certificates & Cipher Suites
![SSL/TLS and Ciphers Tab](docs/screenshots/ui-ssl-ciphers.png)

### 4. Automated Visual Evidence (Screenshots Tab & Embedded in `.docx`)
![Screenshots Tab](docs/screenshots/ui-screenshots-tab.png)

---

## Included Security Engines & Files

| Tool / File | What It Does |
| :--- | :--- |
| **Nmap** | TCP port discovery, service/version detection (`-sV`), HTTP methods audit (`http-methods`), and SSL/TLS cipher grades & certificate validity (`ssl-enum-ciphers`, `ssl-cert`) |
| **ffuf** | Directory discovery & Admin/Auth forced browsing (`/admin`, `/auth/v1`, `/api/v1/auth`, `/wp-admin`, `/graphql`, etc.) grouped by HTTP response status (`200`, `301`, `302`, `401`, `403`, etc.) with automatic soft-404 noise filtering |
| **Katana** | Fast endpoint crawler strictly scoped to the target domain (`-fs dn`) |
| **Web Audit (`modules/web_audit.py`)** | HTTP security header audit, Software/Version inventory, **WordPress + Plugin/Theme/User enumeration**, **JS bundle scanning for API endpoints & masked secrets/DB strings**, and **automated headless browser PNG screenshots** |
| **Nuclei** | SSL/TLS checks (`ssl/`) + tech/version detection + target-scoped CVE/exposure checks + WordPress templates + active DAST fuzzing (`-dast`) |
| **OWASP ZAP (Deep Mode)** | Auto-selects a free local port (avoids `8080` conflicts), imports all discovered URLs, runs **Traditional Spider + Headless Chrome AJAX Spider** (for React/Angular/Vue SPAs), and supports Greybox auth via ZAP Replacer |
| **Wapiti3** | Automated web vulnerability scanner (XSS, SQLi, Command Injection, LFI, SSRF, XXE, CRLF, CSP, cookie flags, HTTP headers) |
| **Burp Suite Integration** | Optional `-BurpProxy` traffic forwarding to populate Burp's Site Map + `-BurpReportFile` XML importer into the UI & Word reports |
| **OWASP OFFAT & Nikto** | OpenAPI security fuzzing (when an OpenAPI spec is given) + optional Nikto scan (when installed) |
| **`Launch_Security_UI.bat` / `ui/`** | Double-click local FastAPI Web Dashboard (`http://127.0.0.1:8787`) |
| **`run-scan.ps1`** | Unified PowerShell CLI orchestrator |
| **`report_builder.py`** | Builds separate formatted Word (`.docx`) reports with embedded screenshots |
| **`install.ps1`** | One-command Windows installer for a fresh PC |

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

After `install.ps1` finishes, **open a new PowerShell window** so updated `PATH` entries take effect.

---

## How to Use — Mode 1: Web UI Dashboard (Recommended)

1. Double-click **`Launch_Security_UI.bat`** (or run `python ui\app.py`).
2. Your browser opens **`http://127.0.0.1:8787`**.
3. **Configure your scan on the left panel:**
   * Enter **Target Domain, IP, or URL** (e.g., `http://localhost:3000`, `staging.example.com`, or `192.168.1.25`).
   * Keep the scanners you want checked (`Nmap`, `Dirs & Admin Forced Browse`, `Katana`, `JS/API/WP/Screenshots`, `Nuclei`, `OWASP ZAP (Deep)`, `Wapiti`, `OFFAT`).
   * **Scan Options:**
     * Check **Safe Passive-Only** for non-intrusive checks on live/production domains.
     * Leave **Safe Passive-Only** unchecked on authorized staging/local test apps to run full active fuzzing (`ZAP activeScan` + `Nuclei -dast` + `Wapiti` active XSS/SQLi).
     * Check **Full 65k Nmap Ports** to scan all 65,535 TCP ports instead of the top 1,000.
   * **Optional API & Burp fields:**
     * Enter an **OpenAPI / Swagger Path** to enable ZAP OpenAPI, Nuclei OpenAPI, Wapiti Swagger, and OFFAT checks.
     * Enter a **Burp Proxy URL** (e.g. `http://127.0.0.1:8081`) or **Burp XML Report Path** to integrate with Burp Suite.
   * **Optional Greybox Authenticated Scan:**
     * Choose `Bearer / API Key Header`, `Session Cookie`, or `Form Login (URL + Credentials)` (passwords are kept in memory only for login and never written to disk or reports).
4. Click **Start Scan**. Watch real-time progress in the **Stage** banner, sidebar log, or click **Expand Log** / the **Live Scan Status** tab.
5. **Review results across separate tool tabs:**
   * **Overview & Word (.docx)** — KPI counts and 1-click `.docx` downloads
   * **Nmap Ports & Methods**, **SSL/TLS & Ciphers**, **Directory & Admin Paths** (filterable by `HTTP 200`, `301`, `403`, etc.), **APIs & JS Secrets**, **Software & Versions**, **WordPress & Plugins**, **Nuclei (Scoped)**, **OWASP ZAP** (with `High-Confidence` true-positive filter), **Wapiti**, **Burp Suite**, **Server Audit / Nikto**, **Screenshots**, and **OFFAT API**.

---

## How to Use — Mode 2: PowerShell CLI

Open a new PowerShell window inside the repository folder:

```powershell
# 1. Safe passive scan on an authorized domain (recommended first run)
.\run-scan.ps1 -Target "example.com" -PassiveOnly

# 2. Full active scan on a local or staging web app (e.g. local Juice Shop)
.\run-scan.ps1 -Target "http://localhost:3000"

# 3. Full 65,535-port Nmap + web + TLS scan on an IP
.\run-scan.ps1 -Target "192.168.1.25" -FullPorts

# 4. Run only selected tools
.\run-scan.ps1 -Target "staging.example.com" -Tools "nmap,ffuf,webaudit,nuclei"

# 5. Greybox authenticated scan with Form Login
.\run-scan.ps1 -Target "https://staging.example.com" -AuthMode form -LoginUrl "https://staging.example.com/login" -Username "testuser" -Password "YOUR_TEST_PASSWORD"

# 6. Greybox API + Web scan with Bearer token & OpenAPI spec
.\run-scan.ps1 -Target "https://api.example.com" -AuthMode header -AuthHeader "Authorization: Bearer YOUR_TOKEN" -OpenApiFile ".\openapi.yaml"

# 7. Forward Nuclei/Wapiti through Burp Proxy and/or import Burp XML report
.\run-scan.ps1 -Target "http://localhost:3000" -BurpProxy "http://127.0.0.1:8081" -BurpReportFile ".\burp.xml"
```

---

## Generated Word (`.docx`) Reports

Every scan creates a timestamped folder under `reports\<timestamp>_<target>\` containing separate Word documents:

* `00_Executive_Summary.docx` — overall tool summary, Software/Version inventory, and High/Critical true-positive highlights
* `01_Nmap_Port_Service_SSL_Report.docx` — open ports, service versions, HTTP methods, TLS cipher grades, certificates, + embedded screenshots
* `02_Directory_Discovery_Report.docx` — admin/auth highlights + paths grouped by HTTP response code (`200`, `301`, `403`, etc.) + embedded page screenshots
* `03_Nuclei_Report.docx` — SSL/TLS, web/CVE/tech, and WordPress findings strictly scoped to your target domain
* `04_OWASP_ZAP_Report.docx` — ZAP alerts separated into High/Medium-Confidence findings vs Low/Info alerts
* `05_API_and_JS_Secrets_Report.docx` — discovered API/auth endpoints + masked keys/DB strings found in JS files
* `06_WordPress_Report.docx` — core version, plugins, themes, user enumeration, and WP security checks *(when WordPress is detected)*
* `07_Nikto_WebServer_Report.docx` — HTTP security headers, cookie flags, risky HTTP methods, and Nikto findings
* `08_OFFAT_API_Report.docx` — OpenAPI test results *(when `-OpenApiFile` is provided)*
* `09_Wapiti_Report.docx` — Wapiti findings *(when Wapiti runs and finds issues)*
* `10_Burp_Suite_Report.docx` — imported Burp Suite issues *(when `-BurpReportFile` is provided)*

*(Scan outputs in `reports/` are excluded by `.gitignore` so private findings are never committed to GitHub.)*

---

> **Disclaimer:** Run security scans only against domains, IPs, and applications you own or have explicit written authorization to test.
