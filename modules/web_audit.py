"""
Deep Web Audit Module for RK-webscans:
- Canonical URL resolution (avoids root-domain redirect issues in ffuf)
- HTTP Server, Security Headers & HTTP Methods Audit
- WordPress Core / Plugins / Themes / REST User Exposure Audit
- JavaScript Bundle Analyzer (API endpoints + masked secrets / DB strings)
- API Endpoints & Software/Version Inventory Consolidator
- Headless Browser Visual Screenshot Generator (Nmap/SSL cards + Live Pages)
"""

from __future__ import annotations

import argparse
import html
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

API_PATH_RE = re.compile(
    r"""(?:"|'|`)(/(?:api|v[0-9]+|auth(?:/v[0-9]+)?|oauth[0-9]*|graphql|rest|wp-json|admin/api|internal)[a-zA-Z0-9_./{}:?=&-]{1,120})(?:"|'|`)""",
    re.IGNORECASE,
)

FULL_API_URL_RE = re.compile(
    r"""https?://[a-zA-Z0-9.-]+/(?:api|v[0-9]+|auth(?:/v[0-9]+)?|graphql|rest|wp-json)[a-zA-Z0-9_./{}:?=&-]{0,120}""",
    re.IGNORECASE,
)

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b")),
    ("Stripe Live Secret Key", re.compile(r"\b([sr]k_live_[0-9a-zA-Z]{24,})\b")),
    ("GitHub Token", re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36})\b")),
    ("Private Key Material", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    ("Database Connection String", re.compile(r"\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|mssql|amqp)://[^\s'\"`<>]{8,140})", re.IGNORECASE)),
    ("Hardcoded JWT Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b")),
    (
        "Hardcoded API Key / Secret / Password",
        re.compile(
            r"""(?:api[_-]?key|apikey|client[_-]?secret|app[_-]?secret|jwt[_-]?secret|db[_-]?pass(?:word)?|database[_-]?url|auth[_-]?token)\s*[:=]\s*['"]([A-Za-z0-9_./+=:@!-]{10,100})['"]""",
            re.IGNORECASE,
        ),
    ),
]


def mask_secret(val: str) -> str:
    val = val.strip()
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}****{val[-4:]}"


def host_matches(candidate: str, target_host: str) -> bool:
    if not target_host:
        return True
    target_host = target_host.lower().strip()
    if "://" in candidate:
        h = (urlparse(candidate).hostname or "").lower()
    else:
        h = candidate.split("/")[0].split(":")[0].lower()
    return bool(h) and (h == target_host or h.endswith("." + target_host))


def build_session(auth_headers: list[str] | None = None) -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": UA})
    for h in auth_headers or []:
        if ":" in h:
            k, v = h.split(":", 1)
            s.headers[k.strip()] = v.strip()
    return s


def resolve_canonical(url: str, session: requests.Session) -> str:
    try:
        r = session.get(url, timeout=15, allow_redirects=True)
        orig_host = (urlparse(url).hostname or "").lower()
        final_host = (urlparse(r.url).hostname or "").lower()
        base_orig = orig_host.removeprefix("www.")
        base_final = final_host.removeprefix("www.")
        if base_orig == base_final:
            return r.url.rstrip("/")
    except Exception:
        pass
    return url.rstrip("/")


def audit_server_and_headers(base_url: str, session: requests.Session) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    headers_info: dict[str, str] = {}
    allowed_methods: list[str] = []
    software_hints: list[dict[str, str]] = []
    html_text = ""

    try:
        resp = session.get(base_url, timeout=15, allow_redirects=True)
        html_text = resp.text or ""
        headers_info = {k: v for k, v in resp.headers.items()}

        for hdr in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator", "X-Runtime", "Via"):
            val = resp.headers.get(hdr)
            if val:
                software_hints.append({"source": f"HTTP Header ({hdr})", "software": val})
                if hdr in ("X-Powered-By", "X-AspNet-Version"):
                    findings.append({
                        "severity": "LOW",
                        "check": f"Technology Disclosure ({hdr})",
                        "detail": f"Server exposes {hdr}: {val}",
                    })

        # Missing security headers
        sec_headers = [
            ("Strict-Transport-Security", "Missing HSTS header on HTTPS response", "MEDIUM"),
            ("Content-Security-Policy", "Missing Content-Security-Policy (CSP) header", "MEDIUM"),
            ("X-Frame-Options", "Missing X-Frame-Options clickjacking protection header", "LOW"),
            ("X-Content-Type-Options", "Missing X-Content-Type-Options: nosniff header", "LOW"),
            ("Referrer-Policy", "Missing Referrer-Policy header", "INFO"),
        ]
        for sh, msg, sev in sec_headers:
            if sh == "Strict-Transport-Security" and not resp.url.startswith("https://"):
                continue
            if sh not in resp.headers:
                findings.append({"severity": sev, "check": f"Missing {sh}", "detail": msg})

        # Cookie flags
        set_cookie = resp.headers.get("Set-Cookie", "")
        if set_cookie:
            if "httponly" not in set_cookie.lower():
                findings.append({"severity": "MEDIUM", "check": "Cookie Missing HttpOnly", "detail": set_cookie[:120]})
            if resp.url.startswith("https://") and "secure" not in set_cookie.lower():
                findings.append({"severity": "MEDIUM", "check": "Cookie Missing Secure Flag", "detail": set_cookie[:120]})

        # HTML meta generator
        gen_m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html_text, re.I)
        if gen_m:
            software_hints.append({"source": "HTML Meta Generator", "software": gen_m.group(1)})
            findings.append({"severity": "INFO", "check": "CMS/Generator Exposed", "detail": gen_m.group(1)})

    except Exception as e:
        findings.append({"severity": "INFO", "check": "HTTP Probe Error", "detail": str(e)})

    # HTTP OPTIONS + safe method matrix check (GET, HEAD, OPTIONS, TRACE)
    method_probes: list[dict[str, str]] = []
    for m_name in ("GET", "HEAD", "OPTIONS", "TRACE"):
        try:
            mr = session.request(m_name, base_url, timeout=8, allow_redirects=False)
            method_probes.append({"method": m_name, "status": str(mr.status_code)})
            if m_name == "OPTIONS":
                allow_hdr = mr.headers.get("Allow") or mr.headers.get("Access-Control-Allow-Methods") or ""
                if allow_hdr:
                    allowed_methods = [m.strip().upper() for m in allow_hdr.split(",") if m.strip()]
                    risky = [m for m in allowed_methods if m in {"PUT", "DELETE", "TRACE", "CONNECT"}]
                    if risky:
                        findings.append({
                            "severity": "MEDIUM",
                            "check": "Potentially Risky HTTP Methods Allowed",
                            "detail": f"OPTIONS returned Allow: {', '.join(allowed_methods)}",
                        })
            elif m_name == "TRACE" and mr.status_code == 200:
                findings.append({
                    "severity": "MEDIUM",
                    "check": "HTTP TRACE Method Enabled (XST Risk)",
                    "detail": f"TRACE returned HTTP 200 on {base_url}",
                })
        except Exception:
            method_probes.append({"method": m_name, "status": "ERR"})

    return {
        "final_url": base_url,
        "headers": headers_info,
        "allowed_methods": allowed_methods,
        "method_probes": method_probes,
        "findings": findings,
        "software_hints": software_hints,
        "html_sample": html_text,
    }


def audit_wordpress(base_url: str, html_text: str, session: requests.Session) -> dict[str, Any]:
    detected = False
    core_version = ""
    plugins: dict[str, str] = {}
    themes: dict[str, str] = {}
    issues: list[dict[str, str]] = []
    users_exposed: list[str] = []
    wp_routes: list[str] = []

    if any(k in html_text for k in ("/wp-content/", "/wp-includes/", "wp-json")):
        detected = True

    gen_m = re.search(r"WordPress\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", html_text, re.I)
    if gen_m:
        detected = True
        core_version = gen_m.group(1)

    for m in re.finditer(r"/wp-content/plugins/([a-zA-Z0-9_-]+)/[^\"'\s>]*?(?:ver=([0-9.]+))?", html_text):
        slug = m.group(1)
        ver = m.group(2) or plugins.get(slug, "-")
        plugins[slug] = ver
        detected = True

    for m in re.finditer(r"/wp-content/themes/([a-zA-Z0-9_-]+)/[^\"'\s>]*?(?:ver=([0-9.]+))?", html_text):
        slug = m.group(1)
        ver = m.group(2) or themes.get(slug, "-")
        themes[slug] = ver
        detected = True

    # Probe standard WordPress indicators safely
    for path in ("/wp-login.php", "/wp-json/", "/wp-json/wp/v2/users", "/xmlrpc.php", "/readme.html"):
        try:
            r = session.get(base_url.rstrip("/") + path, timeout=10, allow_redirects=False)
            if r.status_code in (200, 301, 302, 401, 403):
                if path == "/wp-login.php" and r.status_code == 200 and ("wp-submit" in r.text or "WordPress" in r.text):
                    detected = True
                    issues.append({"severity": "INFO", "check": "WordPress Login Exposed", "detail": f"{base_url}{path} (HTTP 200)"})
                elif path == "/wp-json/" and r.status_code == 200 and "namespaces" in r.text:
                    detected = True
                    try:
                        j = r.json()
                        wp_routes = list((j.get("routes") or {}).keys())[:60]
                    except Exception:
                        pass
                elif path == "/wp-json/wp/v2/users" and r.status_code == 200 and '"slug"' in r.text:
                    detected = True
                    try:
                        users = r.json()
                        if isinstance(users, list):
                            users_exposed = [str(u.get("slug") or u.get("name")) for u in users[:20]]
                            if users_exposed:
                                issues.append({
                                    "severity": "MEDIUM",
                                    "check": "WordPress REST API User Enumeration",
                                    "detail": f"Exposed users at /wp-json/wp/v2/users: {', '.join(users_exposed[:10])}",
                                })
                    except Exception:
                        pass
                elif path == "/xmlrpc.php" and r.status_code in (200, 405) and "XML-RPC" in r.text:
                    detected = True
                    issues.append({"severity": "LOW", "check": "WordPress xmlrpc.php Enabled", "detail": f"HTTP {r.status_code} on /xmlrpc.php"})
                elif path == "/readme.html" and r.status_code == 200 and "WordPress" in r.text:
                    detected = True
                    ver_m = re.search(r"Version\s+([0-9.]+)", r.text, re.I)
                    if ver_m and not core_version:
                        core_version = ver_m.group(1)
                    issues.append({"severity": "LOW", "check": "WordPress readme.html Exposed", "detail": f"Version hint: {core_version or 'present'}"})
        except Exception:
            pass

    return {
        "detected": detected,
        "core_version": core_version or ("Detected (version hidden)" if detected else ""),
        "plugins": [{"name": k, "version": v} for k, v in sorted(plugins.items())],
        "themes": [{"name": k, "version": v} for k, v in sorted(themes.items())],
        "users_exposed": users_exposed,
        "wp_routes": wp_routes,
        "issues": issues,
    }


def audit_javascript(
    base_url: str,
    target_host: str,
    html_text: str,
    crawled_urls: list[str],
    session: requests.Session,
) -> dict[str, Any]:
    js_urls: list[str] = []
    seen_js: set[str] = set()

    # Extract script src from homepage HTML
    for m in re.finditer(r'<script[^>]+src=["\']([^"\']+)["\']', html_text, re.I):
        full = urljoin(base_url + "/", m.group(1))
        if host_matches(full, target_host) and full not in seen_js:
            seen_js.add(full)
            js_urls.append(full)

    # Add crawled .js files
    for u in crawled_urls:
        clean_u = u.split("?")[0].lower()
        if clean_u.endswith(".js") and host_matches(u, target_host) and u not in seen_js:
            seen_js.add(u)
            js_urls.append(u)

    js_urls = js_urls[:45]
    secrets_found: list[dict[str, str]] = []
    api_endpoints: set[str] = set()
    scanned_files: list[str] = []
    seen_secrets: set[tuple[str, str]] = set()

    for js_url in js_urls:
        try:
            r = session.get(js_url, timeout=12)
            if r.status_code != 200 or len(r.content) > 3_000_000:
                continue
            text = r.text
            scanned_files.append(js_url)

            # Extract API paths
            for m in API_PATH_RE.finditer(text):
                ep = m.group(1)
                if not any(ext in ep.lower() for ext in (".png", ".jpg", ".svg", ".css", ".woff")):
                    api_endpoints.add(urljoin(base_url + "/", ep))

            for m in FULL_API_URL_RE.finditer(text):
                ep = m.group(0)
                if host_matches(ep, target_host):
                    api_endpoints.add(ep)

            # Scan for potential hardcoded secrets / DB connection strings
            for label, pat in SECRET_PATTERNS:
                for m in pat.finditer(text):
                    raw_val = m.group(1)
                    if len(raw_val) < 8:
                        continue
                    low = raw_val.lower()
                    if any(fp in low for fp in ("example", "placeholder", "your_", "xxxxxx", "undefined", "localhost")):
                        continue
                    masked = mask_secret(raw_val)
                    key = (js_url, label + ":" + masked)
                    if key in seen_secrets:
                        continue
                    seen_secrets.add(key)
                    start = max(0, m.start() - 35)
                    end = min(len(text), m.end() + 35)
                    snippet = text[start:end].replace(raw_val, masked)
                    snippet = re.sub(r"\s+", " ", snippet).strip()
                    secrets_found.append({
                        "type": label,
                        "js_url": js_url,
                        "masked_value": masked,
                        "context": snippet[:180],
                    })
        except Exception:
            continue

    return {
        "js_files_scanned": scanned_files,
        "secrets": secrets_found,
        "api_endpoints": sorted(api_endpoints),
    }


def _find_browser() -> str:
    for p in (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ):
        if Path(p).exists():
            return p
    return ""


def _render_html_screenshot(browser_exe: str, html_body: str, out_png: Path, height: int = 900) -> bool:
    if not browser_exe:
        return False
    h = max(720, min(2800, height))
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False, encoding="utf-8") as tf:
        tf.write(html_body)
        tmp_html = Path(tf.name)
    try:
        subprocess.run(
            [
                browser_exe,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--hide-scrollbars",
                f"--window-size=1280,{h}",
                f"--screenshot={out_png}",
                tmp_html.as_uri(),
            ],
            capture_output=True,
            timeout=25,
            check=False,
        )
        return out_png.exists() and out_png.stat().st_size > 1000
    except Exception:
        return False
    finally:
        tmp_html.unlink(missing_ok=True)


def _capture_live_url_screenshot(browser_exe: str, url: str, out_png: Path) -> bool:
    if not browser_exe or not url:
        return False
    try:
        subprocess.run(
            [
                browser_exe,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--ignore-certificate-errors",
                "--hide-scrollbars",
                "--window-size=1280,800",
                f"--screenshot={out_png}",
                url,
            ],
            capture_output=True,
            timeout=25,
            check=False,
        )
        return out_png.exists() and out_png.stat().st_size > 1000
    except Exception:
        return False


def generate_screenshots(
    report_dir: Path,
    target_host: str,
    base_url: str,
    nmap_xml_path: Path,
    server_audit: dict[str, Any],
    ffuf_json_path: Path,
) -> list[dict[str, str]]:
    browser_exe = _find_browser()
    if not browser_exe:
        return []

    shot_dir = report_dir / "screenshots"
    shot_dir.mkdir(parents=True, exist_ok=True)
    screenshots: list[dict[str, str]] = []

    # Parse Nmap XML for visual cards
    ports_rows = []
    good_ciphers = []
    weak_ciphers = []
    tls_warnings = []
    certs_rows = []
    http_methods_rows = []
    server_hdr_rows = []
    if nmap_xml_path.exists():
        try:
            root = ET.parse(nmap_xml_path).getroot()
            for p in root.findall(".//host/ports/port"):
                st = p.find("state")
                if st is None or st.get("state") != "open":
                    continue
                pid = p.get("portid", "")
                proto = p.get("protocol", "tcp")
                svc = p.find("service")
                sname = svc.get("name", "") if svc is not None else ""
                tunnel = svc.get("tunnel", "") if svc is not None else ""
                ver = " ".join(
                    x for x in [
                        svc.get("product", "") if svc is not None else "",
                        svc.get("version", "") if svc is not None else "",
                        svc.get("extrainfo", "") if svc is not None else "",
                    ] if x
                )
                ports_rows.append((f"{pid}/{proto}", f"ssl/{sname}" if tunnel == "ssl" else sname, ver or "-"))

                for sc in p.findall("script"):
                    sid = sc.get("id", "")
                    if sid == "http-methods":
                        http_methods_rows.append((f"Nmap Port {pid}", sc.get("output", "").strip()))
                    elif sid in ("http-server-header", "http-title"):
                        server_hdr_rows.append((f"Nmap {sid} (Port {pid})", sc.get("output", "").strip()))
                    elif sid == "ssl-cert":
                        sub_vals, iss_vals, val_vals = {}, {}, {}
                        for tbl in sc.findall("table"):
                            k = tbl.get("key", "")
                            d = {e.get("key"): (e.text or "") for e in tbl.findall("elem")}
                            if k == "subject":
                                sub_vals = d
                            elif k == "issuer":
                                iss_vals = d
                            elif k == "validity":
                                val_vals = d
                        certs_rows.append((
                            pid,
                            sub_vals.get("commonName", "-"),
                            iss_vals.get("commonName", iss_vals.get("organizationName", "-")),
                            f"{val_vals.get('notBefore', '-')} to {val_vals.get('notAfter', '-')}",
                        ))
                    elif sid == "ssl-enum-ciphers":
                        for pt in sc.findall("table"):
                            tp = pt.get("key", "")
                            if not (tp.startswith("TLS") or tp.startswith("SSL")):
                                continue
                            deprecated_proto = tp in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
                            for sub in pt.findall("table"):
                                skey = sub.get("key")
                                if skey == "warnings":
                                    for w_el in sub.findall("elem"):
                                        if w_el.text:
                                            tls_warnings.append((pid, tp, w_el.text.strip()))
                                elif skey == "ciphers":
                                    for ct in sub.findall("table"):
                                        elems = {e.get("key"): (e.text or "") for e in ct.findall("elem")}
                                        cname = elems.get("name", "")
                                        kex = elems.get("kex_info", "")
                                        grade = elems.get("strength", "")
                                        is_weak = deprecated_proto or grade in ("B", "C", "D", "E", "F") or any(
                                            w in cname.upper() for w in ("RC4", "DES", "3DES", "EXPORT", "NULL", "MD5", "ANON")
                                        )
                                        reason = "Deprecated Protocol" if deprecated_proto else (f"Weak Cipher (Grade {grade})" if is_weak else f"Strong (Grade {grade})")
                                        row_t = (pid, tp, cname, kex, grade, reason)
                                        if is_weak:
                                            weak_ciphers.append(row_t)
                                        else:
                                            good_ciphers.append(row_t)
        except Exception:
            pass

    for sh in server_audit.get("software_hints", []):
        server_hdr_rows.append((sh["source"], sh["software"]))

    # Card 1: Nmap Ports, Server Versions & HTTP Methods
    p_html = "".join(f"<tr><td>{html.escape(a)}</td><td>{html.escape(b)}</td><td>{html.escape(c)}</td></tr>" for a, b, c in ports_rows) or "<tr><td colspan='3'>No open ports</td></tr>"
    sh_html = "".join(f"<tr><td>{html.escape(a)}</td><td>{html.escape(b)}</td></tr>" for a, b in server_hdr_rows) or "<tr><td colspan='2'>No server banners disclosed</td></tr>"
    m_list = list(http_methods_rows)
    if server_audit.get("allowed_methods"):
        m_list.append(("HTTP OPTIONS Allow Header", ", ".join(server_audit["allowed_methods"])))
    for mp in server_audit.get("method_probes", []):
        m_list.append((f"HTTP {mp['method']} Probe", f"Status HTTP {mp['status']}"))
    m_html = "".join(f"<tr><td>{html.escape(a)}</td><td><pre>{html.escape(b)}</pre></td></tr>" for a, b in m_list) or "<tr><td colspan='2'>No HTTP methods tested</td></tr>"

    card1 = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><style>
    body{{margin:0;padding:24px;background:#0f172a;color:#e2e8f0;font-family:Consolas,Segoe UI,sans-serif;}}
    h1{{font-size:20px;color:#38bdf8;margin:0 0 6px;}} h2{{font-size:15px;color:#cbd5e1;margin:18px 0 8px;}}
    table{{width:100%;border-collapse:collapse;background:#1e293b;border:1px solid #334155;}}
    th,td{{padding:8px 12px;border-bottom:1px solid #334155;text-align:left;font-size:13px;}}
    th{{background:#020617;color:#38bdf8;}} pre{{margin:0;white-space:pre-wrap;font-size:12px;}}
    </style></head><body>
    <h1>Nmap Ports, Server Versions &amp; HTTP Methods — {html.escape(target_host)}</h1>
    <h2>1. Open Ports, Services &amp; Product Versions (Nmap -sV)</h2>
    <table><thead><tr><th>Port</th><th>Service</th><th>Product / Version</th></tr></thead><tbody>{p_html}</tbody></table>
    <h2>2. Server &amp; Software Version Banners</h2>
    <table><thead><tr><th>Source</th><th>Detected Version / Header</th></tr></thead><tbody>{sh_html}</tbody></table>
    <h2>3. HTTP Methods Scan</h2>
    <table><thead><tr><th>Source / Probe</th><th>Supported / Observed Result</th></tr></thead><tbody>{m_html}</tbody></table>
    </body></html>"""
    s1 = shot_dir / "01_nmap_ports_methods.png"
    est_h1 = 360 + (len(ports_rows) + len(server_hdr_rows) + len(m_list)) * 34
    if _render_html_screenshot(browser_exe, card1, s1, height=est_h1):
        screenshots.append({"file": "screenshots/01_nmap_ports_methods.png", "title": "Nmap Open Ports, Server Versions & HTTP Methods"})

    # Card 2: Good vs Weak SSL/TLS Ciphers & Warnings
    weak_html = "".join(
        f"<tr style='background:rgba(239,68,68,.15)'><td>{html.escape(a)}</td><td><span class='bad'>{html.escape(b)}</span></td><td>{html.escape(c)}</td><td>{html.escape(d)}</td><td><span class='bad'>{html.escape(e)}</span></td><td>{html.escape(f)}</td></tr>"
        for a, b, c, d, e, f in weak_ciphers
    ) or "<tr><td colspan='6' style='color:#86efac'>None — No weak or deprecated ciphers detected!</td></tr>"
    good_html = "".join(
        f"<tr><td>{html.escape(a)}</td><td><span class='good'>{html.escape(b)}</span></td><td>{html.escape(c)}</td><td>{html.escape(d)}</td><td><span class='good'>{html.escape(e)}</span></td><td>{html.escape(f)}</td></tr>"
        for a, b, c, d, e, f in good_ciphers
    ) or "<tr><td colspan='6'>No strong TLS ciphers enumerated</td></tr>"
    warn_html = "".join(
        f"<tr><td>{html.escape(a)}</td><td>{html.escape(b)}</td><td style='color:#fcd34d'>{html.escape(c)}</td></tr>"
        for a, b, c in tls_warnings
    ) or "<tr><td colspan='3'>No Nmap TLS warnings</td></tr>"
    cert_html = "".join(
        f"<tr><td>{html.escape(a)}</td><td>{html.escape(b)}</td><td>{html.escape(c)}</td><td>{html.escape(d)}</td></tr>"
        for a, b, c, d in certs_rows
    ) or "<tr><td colspan='4'>No SSL certificate details</td></tr>"

    card2 = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><style>
    body{{margin:0;padding:24px;background:#0f172a;color:#e2e8f0;font-family:Consolas,Segoe UI,sans-serif;}}
    h1{{font-size:20px;color:#38bdf8;margin:0 0 8px;}} h2{{font-size:15px;color:#cbd5e1;margin:16px 0 8px;}}
    .stats{{display:flex;gap:14px;margin-bottom:12px;}}
    .pill{{padding:6px 12px;border-radius:6px;font-size:13px;font-weight:700;background:#1e293b;border:1px solid #334155;}}
    .good{{color:#86efac;font-weight:700;}} .bad{{color:#fca5a5;font-weight:700;}}
    table{{width:100%;border-collapse:collapse;background:#1e293b;border:1px solid #334155;}}
    th,td{{padding:7px 10px;border-bottom:1px solid #334155;text-align:left;font-size:12px;}}
    th{{background:#020617;color:#38bdf8;}}
    </style></head><body>
    <h1>SSL/TLS Protocols &amp; Cipher Classification — {html.escape(target_host)}</h1>
    <div class='stats'>
      <div class='pill good'>Good / Strong Ciphers: {len(good_ciphers)}</div>
      <div class='pill bad'>Weak / Deprecated Ciphers: {len(weak_ciphers)}</div>
      <div class='pill' style='color:#fcd34d'>Nmap TLS Warnings: {len(tls_warnings)}</div>
    </div>
    <h2>1. Weak / Deprecated Ciphers</h2>
    <table><thead><tr><th>Port</th><th>TLS Version</th><th>Cipher Suite</th><th>Key Exchange</th><th>Grade</th><th>Status</th></tr></thead><tbody>{weak_html}</tbody></table>
    <h2>2. Good / Strong Ciphers</h2>
    <table><thead><tr><th>Port</th><th>TLS Version</th><th>Cipher Suite</th><th>Key Exchange</th><th>Grade</th><th>Status</th></tr></thead><tbody>{good_html}</tbody></table>
    <h2>3. Nmap TLS Warnings &amp; Certificate</h2>
    <table><thead><tr><th>Port</th><th>Protocol</th><th>Warning</th></tr></thead><tbody>{warn_html}</tbody></table>
    <table style='margin-top:8px'><thead><tr><th>Port</th><th>Subject CN</th><th>Issuer</th><th>Validity</th></tr></thead><tbody>{cert_html}</tbody></table>
    </body></html>"""
    s2 = shot_dir / "02_nmap_ssl_ciphers.png"
    est_h2 = 480 + (len(weak_ciphers) + len(good_ciphers) + len(tls_warnings) + len(certs_rows)) * 32
    if _render_html_screenshot(browser_exe, card2, s2, height=est_h2):
        screenshots.append({"file": "screenshots/02_nmap_ssl_ciphers.png", "title": "SSL/TLS Good vs Weak Ciphers & Certificate"})

    # Card 2b: Live Nmap Terminal Output Screenshot
    nmap_txt_path = nmap_xml_path.with_suffix(".txt")
    if nmap_txt_path.exists():
        raw_lines = nmap_txt_path.read_text(encoding="utf-8", errors="replace").splitlines()
        colored_lines = []
        for ln in raw_lines[:110]:
            esc_ln = html.escape(ln)
            if " open " in ln:
                colored_lines.append(f"<span style='color:#86efac;font-weight:700'>{esc_ln}</span>")
            elif any(w in ln.lower() for w in ("warning", "tlsv1.0", "tlsv1.1", "sslv", " - c", " - d", " - f")):
                colored_lines.append(f"<span style='color:#fca5a5'>{esc_ln}</span>")
            elif "ssl-enum-ciphers" in ln or "http-methods" in ln or "http-server-header" in ln or "ssl-cert" in ln:
                colored_lines.append(f"<span style='color:#38bdf8;font-weight:700'>{esc_ln}</span>")
            else:
                colored_lines.append(esc_ln)
        card_raw = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><style>
        body{{margin:0;padding:22px;background:#020617;color:#e2e8f0;font-family:Consolas,monospace;}}
        h1{{font-size:16px;color:#38bdf8;margin:0 0 10px;border-bottom:1px solid #334155;padding-bottom:6px;}}
        pre{{margin:0;font-size:12px;line-height:1.45;white-space:pre-wrap;word-break:break-word;}}
        </style></head><body>
        <h1>Live Nmap Console Output — {html.escape(target_host)}</h1>
        <pre>{"\n".join(colored_lines)}</pre>
        </body></html>"""
        s2b = shot_dir / "02b_nmap_raw_console.png"
        if _render_html_screenshot(browser_exe, card_raw, s2b, height=220 + len(colored_lines) * 20):
            screenshots.append({"file": "screenshots/02b_nmap_raw_console.png", "title": "Live Nmap Console Output (Ports, Versions, Methods & Ciphers)"})

    # Live target homepage screenshot
    if base_url:
        s3 = shot_dir / "03_web_homepage.png"
        if _capture_live_url_screenshot(browser_exe, base_url, s3):
            screenshots.append({"file": "screenshots/03_web_homepage.png", "title": f"Live Homepage ({base_url})"})

    # Live screenshots of up to 4 interesting 200/401/403 paths from ffuf
    if ffuf_json_path.exists():
        try:
            fdata = json.loads(ffuf_json_path.read_text(encoding="utf-8", errors="replace"))
            interesting = [
                r for r in (fdata.get("results") or [])
                if int(r.get("status", 0)) in (200, 401, 403) and host_matches(r.get("url", ""), target_host)
            ]
            for idx, r in enumerate(interesting[:4], start=1):
                out_p = shot_dir / f"04_dir_{idx}.png"
                if _capture_live_url_screenshot(browser_exe, r["url"], out_p):
                    screenshots.append({
                        "file": f"screenshots/04_dir_{idx}.png",
                        "title": f"Discovered Path (HTTP {r['status']}): {r['url']}",
                    })
        except Exception:
            pass

    return screenshots


def run_audit(
    report_dir: Path,
    target_host: str,
    base_url: str,
    auth_headers: list[str] | None = None,
    resolve_only: bool = False,
) -> dict[str, Any]:
    session = build_session(auth_headers)
    if resolve_only:
        canonical = resolve_canonical(base_url, session)
        print(canonical)
        return {"canonical_url": canonical}

    server_audit = audit_server_and_headers(base_url, session) if base_url else {
        "final_url": "", "headers": {}, "allowed_methods": [], "findings": [], "software_hints": [], "html_sample": ""
    }
    html_sample = server_audit.pop("html_sample", "")

    crawled_urls: list[str] = []
    all_urls_path = report_dir / "all-urls.txt"
    if all_urls_path.exists():
        crawled_urls = [u.strip() for u in all_urls_path.read_text(encoding="utf-8", errors="replace").splitlines() if u.strip()]

    wp_audit = audit_wordpress(base_url, html_sample, session) if base_url else {"detected": False}
    js_audit = audit_javascript(base_url, target_host, html_sample, crawled_urls, session) if base_url else {
        "js_files_scanned": [], "secrets": [], "api_endpoints": []
    }

    # Consolidate API endpoints across crawled URLs, ffuf, JS, and WP REST routes
    api_set: set[str] = set(js_audit.get("api_endpoints") or [])
    for u in crawled_urls:
        if any(k in u.lower() for k in ("/api/", "/v1/", "/v2/", "/v3/", "/auth/", "/graphql", "/rest/", "/wp-json", "swagger", "openapi")):
            if host_matches(u, target_host):
                api_set.add(u)
    ffuf_path = report_dir / "ffuf-dirs.json"
    if ffuf_path.exists():
        try:
            fdata = json.loads(ffuf_path.read_text(encoding="utf-8", errors="replace"))
            for r in fdata.get("results") or []:
                u = r.get("url", "")
                if any(k in u.lower() for k in ("/api", "/v1", "/v2", "/auth", "/graphql", "/swagger", "/openapi", "/wp-json", "/actuator")):
                    if host_matches(u, target_host):
                        api_set.add(u)
        except Exception:
            pass
    for route in wp_audit.get("wp_routes") or []:
        if base_url:
            api_set.add(base_url.rstrip("/") + "/wp-json" + route)

    screenshots = generate_screenshots(
        report_dir, target_host, base_url, report_dir / "nmap-scan.xml", server_audit, ffuf_path
    )

    out = {
        "server_audit": server_audit,
        "wordpress": wp_audit,
        "javascript": js_audit,
        "api_endpoints": sorted(api_set),
        "screenshots": screenshots,
    }
    (report_dir / "web-audit.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--report-dir", required=True)
    ap.add_argument("--target-host", required=True)
    ap.add_argument("--base-url", default="")
    ap.add_argument("--auth-header", action="append", default=[])
    ap.add_argument("--resolve-only", action="store_true")
    args = ap.parse_args()
    run_audit(Path(args.report_dir), args.target_host, args.base_url, args.auth_header, args.resolve_only)
