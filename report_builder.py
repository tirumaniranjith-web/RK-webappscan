"""
Unified Report Parser & Word (.docx) Generator for RK-webscans.

Parses tool outputs inside a scan report directory, enforces strict target-domain
scoping, groups directory findings by HTTP response status code (filtering soft-404
noise), separates API endpoints, JS secrets, WordPress/plugins, Software versions,
and embeds PNG screenshots into separate per-tool .docx reports.
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls
from docx.shared import Inches, Pt, RGBColor

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}
HTML_TAG_RE = re.compile(r"<[^>]+>")


def clean_text(val: Any) -> str:
    if val is None:
        return ""
    text = str(val)
    text = HTML_TAG_RE.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip()


def host_matches_target(url_or_host: str, target_host: str) -> bool:
    if not target_host:
        return True
    target_host = target_host.lower().strip()
    candidate = url_or_host.strip()
    if "://" in candidate:
        host = (urlparse(candidate).hostname or "").lower()
    else:
        host = candidate.split("/")[0].split(":")[0].lower()
    if not host:
        return False
    t_base = target_host.removeprefix("www.")
    h_base = host.removeprefix("www.")
    return host == target_host or host.endswith("." + target_host) or h_base == t_base


def parse_nmap(report_dir: Path) -> dict[str, Any]:
    xml_path = report_dir / "nmap-scan.xml"
    txt_path = report_dir / "nmap-scan.txt"
    ports: list[dict[str, str]] = []
    ciphers: list[dict[str, Any]] = []
    certs: list[dict[str, str]] = []
    http_methods: list[dict[str, str]] = []
    server_headers: list[dict[str, str]] = []
    tls_warnings: list[dict[str, str]] = []
    raw_text = txt_path.read_text(encoding="utf-8", errors="replace") if txt_path.exists() else ""

    if not xml_path.exists():
        return {
            "ports": ports, "ciphers": ciphers, "certs": certs,
            "http_methods": http_methods, "server_headers": server_headers,
            "tls_warnings": tls_warnings, "raw_text": raw_text,
        }

    try:
        root = ET.parse(xml_path).getroot()
    except Exception:
        return {
            "ports": ports, "ciphers": ciphers, "certs": certs,
            "http_methods": http_methods, "server_headers": server_headers,
            "tls_warnings": tls_warnings, "raw_text": raw_text,
        }

    for port_el in root.findall(".//host/ports/port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue

        port_id = port_el.get("portid", "")
        proto = port_el.get("protocol", "tcp")
        svc_el = port_el.find("service")
        svc_name = svc_el.get("name", "") if svc_el is not None else ""
        tunnel = svc_el.get("tunnel", "") if svc_el is not None else ""
        product = svc_el.get("product", "") if svc_el is not None else ""
        version = svc_el.get("version", "") if svc_el is not None else ""
        extrainfo = svc_el.get("extrainfo", "") if svc_el is not None else ""
        ver_str = " ".join(x for x in [product, version, extrainfo] if x).strip()

        ports.append({
            "port": f"{port_id}/{proto}",
            "service": f"ssl/{svc_name}" if tunnel == "ssl" else svc_name,
            "version": ver_str or "-",
        })

        for script_el in port_el.findall("script"):
            sid = script_el.get("id", "")
            if sid == "http-methods":
                http_methods.append({"port": port_id, "output": clean_text(script_el.get("output", ""))})
            elif sid in ("http-server-header", "http-title"):
                server_headers.append({"port": port_id, "script": sid, "value": clean_text(script_el.get("output", ""))})
            elif sid == "ssl-enum-ciphers":
                for proto_table in script_el.findall("table"):
                    tls_proto = proto_table.get("key", "")
                    if not (tls_proto.startswith("TLS") or tls_proto.startswith("SSL")):
                        continue
                    deprecated_proto = tls_proto in ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1")
                    for sub_table in proto_table.findall("table"):
                        skey = sub_table.get("key")
                        if skey == "warnings":
                            for w_el in sub_table.findall("elem"):
                                if w_el.text:
                                    tls_warnings.append({"port": port_id, "protocol": tls_proto, "warning": w_el.text.strip()})
                        elif skey == "ciphers":
                            for c_table in sub_table.findall("table"):
                                elems = {e.get("key"): (e.text or "") for e in c_table.findall("elem")}
                                cname = elems.get("name", "")
                                grade = elems.get("strength", "")
                                is_weak = deprecated_proto or grade in ("B", "C", "D", "E", "F") or any(
                                    w in cname.upper() for w in ("RC4", "DES", "3DES", "EXPORT", "NULL", "MD5", "ANON")
                                )
                                ciphers.append({
                                    "port": port_id,
                                    "protocol": tls_proto,
                                    "cipher": cname,
                                    "kex": elems.get("kex_info", ""),
                                    "strength": grade,
                                    "is_weak": is_weak,
                                    "classification": "WEAK / DEPRECATED" if is_weak else "GOOD / STRONG",
                                    "reason": "Deprecated TLS/SSL version" if deprecated_proto else (f"Weak cipher grade {grade}" if is_weak else f"Strong (Grade {grade})"),
                                })
            elif sid == "ssl-cert":
                subject_elems, issuer_elems, validity_elems = {}, {}, {}
                pubkey_elems = {}
                san_val = ""
                for tbl in script_el.findall("table"):
                    k = tbl.get("key", "")
                    vals = {e.get("key"): (e.text or "") for e in tbl.findall("elem")}
                    if k == "subject":
                        subject_elems = vals
                    elif k == "issuer":
                        issuer_elems = vals
                    elif k == "validity":
                        validity_elems = vals
                    elif k == "pubkey":
                        pubkey_elems = vals
                    elif k == "extensions":
                        for ext in tbl.findall("table"):
                            ev = {e.get("key"): (e.text or "") for e in ext.findall("elem")}
                            if "Subject Alternative Name" in ev.get("name", ""):
                                san_val = ev.get("value", "")
                certs.append({
                    "port": port_id,
                    "subject_cn": subject_elems.get("commonName", "-"),
                    "san": san_val or "-",
                    "issuer": issuer_elems.get("commonName", issuer_elems.get("organizationName", "-")),
                    "pubkey": f"{pubkey_elems.get('type', '-')} {pubkey_elems.get('bits', '')}".strip(),
                    "not_before": validity_elems.get("notBefore", "-"),
                    "not_after": validity_elems.get("notAfter", "-"),
                })

    return {
        "ports": ports, "ciphers": ciphers, "certs": certs,
        "http_methods": http_methods, "server_headers": server_headers,
        "tls_warnings": tls_warnings, "raw_text": raw_text,
    }


def parse_ffuf(report_dir: Path, target_host: str) -> dict[str, Any]:
    ffuf_path = report_dir / "ffuf-dirs.json"
    items: list[dict[str, Any]] = []
    if not ffuf_path.exists():
        return {"items": items, "grouped": {}, "admin_hits": [], "noise_filtered": 0, "status_counts": {}}

    try:
        data = json.loads(ffuf_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {"items": items, "grouped": {}, "admin_hits": [], "noise_filtered": 0, "status_counts": {}}

    raw_results = data.get("results") or []
    scoped_results: list[dict[str, Any]] = []
    for r in raw_results:
        url = r.get("url", "")
        if not host_matches_target(url, target_host):
            continue
        fuzz_word = str(r.get("input", {}).get("FUZZ", "")).lstrip("/")
        scoped_results.append({
            "url": url,
            "path": "/" + fuzz_word,
            "status": int(r.get("status", 0)),
            "length": int(r.get("length", 0)),
            "words": int(r.get("words", 0)),
            "lines": int(r.get("lines", 0)),
            "redirect": r.get("redirectlocation", "") or "",
        })

    # Collapse wildcard/soft-404 clusters (>20 paths sharing exact status + length + words)
    sig_counts = Counter((x["status"], x["length"], x["words"]) for x in scoped_results)
    noisy_sigs = {sig for sig, cnt in sig_counts.items() if cnt > 20}

    noise_filtered = 0
    seen_urls: set[str] = set()
    for item in scoped_results:
        sig = (item["status"], item["length"], item["words"])
        if sig in noisy_sigs:
            noise_filtered += 1
            continue
        if item["url"] in seen_urls:
            continue
        seen_urls.add(item["url"])
        items.append(item)

    items.sort(key=lambda x: (x["status"], x["path"]))
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    admin_hits: list[dict[str, Any]] = []
    for item in items:
        grouped[str(item["status"])].append(item)
        low_p = item["path"].lower()
        if any(k in low_p for k in ("admin", "auth", "login", "oauth", "api", "graphql", "swagger", "actuator", "console", "dashboard", "wp-", ".env", ".git", "config", "db", "backup")):
            admin_hits.append(item)

    status_counts = {k: len(v) for k, v in sorted(grouped.items(), key=lambda kv: int(kv[0]))}
    return {
        "items": items,
        "grouped": dict(grouped),
        "admin_hits": admin_hits,
        "noise_filtered": noise_filtered,
        "status_counts": status_counts,
    }


def parse_nuclei(report_dir: Path, target_host: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    files = [
        ("nuclei-ssl.jsonl", "SSL/TLS"),
        ("nuclei-web.jsonl", "Web/CVE"),
        ("nuclei-wp.jsonl", "WordPress"),
        ("nuclei-api.jsonl", "OpenAPI"),
    ]
    for fname, source_category in files:
        fpath = report_dir / fname
        if not fpath.exists() or fpath.stat().st_size == 0:
            continue
        for line in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue

            matched = str(obj.get("matched-at") or obj.get("host") or "")
            if target_host and matched and not host_matches_target(matched, target_host):
                continue

            tpl_id = str(obj.get("template-id", ""))
            key = (tpl_id, matched)
            if key in seen:
                continue
            seen.add(key)

            info = obj.get("info") or {}
            extracted = obj.get("extracted-results") or []
            extracted_str = ", ".join(str(x) for x in extracted[:5]) if isinstance(extracted, list) else str(extracted)
            tags = info.get("tags") or []
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",")]

            findings.append({
                "category": source_category,
                "severity": str(info.get("severity", "info")).upper(),
                "template_id": tpl_id,
                "name": clean_text(info.get("name", tpl_id)),
                "matched_at": matched,
                "matcher": str(obj.get("matcher-name", "")),
                "extracted": clean_text(extracted_str),
                "tags": ", ".join(str(t) for t in tags[:8]),
                "description": clean_text(info.get("description", "")),
                "remediation": clean_text(info.get("remediation", "")),
            })

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"].lower(), 9), f["category"], f["name"]))
    return findings


def parse_zap(report_dir: Path, target_host: str) -> list[dict[str, Any]]:
    zap_path = report_dir / "zap-report.json"
    alerts: list[dict[str, Any]] = []
    if not zap_path.exists():
        return alerts

    try:
        data = json.loads(zap_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return alerts

    risk_map = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
    conf_map = {"3": "High", "2": "Medium", "1": "Low", "0": "False Positive"}

    for site in data.get("site") or []:
        site_name = site.get("@name", "")
        if target_host and site_name and not host_matches_target(site_name, target_host):
            continue
        for a in site.get("alerts") or []:
            risk_code = str(a.get("riskcode", "0"))
            conf_code = str(a.get("confidence", "1"))
            instances = a.get("instances") or []
            urls = []
            for inst in instances:
                u = inst.get("uri", "")
                if u and u not in urls:
                    urls.append(u)
                if len(urls) >= 5:
                    break
            conf_label = conf_map.get(conf_code, str(a.get("confidence", "")))
            risk_label = risk_map.get(risk_code, "Informational")
            alerts.append({
                "risk": risk_label,
                "risk_code": int(risk_code) if risk_code.isdigit() else 0,
                "confidence": conf_label,
                "true_positive_tier": "High-Confidence" if (risk_label in ("High", "Medium") and conf_label in ("High", "Medium")) else "Review/Low",
                "name": clean_text(a.get("alert") or a.get("name", "")),
                "count": int(a.get("count") or len(instances) or 0),
                "urls": urls,
                "description": clean_text(a.get("desc", "")),
                "solution": clean_text(a.get("solution", "")),
            })

    alerts.sort(key=lambda x: (-x["risk_code"], x["true_positive_tier"], x["name"]))
    return alerts


def parse_nikto(report_dir: Path) -> list[dict[str, str]]:
    nikto_json = report_dir / "nikto-report.json"
    findings: list[dict[str, str]] = []
    if nikto_json.exists():
        try:
            data = json.loads(nikto_json.read_text(encoding="utf-8", errors="replace"))
            items = data if isinstance(data, list) else [data]
            for entry in items:
                for v in entry.get("vulnerabilities") or []:
                    findings.append({
                        "id": str(v.get("id", "")),
                        "method": str(v.get("method", "")),
                        "url": str(v.get("url", "")),
                        "message": clean_text(v.get("msg", "")),
                    })
            return findings
        except Exception:
            pass
    nikto_txt = report_dir / "nikto-report.txt"
    if nikto_txt.exists():
        for line in nikto_txt.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("+ "):
                findings.append({"id": "-", "method": "-", "url": "-", "message": line[2:].strip()})
    return findings


def parse_wapiti(report_dir: Path) -> list[dict[str, str]]:
    wap_path = report_dir / "wapiti-report.json"
    findings: list[dict[str, str]] = []
    if not wap_path.exists():
        return findings
    try:
        data = json.loads(wap_path.read_text(encoding="utf-8", errors="replace"))
        vulns = data.get("vulnerabilities") or {}
        anom = data.get("anomalies") or {}
        sev_map = {1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}
        for bucket in (vulns, anom):
            for category, items in bucket.items():
                if not isinstance(items, list):
                    continue
                for v in items:
                    lvl = v.get("level", 1)
                    findings.append({
                        "category": category,
                        "severity": sev_map.get(lvl, "INFO") if isinstance(lvl, int) else str(lvl).upper(),
                        "method": str(v.get("method", "GET")),
                        "path": str(v.get("path", "")),
                        "parameter": str(v.get("parameter", "")),
                        "info": clean_text(v.get("info", "")),
                    })
    except Exception:
        pass
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"].lower(), 9), f["category"]))
    return findings


def parse_burp(report_dir: Path) -> list[dict[str, str]]:
    burp_path = report_dir / "burp-report.xml"
    findings: list[dict[str, str]] = []
    if not burp_path.exists():
        return findings
    try:
        root = ET.parse(burp_path).getroot()
        for iss in root.findall(".//issue"):
            findings.append({
                "severity": clean_text(iss.findtext("severity", "Information")).upper(),
                "confidence": clean_text(iss.findtext("confidence", "")),
                "name": clean_text(iss.findtext("name", "")),
                "host": clean_text(iss.findtext("host", "")),
                "path": clean_text(iss.findtext("path", "")),
                "remediation": clean_text(iss.findtext("remediationBackground", "") or iss.findtext("issueDetail", "")),
            })
    except Exception:
        pass
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"].lower(), 9), f["name"]))
    return findings


def parse_offat(report_dir: Path) -> list[dict[str, Any]]:
    offat_json = report_dir / "offat-report.json"
    if not offat_json.exists():
        return []
    try:
        data = json.loads(offat_json.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, dict):
            return data.get("results") or data.get("data") or []
        if isinstance(data, list):
            return data
    except Exception:
        pass
    return []


def parse_web_audit(report_dir: Path) -> dict[str, Any]:
    p = report_dir / "web-audit.json"
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            pass
    return {
        "server_audit": {"headers": {}, "allowed_methods": [], "findings": [], "software_hints": []},
        "wordpress": {"detected": False, "core_version": "", "plugins": [], "themes": [], "users_exposed": [], "issues": []},
        "javascript": {"js_files_scanned": [], "secrets": [], "api_endpoints": []},
        "api_endpoints": [],
        "screenshots": [],
    }


def collect_scan_data(report_dir: Path, target_host: str = "") -> dict[str, Any]:
    meta_path = report_dir / "scan-meta.json"
    meta: dict[str, Any] = {}
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            meta = {}

    if not target_host:
        target_host = meta.get("target_host", "")
        if not target_host and "_" in report_dir.name:
            target_host = report_dir.name.split("_", 1)[1]

    nmap_data = parse_nmap(report_dir)
    ffuf_data = parse_ffuf(report_dir, target_host)
    nuclei_data = parse_nuclei(report_dir, target_host)
    zap_data = parse_zap(report_dir, target_host)
    nikto_data = parse_nikto(report_dir)
    wapiti_data = parse_wapiti(report_dir)
    burp_data = parse_burp(report_dir)
    offat_data = parse_offat(report_dir)
    web_audit = parse_web_audit(report_dir)

    # Consolidate Software & Versions Inventory
    software_inventory: list[dict[str, str]] = []
    seen_sw: set[tuple[str, str]] = set()
    for p in nmap_data["ports"]:
        if p["version"] and p["version"] != "-":
            k = (f"Nmap ({p['port']})", f"{p['service']} — {p['version']}")
            if k not in seen_sw:
                seen_sw.add(k)
                software_inventory.append({"source": k[0], "software": k[1]})
    for hint in web_audit.get("server_audit", {}).get("software_hints", []):
        k = (hint["source"], hint["software"])
        if k not in seen_sw:
            seen_sw.add(k)
            software_inventory.append({"source": k[0], "software": k[1]})
    wp = web_audit.get("wordpress", {})
    if wp.get("detected"):
        software_inventory.append({"source": "WordPress Core", "software": wp.get("core_version", "Detected")})
        for pl in wp.get("plugins", []):
            software_inventory.append({"source": "WordPress Plugin", "software": f"{pl['name']} (v{pl['version']})"})
    for nf in nuclei_data:
        if "tech" in nf.get("tags", "").lower() or nf["severity"] == "INFO":
            detail = nf["name"] + (f" [{nf['extracted']}]" if nf["extracted"] else "")
            k = ("Nuclei Tech", detail)
            if k not in seen_sw:
                seen_sw.add(k)
                software_inventory.append({"source": "Nuclei Tech", "software": detail})

    return {
        "meta": meta,
        "target_host": target_host,
        "report_dir": str(report_dir),
        "nmap": nmap_data,
        "ffuf": ffuf_data,
        "nuclei": nuclei_data,
        "zap": zap_data,
        "nikto": nikto_data,
        "wapiti": wapiti_data,
        "burp": burp_data,
        "offat": offat_data,
        "web_audit": web_audit,
        "software_inventory": software_inventory,
    }


# ---------------- Word (.docx) Styling Helpers ----------------

def _set_cell_bg(cell, hex_color: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def _set_table_borders(table) -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        '<w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        '<w:left w:val="none"/><w:right w:val="none"/><w:insideV w:val="none"/>'
        "</w:tblBorders>"
    )
    tblPr.append(borders)


def _new_doc(title: str, subtitle: str) -> Document:
    doc = Document()
    for section in doc.sections:
        section.top_margin = Inches(0.65)
        section.bottom_margin = Inches(0.65)
        section.left_margin = Inches(0.65)
        section.right_margin = Inches(0.65)

    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10)
    normal.font.color.rgb = RGBColor(0x1E, 0x29, 0x3B)

    h = doc.add_heading(title, level=0)
    h.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p = doc.add_paragraph(subtitle)
    p.runs[0].font.size = Pt(10)
    p.runs[0].font.color.rgb = RGBColor(0x47, 0x55, 0x69)
    return doc


def _add_styled_table(doc: Document, headers: list[str], rows: list[list[str]], col_widths: list[float] | None = None) -> None:
    if not rows:
        doc.add_paragraph("No findings recorded in this section.")
        return

    table = doc.add_table(rows=1, cols=len(headers))
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(table)

    hdr_cells = table.rows[0].cells
    for i, h_text in enumerate(headers):
        hdr_cells[i].text = ""
        run = hdr_cells[i].paragraphs[0].add_run(h_text)
        run.bold = True
        run.font.size = Pt(9.5)
        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        _set_cell_bg(hdr_cells[i], "1E293B")

    for r_idx, row_vals in enumerate(rows):
        cells = table.add_row().cells
        bg = "F8FAFC" if r_idx % 2 == 1 else "FFFFFF"
        for i, val in enumerate(row_vals):
            cells[i].text = ""
            run = cells[i].paragraphs[0].add_run(str(val))
            run.font.size = Pt(9)
            _set_cell_bg(cells[i], bg)

    if col_widths:
        for row in table.rows:
            for i, w in enumerate(col_widths):
                row.cells[i].width = Inches(w)

    doc.add_paragraph("")


def _embed_screenshots(doc: Document, report_dir: Path, items: list[dict[str, str]]) -> None:
    if not items:
        return
    doc.add_heading("Visual Evidence Screenshots", level=1)
    for sc in items:
        img_path = report_dir / sc["file"]
        if img_path.exists():
            p = doc.add_paragraph(sc["title"])
            p.runs[0].bold = True
            doc.add_picture(str(img_path), width=Inches(6.8))
            doc.add_paragraph("")


def generate_all_docx(report_dir: Path, target_host: str = "") -> list[str]:
    data = collect_scan_data(report_dir, target_host)
    host = data["target_host"] or "Target"
    meta = data["meta"]
    scan_time = meta.get("timestamp", report_dir.name)
    web_url = meta.get("base_url", "-")
    auth_status = meta.get("auth_status", "Unauthenticated (Blackbox)")
    wa = data["web_audit"]
    screenshots = wa.get("screenshots") or []
    generated: list[str] = []

    # 1. Nmap Ports, HTTP Methods, Server Versions & SSL/TLS Report (+ Live Screenshots)
    nmap_doc = _new_doc(
        f"Nmap Ports, Versions, HTTP Methods & SSL/TLS — {host}",
        f"Target: {host}  |  Scan ID: {scan_time}",
    )
    nmap_doc.add_heading("1. Open Ports, Services & Product Versions (Nmap -sV)", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port / Protocol", "Service", "Product & Version"],
        [[p["port"], p["service"], p["version"]] for p in data["nmap"]["ports"]],
        [1.4, 1.6, 4.0],
    )

    nmap_doc.add_heading("2. Server & Software Version Banners", level=1)
    srv_ver_rows = [[f"Nmap {h['script']} (Port {h['port']})", h["value"]] for h in data["nmap"].get("server_headers", [])]
    for hint in wa.get("server_audit", {}).get("software_hints", []):
        srv_ver_rows.append([hint["source"], hint["software"]])
    _add_styled_table(nmap_doc, ["Detection Source", "Server / Software Version"], srv_ver_rows, [2.4, 4.6])

    nmap_doc.add_heading("3. HTTP Methods Scan (Nmap + HTTP Method Probes)", level=1)
    method_rows = [[f"Nmap Port {m['port']}", m["output"]] for m in data["nmap"].get("http_methods", [])]
    if wa.get("server_audit", {}).get("allowed_methods"):
        method_rows.append(["HTTP OPTIONS Allow Header", ", ".join(wa["server_audit"]["allowed_methods"])])
    for mp in wa.get("server_audit", {}).get("method_probes", []):
        method_rows.append([f"HTTP {mp['method']} Probe", f"HTTP Status {mp['status']}"])
    _add_styled_table(nmap_doc, ["Source / Probe", "Supported / Observed Result"], method_rows, [2.2, 4.8])

    weak_ciphers = [c for c in data["nmap"]["ciphers"] if c.get("is_weak")]
    good_ciphers = [c for c in data["nmap"]["ciphers"] if not c.get("is_weak")]

    nmap_doc.add_heading(f"4. Weak / Deprecated SSL/TLS Ciphers ({len(weak_ciphers)})", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port", "Protocol", "Cipher Suite", "Key Exchange", "Grade", "Reason"],
        [[c["port"], c["protocol"], c["cipher"], c["kex"], c["strength"], c.get("reason", "Weak")] for c in weak_ciphers],
        [0.6, 0.9, 2.4, 1.1, 0.6, 1.4],
    )

    nmap_doc.add_heading(f"5. Good / Strong SSL/TLS Ciphers ({len(good_ciphers)})", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port", "Protocol", "Cipher Suite", "Key Exchange", "Grade", "Status"],
        [[c["port"], c["protocol"], c["cipher"], c["kex"], c["strength"], c.get("reason", "Strong")] for c in good_ciphers],
        [0.6, 0.9, 2.4, 1.1, 0.6, 1.4],
    )

    if data["nmap"].get("tls_warnings"):
        nmap_doc.add_heading("6. Nmap SSL/TLS Warnings", level=1)
        _add_styled_table(
            nmap_doc,
            ["Port", "Protocol", "Warning"],
            [[w["port"], w["protocol"], w["warning"]] for w in data["nmap"]["tls_warnings"]],
            [0.8, 1.2, 5.0],
        )

    nmap_doc.add_heading("7. SSL/TLS Certificate Details", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port", "Subject CN", "Issuer", "Key", "Valid From → Until"],
        [[c["port"], c["subject_cn"], c["issuer"], c.get("pubkey", "-"), f"{c['not_before']} → {c['not_after']}"] for c in data["nmap"]["certs"]],
        [0.5, 1.7, 1.6, 1.0, 2.2],
    )

    nmap_shots = [s for s in screenshots if "01_nmap" in s["file"] or "02_nmap" in s["file"] or "02b_nmap" in s["file"]]
    _embed_screenshots(nmap_doc, report_dir, nmap_shots)

    if data["nmap"].get("raw_text"):
        nmap_doc.add_heading("8. Raw Nmap Scan Output", level=1)
        p_raw = nmap_doc.add_paragraph()
        r_raw = p_raw.add_run(data["nmap"]["raw_text"][:12000])
        r_raw.font.name = "Consolas"
        r_raw.font.size = Pt(8.5)

    nmap_out = report_dir / "01_Nmap_Port_Service_SSL_Report.docx"
    nmap_doc.save(nmap_out)
    generated.append(nmap_out.name)

    # 2. Directory Discovery & Admin Forced-Browsing Report (Response-Wise + Screenshots)
    dir_doc = _new_doc(
        f"Directory Discovery & Admin Paths (Response-Wise) — {host}",
        f"Target URL: {web_url}  |  Unique Paths: {len(data['ffuf']['items'])}  |  Soft-404 Noise Filtered: {data['ffuf']['noise_filtered']}",
    )
    if data["ffuf"].get("admin_hits"):
        dir_doc.add_heading("Admin, Auth & Sensitive Path Highlights", level=1)
        _add_styled_table(
            dir_doc,
            ["Status", "Path", "Size", "URL"],
            [[str(i["status"]), i["path"], f"{i['length']} B", i["redirect"] or i["url"]] for i in data["ffuf"]["admin_hits"]],
            [0.7, 2.0, 0.8, 3.5],
        )

    grouped = data["ffuf"]["grouped"]
    if grouped:
        summary_rows = [[f"HTTP {code}", str(len(items))] for code, items in sorted(grouped.items(), key=lambda kv: int(kv[0]))]
        dir_doc.add_heading("HTTP Status Code Summary", level=1)
        _add_styled_table(dir_doc, ["HTTP Status Code", "Discovered Paths"], summary_rows, [3.0, 4.0])
        for code, items in sorted(grouped.items(), key=lambda kv: int(kv[0])):
            dir_doc.add_heading(f"HTTP {code} Responses ({len(items)})", level=1)
            _add_styled_table(
                dir_doc,
                ["Path", "Status", "Size (bytes)", "Words", "Redirect / Full URL"],
                [[i["path"], str(i["status"]), str(i["length"]), str(i["words"]), i["redirect"] or i["url"]] for i in items],
                [1.8, 0.7, 0.9, 0.7, 2.9],
            )
    else:
        dir_doc.add_paragraph("No unique directory/path discoveries recorded.")

    web_shots = [s for s in screenshots if "03_web" in s["file"] or "04_dir" in s["file"]]
    _embed_screenshots(dir_doc, report_dir, web_shots)
    dir_out = report_dir / "02_Directory_Discovery_Report.docx"
    dir_doc.save(dir_out)
    generated.append(dir_out.name)

    # 3. Nuclei Report
    nuc_doc = _new_doc(
        f"Nuclei Vulnerability, Tech & SSL Report — {host}",
        f"Strictly scoped to: {host}  |  Findings: {len(data['nuclei'])}",
    )
    for cat_title, cat_key in [("1. SSL/TLS Findings", "SSL/TLS"), ("2. Web, CVE & Tech Findings", "Web/CVE"), ("3. WordPress & API Findings", "OTHER")]:
        if cat_key == "OTHER":
            sub = [f for f in data["nuclei"] if f["category"] in ("WordPress", "OpenAPI")]
        else:
            sub = [f for f in data["nuclei"] if f["category"] == cat_key]
        nuc_doc.add_heading(f"{cat_title} ({len(sub)})", level=1)
        _add_styled_table(
            nuc_doc,
            ["Severity", "Finding", "Template ID", "Matched URL", "Details / Remediation"],
            [[f["severity"], f["name"], f["template_id"], f["matched_at"], (f["extracted"] or f["description"] or f["remediation"])[:200]] for f in sub],
            [0.8, 1.8, 1.3, 1.7, 1.4],
        )
    nuc_out = report_dir / "03_Nuclei_Report.docx"
    nuc_doc.save(nuc_out)
    generated.append(nuc_out.name)

    # 4. OWASP ZAP Report (True-Positive Confidence separated)
    zap_doc = _new_doc(
        f"OWASP ZAP Web & API Scan Report — {host}",
        f"Target URL: {web_url}  |  Auth: {auth_status}  |  Unique Alerts: {len(data['zap'])}",
    )
    tp_alerts = [a for a in data["zap"] if a["true_positive_tier"] == "High-Confidence"]
    other_alerts = [a for a in data["zap"] if a["true_positive_tier"] != "High-Confidence"]
    zap_doc.add_heading(f"1. High/Medium-Confidence Findings ({len(tp_alerts)})", level=1)
    _add_styled_table(
        zap_doc,
        ["Risk", "Confidence", "Alert", "Count", "Sample URL(s)", "Solution"],
        [[a["risk"], a["confidence"], a["name"], str(a["count"]), ", ".join(a["urls"][:2]), a["solution"][:220]] for a in tp_alerts],
        [0.7, 0.8, 1.5, 0.5, 1.8, 1.7],
    )
    zap_doc.add_heading(f"2. Low / Informational / Review Alerts ({len(other_alerts)})", level=1)
    _add_styled_table(
        zap_doc,
        ["Risk", "Confidence", "Alert", "Count", "Sample URL(s)", "Solution"],
        [[a["risk"], a["confidence"], a["name"], str(a["count"]), ", ".join(a["urls"][:2]), a["solution"][:220]] for a in other_alerts],
        [0.7, 0.8, 1.5, 0.5, 1.8, 1.7],
    )
    zap_out = report_dir / "04_OWASP_ZAP_Report.docx"
    zap_doc.save(zap_out)
    generated.append(zap_out.name)

    # 5. API Endpoints & JS Secrets Report
    api_js_doc = _new_doc(
        f"API Endpoints & JavaScript Secrets Report — {host}",
        f"Discovered API Endpoints: {len(wa.get('api_endpoints', []))}  |  JS Files Scanned: {len(wa.get('javascript', {}).get('js_files_scanned', []))}  |  Potential JS Exposures: {len(wa.get('javascript', {}).get('secrets', []))}",
    )
    api_js_doc.add_heading("1. Potential Secrets, API Keys & DB Strings in JS Files (Masked)", level=1)
    _add_styled_table(
        api_js_doc,
        ["Finding Type", "JS File URL", "Masked Value", "Code Context"],
        [[s["type"], s["js_url"], s["masked_value"], s["context"]] for s in wa.get("javascript", {}).get("secrets", [])],
        [1.4, 2.2, 1.2, 2.2],
    )
    api_js_doc.add_heading("2. Discovered API & Auth Endpoints", level=1)
    _add_styled_table(
        api_js_doc,
        ["#", "Endpoint URL"],
        [[str(idx), ep] for idx, ep in enumerate(wa.get("api_endpoints", []), start=1)],
        [0.6, 6.4],
    )
    api_out = report_dir / "05_API_and_JS_Secrets_Report.docx"
    api_js_doc.save(api_out)
    generated.append(api_out.name)

    # 6. WordPress Dedicated Report (if detected)
    wp = wa.get("wordpress", {})
    if wp.get("detected"):
        wp_doc = _new_doc(
            f"WordPress & Plugins Security Report — {host}",
            f"Core Version: {wp.get('core_version', 'Detected')}  |  Plugins: {len(wp.get('plugins', []))}  |  Themes: {len(wp.get('themes', []))}",
        )
        wp_doc.add_heading("1. Detected WordPress Plugins", level=1)
        _add_styled_table(wp_doc, ["Plugin Slug", "Detected Version"], [[p["name"], p["version"]] for p in wp.get("plugins", [])], [3.5, 3.5])
        wp_doc.add_heading("2. Detected WordPress Themes", level=1)
        _add_styled_table(wp_doc, ["Theme Slug", "Detected Version"], [[t["name"], t["version"]] for t in wp.get("themes", [])], [3.5, 3.5])
        wp_doc.add_heading("3. WordPress Security & Exposure Checks", level=1)
        wp_issues = [[i["severity"], i["check"], i["detail"]] for i in wp.get("issues", [])]
        for f in data["nuclei"]:
            if f["category"] == "WordPress":
                wp_issues.append([f["severity"], f["name"], f["matched_at"]])
        _add_styled_table(wp_doc, ["Severity", "Check / Finding", "Detail"], wp_issues, [1.0, 2.5, 3.5])
        wp_out = report_dir / "06_WordPress_Report.docx"
        wp_doc.save(wp_out)
        generated.append(wp_out.name)

    # 7. Web Server / Header Audit & Nikto Report
    srv_findings = [[f["severity"], f["check"], f["detail"]] for f in wa.get("server_audit", {}).get("findings", [])]
    for n in data["nikto"]:
        srv_findings.append(["NIKTO", n["method"] + " " + n["url"], n["message"]])
    srv_doc = _new_doc(
        f"Web Server Headers & Nikto Audit — {host}",
        f"Target URL: {web_url}  |  Findings: {len(srv_findings)}",
    )
    _add_styled_table(srv_doc, ["Severity / Source", "Check / Path", "Detail"], srv_findings, [1.2, 2.2, 3.6])
    srv_out = report_dir / "07_Nikto_WebServer_Report.docx"
    srv_doc.save(srv_out)
    generated.append(srv_out.name)

    # 8. Wapiti Report (if Wapiti ran)
    if data["wapiti"]:
        wap_doc = _new_doc(
            f"Wapiti Web Application Vulnerability Report — {host}",
            f"Target URL: {web_url}  |  Findings: {len(data['wapiti'])}",
        )
        _add_styled_table(
            wap_doc,
            ["Severity", "Category", "Method", "Path", "Parameter", "Detail"],
            [[w["severity"], w["category"], w["method"], w["path"], w["parameter"], w["info"][:220]] for w in data["wapiti"]],
            [0.8, 1.3, 0.6, 1.5, 0.9, 1.9],
        )
        wap_out = report_dir / "09_Wapiti_Report.docx"
        wap_doc.save(wap_out)
        generated.append(wap_out.name)

    # 9. Burp Suite Imported Report (if burp-report.xml supplied)
    if data["burp"]:
        burp_doc = _new_doc(
            f"Burp Suite Findings Report — {host}",
            f"Imported Issues: {len(data['burp'])}",
        )
        _add_styled_table(
            burp_doc,
            ["Severity", "Confidence", "Issue Name", "Path", "Detail / Remediation"],
            [[b["severity"], b["confidence"], b["name"], b["path"], b["remediation"][:220]] for b in data["burp"]],
            [0.8, 0.9, 1.7, 1.6, 2.0],
        )
        burp_out = report_dir / "10_Burp_Suite_Report.docx"
        burp_doc.save(burp_out)
        generated.append(burp_out.name)

    # 10. OFFAT API Report
    if data["offat"]:
        off_doc = _new_doc(
            f"OWASP OFFAT API Security Report — {host}",
            f"Target URL: {web_url}  |  Test Cases: {len(data['offat'])}",
        )
        off_rows = [
            [
                str(item.get("test_name", item.get("test", "-"))),
                str(item.get("method", "-")),
                str(item.get("endpoint", item.get("url", "-"))),
                str(item.get("response_status_code", item.get("status_code", "-"))),
                str(item.get("result", item.get("success", "-"))),
            ]
            for item in data["offat"][:200] if isinstance(item, dict)
        ]
        _add_styled_table(off_doc, ["Test", "Method", "Endpoint", "Status", "Result"], off_rows, [1.8, 0.7, 2.4, 0.8, 1.3])
        off_out = report_dir / "08_OFFAT_API_Report.docx"
        off_doc.save(off_out)
        generated.append(off_out.name)

    # 0. Combined Executive Summary (+ Software & Versions + Embedded Screenshots)
    exec_doc = _new_doc(
        f"RK-webscans Executive Security Summary — {host}",
        f"Target: {host}  |  Web URL: {web_url}  |  Auth: {auth_status}  |  Scan Time: {scan_time}",
    )
    exec_doc.add_heading("1. Tool-by-Tool Coverage Summary", level=1)
    overview_rows = [
        ["Nmap (Ports, Versions & SSL)", f"{len(data['nmap']['ports'])} open ports, {len(data['nmap']['ciphers'])} TLS ciphers", "01_Nmap_Port_Service_SSL_Report.docx"],
        ["Directory & Admin Paths (ffuf)", f"{len(data['ffuf']['items'])} unique paths ({len(data['ffuf'].get('admin_hits', []))} admin/auth hits)", "02_Directory_Discovery_Report.docx"],
        ["Nuclei (SSL + Target Web/CVEs)", f"{len(data['nuclei'])} findings scoped to {host}", "03_Nuclei_Report.docx"],
        ["OWASP ZAP", f"{len(tp_alerts)} High/Med-confidence, {len(other_alerts)} Low/Info alerts", "04_OWASP_ZAP_Report.docx"],
        ["API Endpoints & JS Secrets", f"{len(wa.get('api_endpoints', []))} APIs, {len(wa.get('javascript', {}).get('secrets', []))} JS secret hits", "05_API_and_JS_Secrets_Report.docx"],
        ["Web Server / Header & Nikto", f"{len(srv_findings)} header/server checks", "07_Nikto_WebServer_Report.docx"],
    ]
    if wp.get("detected"):
        overview_rows.append(["WordPress & Plugins", f"Core: {wp.get('core_version')}, {len(wp.get('plugins', []))} plugins", "06_WordPress_Report.docx"])
    if data["wapiti"]:
        overview_rows.append(["Wapiti Web Scanner", f"{len(data['wapiti'])} finding(s)", "09_Wapiti_Report.docx"])
    if data["burp"]:
        overview_rows.append(["Burp Suite (Imported XML)", f"{len(data['burp'])} issue(s)", "10_Burp_Suite_Report.docx"])
    if data["offat"]:
        overview_rows.append(["OWASP OFFAT (API)", f"{len(data['offat'])} API test results", "08_OFFAT_API_Report.docx"])
    _add_styled_table(exec_doc, ["Scanner / Module", "Result Summary", "Word Report File"], overview_rows, [2.1, 2.5, 2.4])

    exec_doc.add_heading("2. Detected Software & Versions Inventory", level=1)
    _add_styled_table(
        exec_doc,
        ["Detection Source", "Software / Version"],
        [[s["source"], s["software"]] for s in data["software_inventory"][:60]],
        [2.3, 4.7],
    )

    exec_doc.add_heading("3. True-Positive Priority Highlights", level=1)
    highlights: list[list[str]] = []
    for f in data["nuclei"]:
        if f["severity"] in {"CRITICAL", "HIGH", "MEDIUM"}:
            highlights.append(["Nuclei", f["severity"], f["name"], f["matched_at"]])
    for a in tp_alerts:
        highlights.append(["OWASP ZAP", f"{a['risk'].upper()} ({a['confidence']})", a["name"], ", ".join(a["urls"][:1])])
    for w in data["wapiti"]:
        if w["severity"] in {"CRITICAL", "HIGH", "MEDIUM"}:
            highlights.append(["Wapiti", w["severity"], w["category"], w["path"]])
    for b in data["burp"]:
        if b["severity"] in {"HIGH", "MEDIUM", "CRITICAL"}:
            highlights.append(["Burp Suite", b["severity"], b["name"], b["path"]])
    for s in wa.get("javascript", {}).get("secrets", []):
        highlights.append(["JS Analyzer", "HIGH", s["type"], f"{s['js_url']} ({s['masked_value']})"])
    _add_styled_table(exec_doc, ["Tool", "Severity / Confidence", "Finding", "Target / URL"], highlights, [1.0, 1.3, 2.3, 2.4])

    exec_out = report_dir / "00_Executive_Summary.docx"
    exec_doc.save(exec_out)
    generated.insert(0, exec_out.name)

    (report_dir / "parsed-summary.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    return generated


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python report_builder.py <report_dir> [target_host]")
        sys.exit(1)
    rdir = Path(sys.argv[1])
    thost = sys.argv[2] if len(sys.argv) > 2 else ""
    files = generate_all_docx(rdir, thost)
    print("Generated Word reports:", ", ".join(files))
