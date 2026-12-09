"""
Unified Report Parser & Word (.docx) Generator for Ranjith.rk AutoScan.

Parses tool outputs inside a scan report directory, enforces strict target-domain
scoping, groups directory findings by HTTP response status code (filtering soft-404
noise), and generates clean per-tool .docx files plus an Executive Summary .docx.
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
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}
HTML_TAG_RE = re.compile(r"<[^>]+>")


def clean_text(val: Any) -> str:
    if val is None:
        return ""
    text = str(val)
    text = HTML_TAG_RE.sub(" ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def host_matches_target(url_or_host: str, target_host: str) -> bool:
    """Strictly verify a URL or host belongs to target_host (exact or subdomain)."""
    if not target_host:
        return True
    target_host = target_host.lower().strip()
    candidate = url_or_host.strip()
    if "://" in candidate:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
    else:
        host = candidate.split("/")[0].split(":")[0].lower()
    if not host:
        return False
    return host == target_host or host.endswith("." + target_host)


def parse_nmap(report_dir: Path) -> dict[str, Any]:
    xml_path = report_dir / "nmap-scan.xml"
    ports: list[dict[str, str]] = []
    ciphers: list[dict[str, str]] = []
    certs: list[dict[str, str]] = []

    if not xml_path.exists():
        return {"ports": ports, "ciphers": ciphers, "certs": certs}

    try:
        tree = ET.parse(xml_path)
        root = tree.getroot()
    except Exception:
        return {"ports": ports, "ciphers": ciphers, "certs": certs}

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
            if sid == "ssl-enum-ciphers":
                for proto_table in script_el.findall("table"):
                    tls_proto = proto_table.get("key", "")
                    if not (tls_proto.startswith("TLS") or tls_proto.startswith("SSL")):
                        continue
                    for sub_table in proto_table.findall("table"):
                        if sub_table.get("key") != "ciphers":
                            continue
                        for c_table in sub_table.findall("table"):
                            elems = {e.get("key"): (e.text or "") for e in c_table.findall("elem")}
                            ciphers.append({
                                "port": port_id,
                                "protocol": tls_proto,
                                "cipher": elems.get("name", ""),
                                "kex": elems.get("kex_info", ""),
                                "strength": elems.get("strength", ""),
                            })
            elif sid == "ssl-cert":
                subject_elems = {}
                issuer_elems = {}
                validity_elems = {}
                for tbl in script_el.findall("table"):
                    k = tbl.get("key", "")
                    vals = {e.get("key"): (e.text or "") for e in tbl.findall("elem")}
                    if k == "subject":
                        subject_elems = vals
                    elif k == "issuer":
                        issuer_elems = vals
                    elif k == "validity":
                        validity_elems = vals
                certs.append({
                    "port": port_id,
                    "subject_cn": subject_elems.get("commonName", "-"),
                    "issuer": issuer_elems.get("commonName", issuer_elems.get("organizationName", "-")),
                    "not_before": validity_elems.get("notBefore", "-"),
                    "not_after": validity_elems.get("notAfter", "-"),
                    "raw": clean_text(script_el.get("output", "")),
                })

    return {"ports": ports, "ciphers": ciphers, "certs": certs}


def parse_ffuf(report_dir: Path, target_host: str) -> dict[str, Any]:
    ffuf_path = report_dir / "ffuf-dirs.json"
    items: list[dict[str, Any]] = []
    if not ffuf_path.exists():
        return {"items": items, "grouped": {}, "noise_filtered": 0, "status_counts": {}}

    try:
        data = json.loads(ffuf_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {"items": items, "grouped": {}, "noise_filtered": 0, "status_counts": {}}

    raw_results = data.get("results") or []
    scoped_results: list[dict[str, Any]] = []
    for r in raw_results:
        url = r.get("url", "")
        if not host_matches_target(url, target_host):
            continue
        scoped_results.append({
            "url": url,
            "path": "/" + str(r.get("input", {}).get("FUZZ", "")).lstrip("/"),
            "status": int(r.get("status", 0)),
            "length": int(r.get("length", 0)),
            "words": int(r.get("words", 0)),
            "lines": int(r.get("lines", 0)),
            "redirect": r.get("redirectlocation", "") or "",
        })

    # Detect wildcard / soft-404 clusters (>15 paths sharing exact status + length + words)
    sig_counts = Counter((x["status"], x["length"], x["words"]) for x in scoped_results)
    noisy_sigs = {sig for sig, cnt in sig_counts.items() if cnt > 15}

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
    for item in items:
        grouped[str(item["status"])].append(item)

    status_counts = {k: len(v) for k, v in sorted(grouped.items(), key=lambda kv: int(kv[0]))}
    return {
        "items": items,
        "grouped": dict(grouped),
        "noise_filtered": noise_filtered,
        "status_counts": status_counts,
    }


def parse_nuclei(report_dir: Path, target_host: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for fname in ["nuclei-ssl.jsonl", "nuclei-web.jsonl", "nuclei-api.jsonl"]:
        fpath = report_dir / fname
        if not fpath.exists() or fpath.stat().st_size == 0:
            continue
        source_category = "SSL/TLS" if "ssl" in fname else ("OpenAPI" if "api" in fname else "Web/CVE")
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
            if isinstance(extracted, list):
                extracted_str = ", ".join(str(x) for x in extracted[:5])
            else:
                extracted_str = str(extracted)

            findings.append({
                "category": source_category,
                "severity": str(info.get("severity", "info")).upper(),
                "template_id": tpl_id,
                "name": clean_text(info.get("name", tpl_id)),
                "matched_at": matched,
                "matcher": str(obj.get("matcher-name", "")),
                "extracted": clean_text(extracted_str),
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
            alerts.append({
                "risk": risk_map.get(risk_code, "Informational"),
                "risk_code": int(risk_code) if risk_code.isdigit() else 0,
                "confidence": conf_map.get(conf_code, a.get("confidence", "")),
                "name": clean_text(a.get("alert") or a.get("name", "")),
                "count": int(a.get("count") or len(instances) or 0),
                "urls": urls,
                "description": clean_text(a.get("desc", "")),
                "solution": clean_text(a.get("solution", "")),
                "cweid": str(a.get("cweid", "")),
            })

    alerts.sort(key=lambda x: (-x["risk_code"], x["name"]))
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
    offat_data = parse_offat(report_dir)

    urls_file = report_dir / "all-urls.txt"
    crawled_urls: list[str] = []
    if urls_file.exists():
        for line in urls_file.read_text(encoding="utf-8", errors="replace").splitlines():
            u = line.strip()
            if u and host_matches_target(u, target_host):
                crawled_urls.append(u)

    return {
        "meta": meta,
        "target_host": target_host,
        "report_dir": str(report_dir),
        "nmap": nmap_data,
        "ffuf": ffuf_data,
        "nuclei": nuclei_data,
        "zap": zap_data,
        "nikto": nikto_data,
        "offat": offat_data,
        "crawled_urls_count": len(crawled_urls),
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
        section.top_margin = Inches(0.7)
        section.bottom_margin = Inches(0.7)
        section.left_margin = Inches(0.7)
        section.right_margin = Inches(0.7)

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


def generate_all_docx(report_dir: Path, target_host: str = "") -> list[str]:
    data = collect_scan_data(report_dir, target_host)
    host = data["target_host"] or "Target"
    meta = data["meta"]
    scan_time = meta.get("timestamp", report_dir.name)
    web_url = meta.get("base_url", "-")
    generated: list[str] = []

    # 1. Nmap Ports, Services & SSL/TLS Report
    nmap_doc = _new_doc(
        f"Nmap Network, Service & SSL/TLS Report — {host}",
        f"Target: {host}  |  Scan ID: {scan_time}",
    )
    nmap_doc.add_heading("1. Open Ports, Services & Product Versions", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port / Protocol", "Service", "Product & Version"],
        [[p["port"], p["service"], p["version"]] for p in data["nmap"]["ports"]],
        [1.4, 1.6, 4.0],
    )
    nmap_doc.add_heading("2. SSL/TLS Protocols & Cipher Suites", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port", "Protocol", "Cipher Suite", "Key Exchange", "Strength"],
        [[c["port"], c["protocol"], c["cipher"], c["kex"], c["strength"]] for c in data["nmap"]["ciphers"]],
        [0.7, 1.0, 2.9, 1.5, 0.9],
    )
    nmap_doc.add_heading("3. SSL/TLS Certificate Details", level=1)
    _add_styled_table(
        nmap_doc,
        ["Port", "Subject CN", "Issuer", "Valid From", "Valid Until"],
        [[c["port"], c["subject_cn"], c["issuer"], c["not_before"], c["not_after"]] for c in data["nmap"]["certs"]],
        [0.6, 2.0, 1.8, 1.3, 1.3],
    )
    nmap_out = report_dir / "01_Nmap_Port_Service_SSL_Report.docx"
    nmap_doc.save(nmap_out)
    generated.append(nmap_out.name)

    # 2. Directory Discovery Report (grouped by HTTP status code)
    dir_doc = _new_doc(
        f"Directory Discovery Report (Response-Wise) — {host}",
        f"Target URL: {web_url}  |  Unique Filtered Paths: {len(data['ffuf']['items'])}  |  Catch-all / Soft-404 Noise Filtered: {data['ffuf']['noise_filtered']}",
    )
    grouped = data["ffuf"]["grouped"]
    if grouped:
        summary_rows = [[f"HTTP {code}", str(len(items))] for code, items in sorted(grouped.items(), key=lambda kv: int(kv[0]))]
        dir_doc.add_heading("Response Status Summary", level=1)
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
        dir_doc.add_paragraph("No unique directory/path discoveries recorded (or all responses matched catch-all/404 noise).")
    dir_out = report_dir / "02_Directory_Discovery_Report.docx"
    dir_doc.save(dir_out)
    generated.append(dir_out.name)

    # 3. Nuclei Report (Strictly scoped to target domain)
    nuc_doc = _new_doc(
        f"Nuclei Vulnerability & SSL Report — {host}",
        f"Strictly scoped to: {host}  |  Total Verified Findings: {len(data['nuclei'])}",
    )
    ssl_findings = [f for f in data["nuclei"] if f["category"] == "SSL/TLS"]
    web_findings = [f for f in data["nuclei"] if f["category"] != "SSL/TLS"]

    nuc_doc.add_heading(f"1. SSL/TLS Findings ({len(ssl_findings)})", level=1)
    _add_styled_table(
        nuc_doc,
        ["Severity", "Finding", "Template ID", "Matched Target", "Extracted Details"],
        [[f["severity"], f["name"], f["template_id"], f["matched_at"], f["extracted"] or f["description"][:180]] for f in ssl_findings],
        [0.8, 1.8, 1.4, 1.6, 1.4],
    )

    nuc_doc.add_heading(f"2. Web, CVE & Exposure Findings ({len(web_findings)})", level=1)
    _add_styled_table(
        nuc_doc,
        ["Severity", "Finding", "Template ID", "Matched URL", "Details / Remediation"],
        [[f["severity"], f["name"], f["template_id"], f["matched_at"], (f["extracted"] or f["description"] or f["remediation"])[:200]] for f in web_findings],
        [0.8, 1.8, 1.3, 1.7, 1.4],
    )
    nuc_out = report_dir / "03_Nuclei_Report.docx"
    nuc_doc.save(nuc_out)
    generated.append(nuc_out.name)

    # 4. OWASP ZAP Report
    zap_doc = _new_doc(
        f"OWASP ZAP Web & API Scan Report — {host}",
        f"Target URL: {web_url}  |  Unique Alert Types: {len(data['zap'])}",
    )
    zap_doc.add_heading("Detected Alerts (Sorted by Risk)", level=1)
    _add_styled_table(
        zap_doc,
        ["Risk", "Confidence", "Alert", "Count", "Sample URL(s)", "Solution Summary"],
        [
            [
                a["risk"],
                a["confidence"],
                a["name"],
                str(a["count"]),
                ", ".join(a["urls"][:2]),
                a["solution"][:220],
            ]
            for a in data["zap"]
        ],
        [0.7, 0.8, 1.5, 0.5, 1.8, 1.7],
    )
    zap_out = report_dir / "04_OWASP_ZAP_Report.docx"
    zap_doc.save(zap_out)
    generated.append(zap_out.name)

    # 5. Nikto Report (only if Nikto ran)
    if data["nikto"]:
        nik_doc = _new_doc(
            f"Nikto Web Server Scan Report — {host}",
            f"Target URL: {web_url}  |  Findings: {len(data['nikto'])}",
        )
        _add_styled_table(
            nik_doc,
            ["ID", "Method", "Path", "Finding"],
            [[n["id"], n["method"], n["url"], n["message"]] for n in data["nikto"]],
            [0.8, 0.7, 1.5, 4.0],
        )
        nik_out = report_dir / "05_Nikto_Report.docx"
        nik_doc.save(nik_out)
        generated.append(nik_out.name)

    # 6. OFFAT API Report (only if OFFAT ran)
    if data["offat"]:
        off_doc = _new_doc(
            f"OWASP OFFAT API Security Report — {host}",
            f"Target URL: {web_url}  |  Test Cases Recorded: {len(data['offat'])}",
        )
        off_rows = []
        for item in data["offat"][:200]:
            if isinstance(item, dict):
                off_rows.append([
                    str(item.get("test_name", item.get("test", "-"))),
                    str(item.get("method", "-")),
                    str(item.get("endpoint", item.get("url", "-"))),
                    str(item.get("response_status_code", item.get("status_code", "-"))),
                    str(item.get("result", item.get("success", "-"))),
                ])
        _add_styled_table(off_doc, ["Test", "Method", "Endpoint", "Status", "Result"], off_rows, [1.8, 0.7, 2.4, 0.8, 1.3])
        off_out = report_dir / "06_OFFAT_API_Report.docx"
        off_doc.save(off_out)
        generated.append(off_out.name)

    # 7. Combined Executive Summary
    exec_doc = _new_doc(
        f"Combined Security Assessment Summary — {host}",
        f"Target: {host}  |  Web URL: {web_url}  |  Scan ID: {scan_time}",
    )
    exec_doc.add_heading("Tool-by-Tool Coverage & Findings Count", level=1)
    overview_rows = [
        ["Nmap (Ports & Services)", f"{len(data['nmap']['ports'])} open port(s) detected", "01_Nmap_Port_Service_SSL_Report.docx"],
        ["Nmap (SSL/TLS & Ciphers)", f"{len(data['nmap']['ciphers'])} cipher suite(s) enumerated", "01_Nmap_Port_Service_SSL_Report.docx"],
        ["Directory Discovery (ffuf)", f"{len(data['ffuf']['items'])} unique path(s) ({data['ffuf']['noise_filtered']} noise filtered)", "02_Directory_Discovery_Report.docx"],
        ["Nuclei (SSL + Target Web/CVEs)", f"{len(data['nuclei'])} finding(s) scoped to {host}", "03_Nuclei_Report.docx"],
        ["OWASP ZAP", f"{len(data['zap'])} alert type(s)", "04_OWASP_ZAP_Report.docx"],
    ]
    if data["nikto"]:
        overview_rows.append(["Nikto", f"{len(data['nikto'])} finding(s)", "05_Nikto_Report.docx"])
    if data["offat"]:
        overview_rows.append(["OWASP OFFAT (API)", f"{len(data['offat'])} test result(s)", "06_OFFAT_API_Report.docx"])

    _add_styled_table(exec_doc, ["Scanner / Module", "Result Summary", "Detailed Word Report"], overview_rows, [2.1, 2.5, 2.4])

    # Highlight High / Critical items across Nuclei + ZAP
    exec_doc.add_heading("High & Critical Highlights (Nuclei + OWASP ZAP)", level=1)
    highlights: list[list[str]] = []
    for f in data["nuclei"]:
        if f["severity"] in {"CRITICAL", "HIGH", "MEDIUM"}:
            highlights.append(["Nuclei", f["severity"], f["name"], f["matched_at"]])
    for a in data["zap"]:
        if a["risk"] in {"High", "Medium"}:
            highlights.append(["OWASP ZAP", a["risk"].upper(), a["name"], ", ".join(a["urls"][:1])])
    _add_styled_table(exec_doc, ["Tool", "Severity", "Finding", "Target / URL"], highlights, [1.0, 1.0, 2.5, 2.5])

    exec_out = report_dir / "00_Executive_Summary.docx"
    exec_doc.save(exec_out)
    generated.insert(0, exec_out.name)

    # Persist parsed JSON snapshot for instant UI loading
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
