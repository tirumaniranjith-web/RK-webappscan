"""
Local Web UI Server for RK-webscans.
Serves the dashboard UI, launches/stops Blackbox or Greybox authenticated scans
via run-scan.ps1, streams live logs, serves screenshot evidence, and downloads Word (.docx) reports.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
UI_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(BASE_DIR))
import report_builder  # noqa: E402

app = FastAPI(title="RK-webscans Dashboard")

_scan_lock = threading.Lock()
_active_scan: dict[str, Any] = {
    "running": False,
    "scan_id": "",
    "target": "",
    "pid": None,
    "started_at": "",
    "exit_code": None,
    "log_lines": [],
    "proc": None,
}


class ScanRequest(BaseModel):
    target: str
    tools: list[str] = ["nmap", "ffuf", "katana", "webaudit", "nuclei", "zap", "wapiti", "nikto", "offat"]
    passive_only: bool = True
    full_ports: bool = False
    open_api_file: str = ""
    burp_proxy: str = ""
    burp_report_file: str = ""
    auth_mode: str = "none"  # none | header | cookie | form
    auth_header: str = ""
    login_url: str = ""
    username: str = ""
    password: str = ""


def _safe_scan_dir(scan_id: str) -> Path:
    if not re.match(r"^[a-zA-Z0-9._-]+$", scan_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")
    p = (REPORTS_DIR / scan_id).resolve()
    if p.parent != REPORTS_DIR.resolve() or not p.exists():
        raise HTTPException(status_code=404, detail="Scan folder not found")
    return p


def _reader_thread(proc: subprocess.Popen[str], scan_id: str) -> None:
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            clean = line.rstrip("\r\n")
            with _scan_lock:
                _active_scan["log_lines"].append(clean)
                if len(_active_scan["log_lines"]) > 700:
                    _active_scan["log_lines"] = _active_scan["log_lines"][-700:]
    finally:
        code = proc.wait()
        with _scan_lock:
            _active_scan["running"] = False
            _active_scan["exit_code"] = code
            _active_scan["proc"] = None


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    return HTMLResponse((UI_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/status")
def get_status() -> dict[str, Any]:
    with _scan_lock:
        return {
            "running": _active_scan["running"],
            "scan_id": _active_scan["scan_id"],
            "target": _active_scan["target"],
            "started_at": _active_scan["started_at"],
            "exit_code": _active_scan["exit_code"],
            "log_lines": _active_scan["log_lines"][-350:],
        }


@app.post("/api/scans/start")
def start_scan(req: ScanRequest) -> dict[str, Any]:
    target = req.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target domain, IP, or URL is required.")

    with _scan_lock:
        if _active_scan["running"]:
            raise HTTPException(status_code=409, detail="A scan is already running. Stop it first or wait.")

        host_part = target.split("://")[-1].split("/")[0].split(":")[0]
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", host_part) or "target"
        scan_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_{safe_name}"
        out_dir = REPORTS_DIR / scan_id
        out_dir.mkdir(parents=True, exist_ok=True)

        tools_str = ",".join(t.strip().lower() for t in req.tools if t.strip())
        if not tools_str:
            raise HTTPException(status_code=400, detail="Select at least one scanner tool.")

        auth_mode = req.auth_mode if req.auth_mode in {"none", "header", "cookie", "form"} else "none"
        cmd = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy", "Bypass",
            "-File", str(BASE_DIR / "run-scan.ps1"),
            "-Target", target,
            "-Tools", tools_str,
            "-AuthMode", auth_mode,
            "-OutputDir", str(out_dir),
        ]
        if req.passive_only:
            cmd.append("-PassiveOnly")
        if req.full_ports:
            cmd.append("-FullPorts")
        if req.open_api_file.strip():
            cmd.extend(["-OpenApiFile", req.open_api_file.strip()])
        if req.burp_proxy.strip():
            cmd.extend(["-BurpProxy", req.burp_proxy.strip()])
        if req.burp_report_file.strip():
            cmd.extend(["-BurpReportFile", req.burp_report_file.strip()])
        if req.auth_header.strip():
            cmd.extend(["-AuthHeader", req.auth_header.strip()])
        if auth_mode == "form":
            if req.login_url.strip():
                cmd.extend(["-LoginUrl", req.login_url.strip()])
            if req.username.strip():
                cmd.extend(["-Username", req.username.strip()])
            if req.password:
                cmd.extend(["-Password", req.password])

        proc = subprocess.Popen(
            cmd,
            cwd=str(BASE_DIR),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

        _active_scan.update({
            "running": True,
            "scan_id": scan_id,
            "target": target,
            "pid": proc.pid,
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "exit_code": None,
            "log_lines": [f"Started RK-webscans ({auth_mode}) {scan_id} for target: {target}"],
            "proc": proc,
        })
        t = threading.Thread(target=_reader_thread, args=(proc, scan_id), daemon=True)
        t.start()

        return {"scan_id": scan_id, "status": "started"}


@app.post("/api/scans/stop")
def stop_scan() -> dict[str, Any]:
    with _scan_lock:
        proc = _active_scan.get("proc")
        if not _active_scan["running"] or proc is None:
            return {"status": "not_running"}
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, check=False)
            _active_scan["log_lines"].append("--- Scan stopped by user ---")
        finally:
            _active_scan["running"] = False
            _active_scan["proc"] = None
        return {"status": "stopped"}


@app.get("/api/scans")
def list_scans() -> list[dict[str, Any]]:
    scans: list[dict[str, Any]] = []
    for entry in sorted(REPORTS_DIR.iterdir(), key=lambda p: p.name, reverse=True):
        if not entry.is_dir():
            continue
        meta_file = entry / "scan-meta.json"
        meta: dict[str, Any] = {}
        if meta_file.exists():
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                pass
        docx_files = sorted(f.name for f in entry.glob("*.docx"))
        scans.append({
            "scan_id": entry.name,
            "target_host": meta.get("target_host") or (entry.name.split("_", 1)[1] if "_" in entry.name else entry.name),
            "target_input": meta.get("target_input") or meta.get("base_url") or meta.get("target_host") or "",
            "base_url": meta.get("base_url") or "",
            "timestamp": meta.get("timestamp") or entry.name.split("_")[0],
            "auth_mode": meta.get("auth_mode", "none"),
            "docx_count": len(docx_files),
        })
    return scans


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str) -> dict[str, str]:
    scan_dir = _safe_scan_dir(scan_id)
    with _scan_lock:
        if _active_scan["running"] and _active_scan["scan_id"] == scan_id:
            raise HTTPException(status_code=409, detail="Cannot delete a scan while it is running. Stop it first.")
    shutil.rmtree(scan_dir)
    return {"status": "deleted", "scan_id": scan_id}


@app.get("/api/scans/{scan_id}")
def get_scan_details(scan_id: str) -> dict[str, Any]:
    scan_dir = _safe_scan_dir(scan_id)
    summary_file = scan_dir / "parsed-summary.json"
    if summary_file.exists():
        try:
            data = json.loads(summary_file.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            data = report_builder.collect_scan_data(scan_dir)
    else:
        data = report_builder.collect_scan_data(scan_dir)

    data["docx_files"] = sorted(f.name for f in scan_dir.glob("*.docx"))
    return data


@app.post("/api/scans/{scan_id}/rebuild-docx")
def rebuild_docx(scan_id: str) -> dict[str, Any]:
    scan_dir = _safe_scan_dir(scan_id)
    files = report_builder.generate_all_docx(scan_dir)
    return {"generated": files}


@app.get("/api/scans/{scan_id}/download/{filename}")
def download_file(scan_id: str, filename: str) -> FileResponse:
    scan_dir = _safe_scan_dir(scan_id)
    if not re.match(r"^[a-zA-Z0-9._-]+$", filename):
        raise HTTPException(status_code=400, detail="Invalid filename")
    fpath = (scan_dir / filename).resolve()
    if fpath.parent != scan_dir.resolve() or not fpath.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(path=fpath, filename=filename)


@app.get("/api/scans/{scan_id}/screenshots/{filename}")
def get_screenshot(scan_id: str, filename: str) -> FileResponse:
    scan_dir = _safe_scan_dir(scan_id)
    if not re.match(r"^[a-zA-Z0-9._-]+\.png$", filename):
        raise HTTPException(status_code=400, detail="Invalid screenshot filename")
    fpath = (scan_dir / "screenshots" / filename).resolve()
    if not fpath.is_file():
        raise HTTPException(status_code=404, detail="Screenshot not found")
    return FileResponse(path=fpath, media_type="image/png")


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("SCANNER_UI_PORT", "8787"))
    uvicorn.run(app, host="127.0.0.1", port=port)
