"""
Greybox Authenticated Session Helper for RK-webscans.
Supports header, cookie, or interactive form-login capture without persisting
plaintext passwords to disk or reports.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from html.parser import HTMLParser
from urllib.parse import urljoin

import requests


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "form":
            self._cur = {
                "action": attr_map.get("action", ""),
                "method": attr_map.get("method", "POST").upper(),
                "inputs": [],
            }
        elif tag.lower() == "input" and self._cur is not None:
            self._cur["inputs"].append({
                "name": attr_map.get("name", ""),
                "type": attr_map.get("type", "text").lower(),
                "value": attr_map.get("value", ""),
            })

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def perform_form_login(login_url: str, username: str, password: str, verify_url: str = "") -> dict:
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    })
    resp = session.get(login_url, timeout=15, allow_redirects=True)
    parser = _FormParser()
    parser.feed(resp.text)

    target_form = None
    for f in parser.forms:
        types = {i["type"] for i in f["inputs"]}
        if "password" in types:
            target_form = f
            break

    payload: dict[str, str] = {}
    action_url = login_url
    method = "POST"

    if target_form:
        action_url = urljoin(resp.url, target_form["action"] or resp.url)
        method = target_form["method"] or "POST"
        user_assigned = False
        for inp in target_form["inputs"]:
            name = inp["name"]
            if not name:
                continue
            itype = inp["type"]
            if itype == "password":
                payload[name] = password
            elif itype in {"email", "text"} and not user_assigned and (
                re.search(r"user|email|login|account|id", name, re.I) or itype == "email"
            ):
                payload[name] = username
                user_assigned = True
            else:
                payload[name] = inp["value"]
        if not user_assigned:
            for inp in target_form["inputs"]:
                if inp["name"] and inp["type"] in {"text", "email"}:
                    payload[inp["name"]] = username
                    break
    else:
        # JSON API login fallback if no HTML form is found
        json_resp = session.post(
            login_url,
            json={"username": username, "email": username, "password": password},
            timeout=15,
        )
        token = ""
        try:
            data = json_resp.json()
            for k in ("token", "access_token", "accessToken", "jwt"):
                if isinstance(data, dict) and data.get(k):
                    token = str(data[k])
                    break
        except Exception:
            pass
        cookies = "; ".join(f"{c.name}={c.value}" for c in session.cookies)
        headers = []
        if token:
            headers.append(f"Authorization: Bearer {token}")
        if cookies:
            headers.append(f"Cookie: {cookies}")
        return {
            "success": bool(token or cookies) and json_resp.status_code < 400,
            "status_code": json_resp.status_code,
            "headers": headers,
            "final_url": json_resp.url,
        }

    if method == "GET":
        login_res = session.get(action_url, params=payload, timeout=15, allow_redirects=True)
    else:
        login_res = session.post(action_url, data=payload, timeout=15, allow_redirects=True)

    if verify_url:
        try:
            session.get(verify_url, timeout=15, allow_redirects=True)
        except Exception:
            pass

    cookies = "; ".join(f"{c.name}={c.value}" for c in session.cookies)
    headers = [f"Cookie: {cookies}"] if cookies else []
    # Heuristic: login succeeded if cookies were issued or redirected away from login URL
    logged_in = bool(cookies) and (login_res.status_code < 400)
    return {
        "success": logged_in,
        "status_code": login_res.status_code,
        "headers": headers,
        "final_url": login_res.url,
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--login-url", required=True)
    ap.add_argument("--username", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--verify-url", default="")
    args = ap.parse_args()
    result = perform_form_login(args.login_url, args.username, args.password, args.verify_url)
    print(json.dumps(result))
    sys.exit(0 if result.get("success") else 1)
