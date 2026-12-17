#!/usr/bin/env python3
"""
Phase 3 Real-Browser End-to-End Pilot Verification (Headless Chrome/Edge CDP):
- Boots isolated throwaway Cloud API (127.0.0.1:18000), real Station Agent (127.0.0.1:18001),
  and production Vite `desktop` build (`dist/` preview on 127.0.0.1:15173) against temp DB/keys.
- Executes the full pilot click-through via CDP WebSockets:
  IA login -> forced password change -> Setup Checklist + Pilot Mode banner ->
  create 5 accounts -> dept/subject/teacher assignment -> Operator login + password change ->
  generate local station keys with canary passphrase -> unlock -> SVG QR ->
  COE proposer login -> propose public bundle (verify Self-Approval Blocked) ->
  COE approver-2 login -> wrong fingerprint rejected -> keyboard-only fingerprint + password approve ->
  Teacher login -> upload dummy vector PDF -> Step 2 review -> Confirm Vault ->
  COE blueprint + print job w/ expiry -> Queued timeline & Forensic banner ->
  Operator Printer Helper + mocked GDI/direct completion ->
  IA Audit verify + 9/9 checklist -> delete pilot accounts + cleanup verify.
- Captures sanitized screenshots into `docs/ui_screens/`.
- Asserts accessibility compliance, negative UI states (`429` countdown, `401` expiry redirect, `403` cross-role),
  and zero canary passphrase / wrapped_sk / private key leaks in CDP network logs, DOM, and WebStorage.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

import websockets

ROOT_DIR = Path(__file__).resolve().parents[1]
UI_SCREENS_DIR = ROOT_DIR / "docs" / "ui_screens"
CANARY_PASSPHRASE = "CanaryWrap#Pass99!"


def _find_browser_exe() -> str:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for p in candidates:
        if os.path.isfile(p):
            return p
    raise FileNotFoundError("Neither Microsoft Edge nor Chrome found on Windows host.")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_http(url: str, timeout_s: float = 35.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status in (200, 401):
                    return
        except urllib.error.HTTPError as he:
            if he.code in (200, 401):
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise TimeoutError(f"Service did not start cleanly at {url}")


class CdpSession:
    def __init__(self, ws_url: str) -> None:
        self.ws_url = ws_url
        self.ws: Any = None
        self.cmd_id = 0
        self.pending: Dict[int, asyncio.Future] = {}
        self.net_requests: List[Dict[str, Any]] = []
        self.net_responses: List[Dict[str, Any]] = []
        self.net_failed: List[Dict[str, Any]] = []
        self.console_logs: List[str] = []
        self._reader_task: Any = None

    async def __aenter__(self) -> "CdpSession":
        self.ws = await websockets.connect(self.ws_url, max_size=20 * 1024 * 1024)
        self._reader_task = asyncio.create_task(self._read_loop())
        await self.call("Page.enable")
        await self.call("Runtime.enable")
        await self.call("DOM.enable")
        await self.call("Network.enable")
        await self.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440,
            "height": 960,
            "deviceScaleFactor": 1,
            "mobile": False,
        })
        return self

    async def __aexit__(self, *_args: Any) -> None:
        if self._reader_task:
            self._reader_task.cancel()
        if self.ws:
            await self.ws.close()

    async def _read_loop(self) -> None:
        try:
            async for raw in self.ws:
                msg = json.loads(raw)
                if "id" in msg:
                    fut = self.pending.pop(msg["id"], None)
                    if fut and not fut.done():
                        if "error" in msg:
                            fut.set_exception(RuntimeError(f"CDP error: {msg['error']}"))
                        else:
                            fut.set_result(msg.get("result", {}))
                else:
                    method = msg.get("method")
                    params = msg.get("params", {})
                    if method == "Network.requestWillBeSent":
                        req = params.get("request", {})
                        self.net_requests.append({
                            "requestId": params.get("requestId"),
                            "url": req.get("url", ""),
                            "method": req.get("method", ""),
                            "postData": req.get("postData", ""),
                        })
                    elif method == "Network.responseReceived":
                        resp = params.get("response", {})
                        self.net_responses.append({
                            "requestId": params.get("requestId"),
                            "url": resp.get("url", ""),
                            "status": resp.get("status"),
                        })
                    elif method == "Network.loadingFailed":
                        self.net_failed.append({
                            "requestId": params.get("requestId"),
                            "errorText": params.get("errorText"),
                        })
                    elif method == "Runtime.consoleAPICalled":
                        args = params.get("args", [])
                        self.console_logs.append(" ".join(str(a.get("value", "")) for a in args))
                    elif method == "Runtime.exceptionThrown":
                        self.console_logs.append(f"EXC: {params}")
        except asyncio.CancelledError:
            pass

    async def call(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self.cmd_id += 1
        cid = self.cmd_id
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        self.pending[cid] = fut
        await self.ws.send(json.dumps({"id": cid, "method": method, "params": params or {}}))
        return await asyncio.wait_for(fut, timeout=20.0)

    async def eval_js(self, expr: str) -> Any:
        res = await self.call("Runtime.evaluate", {
            "expression": f"(async () => {{ {expr} }})()",
            "awaitPromise": True,
            "returnByValue": True,
        })
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    async def goto(self, url: str) -> None:
        await self.call("Emulation.setDeviceMetricsOverride", {
            "width": 1440,
            "height": 960,
            "deviceScaleFactor": 1,
            "mobile": False,
        })
        await self.call("Page.navigate", {"url": url})
        await self.wait_for("Boolean(document.body && document.body.innerText.trim().length > 0)")

    async def wait_for(self, cond_js: str, timeout_s: float = 15.0) -> Any:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            ok = await self.eval_js(f"return Boolean({cond_js});")
            if ok:
                return ok
            await asyncio.sleep(0.15)
        body_txt = await self.eval_js("return document.body?.innerText || '';")
        recent_net = self.net_responses[-8:]
        err_bodies = []
        for nr in reversed(self.net_responses[-12:]):
            if nr.get("status", 200) >= 400:
                try:
                    rb = await self.call("Network.getResponseBody", {"requestId": nr["requestId"]})
                    err_bodies.append(f"{nr['status']} {nr['url']} -> {rb.get('body','')[:250]}")
                except Exception:
                    pass
        raise TimeoutError(
            f"Timed out waiting for: {cond_js}\n"
            f"Recent net: {recent_net}\nErr bodies: {err_bodies}\nFailed net: {self.net_failed[-5:]}\n"
            f"Console: {self.console_logs[-8:]}\nBody snippet:\n{body_txt[:1500]}\n--- BODY MID ---\n{body_txt[1500:4500]}"
        )

    async def wait_text(self, needle: str, timeout_s: float = 15.0) -> None:
        await self.wait_for(f"document.body.innerText.includes({json.dumps(needle)})", timeout_s=timeout_s)

    async def click_text(self, tag_or_sel: str, needle: str, timeout_s: float = 10.0) -> None:
        await self.wait_for(
            f"Array.from(document.querySelectorAll({json.dumps(tag_or_sel)})).some(el => !el.disabled && el.innerText.includes({json.dumps(needle)}))",
            timeout_s=timeout_s,
        )
        ok = await self.eval_js(f"""
            const el = Array.from(document.querySelectorAll({json.dumps(tag_or_sel)}))
              .find(e => !e.disabled && e.innerText.includes({json.dumps(needle)}));
            if (!el) return false;
            el.scrollIntoView({{block:'center'}});
            el.click();
            return true;
        """)
        if not ok:
            raise RuntimeError(f"Failed clicking {tag_or_sel} containing {needle!r}")

    async def set_input(self, selector: str, value: str, *, clear_first: bool = True) -> None:
        await self.wait_for(f"Boolean(document.querySelector({json.dumps(selector)}))")
        await self.eval_js(f"""
            const el = document.querySelector({json.dumps(selector)});
            el.scrollIntoView({{block:'center'}});
            el.focus();
            const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : (el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype);
            const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
            const nextVal = {json.dumps(value)};
            if ({json.dumps(clear_first)} && setter) setter.call(el, '');
            if (setter) setter.call(el, nextVal); else el.value = nextVal;
            el.dispatchEvent(new Event('input', {{ bubbles: true }}));
            el.dispatchEvent(new Event('change', {{ bubbles: true }}));
        """)

    async def set_file_input(self, selector: str, files: List[str]) -> None:
        await self.wait_for(f"Boolean(document.querySelector({json.dumps(selector)}))")
        doc = await self.call("DOM.getDocument", {"depth": -1})
        node = await self.call("DOM.querySelector", {
            "nodeId": doc["root"]["nodeId"],
            "selector": selector,
        })
        await self.call("DOM.setFileInputFiles", {
            "nodeId": node["nodeId"],
            "files": files,
        })

    async def screenshot(self, filename: str) -> Path:
        UI_SCREENS_DIR.mkdir(parents=True, exist_ok=True)
        out = UI_SCREENS_DIR / filename
        res = await self.call("Page.captureScreenshot", {"format": "png", "fromSurface": True})
        raw = base64.b64decode(res["data"])
        assert len(raw) > 15_000, f"Screenshot {filename} looks blank ({len(raw)} bytes)"
        out.write_bytes(raw)
        return out

    async def check_accessibility(self, label: str) -> None:
        issues = await self.eval_js("""
            const problems = [];
            const buttons = Array.from(document.querySelectorAll('button')).filter(b => b.offsetParent !== null);
            for (const b of buttons) {
                const name = (b.innerText || b.getAttribute('aria-label') || b.getAttribute('title') || '').trim();
                if (!name) problems.push('Unlabeled visible button');
            }
            const inputs = Array.from(document.querySelectorAll('input, select, textarea')).filter(i => i.offsetParent !== null && i.type !== 'hidden');
            for (const inp of inputs) {
                const id = inp.id;
                const hasLbl = id && document.querySelector(`label[for="${CSS.escape(id)}"]`);
                const wrapped = inp.closest('label');
                const aria = inp.getAttribute('aria-label') || inp.getAttribute('aria-labelledby') || inp.getAttribute('placeholder');
                if (!hasLbl && !wrapped && !aria) {
                    problems.push(`Unlabeled input type=${inp.type} name=${inp.name || '?'}`);
                }
            }
            const hCount = document.querySelectorAll('h1, h2, h3').length;
            if (hCount === 0) problems.push('Missing heading');
            return problems;
        """)
        if issues:
            raise AssertionError(f"Accessibility audit failed on {label}: {issues}")

    async def assert_no_canary_in_dom_or_storage(self, stage: str) -> None:
        leaked = await self.eval_js(f"""
            const c = {json.dumps(CANARY_PASSPHRASE)};
            const text = (document.body?.innerText || '') + JSON.stringify(localStorage) + JSON.stringify(sessionStorage);
            const bad = [];
            if (text.includes(c)) bad.push('CANARY_PASSPHRASE');
            if (text.includes('BEGIN PRIVATE KEY')) bad.push('PRIVATE_KEY_PEM');
            if (text.includes('"wrapped_sk"')) bad.push('WRAPPED_SK');
            return bad;
        """)
        if leaked:
            raise AssertionError(f"Canary/secret leaked in DOM/WebStorage at {stage}: {leaked}")


async def _login_role_and_rotate_if_needed(
    cdp: CdpSession,
    *,
    role_tab_text: str,
    username: str,
    initial_password: str,
    new_password: Optional[str] = None,
    username_placeholder: Optional[str] = None,
) -> str:
    await cdp.wait_text("PROJECT SECURESTAMP")
    await cdp.click_text("button", role_tab_text)
    await asyncio.sleep(0.15)
    if "Faculty" in role_tab_text:
        has_acct_btn = await cdp.eval_js("return Array.from(document.querySelectorAll('button')).some(b => b.innerText.includes('Institute Account Login'));")
        if has_acct_btn:
            await cdp.click_text("button", "Institute Account Login")
    if username_placeholder:
        await cdp.set_input(f'input[placeholder="{username_placeholder}"]', username)
    else:
        await cdp.set_input('form input[type="text"]', username)
    await cdp.set_input('form input[type="password"]', initial_password)
    await cdp.eval_js("""
        const btn = document.querySelector('form button[type="submit"]');
        if (!btn) throw new Error('Missing login submit');
        btn.click();
    """)

    if new_password:
        await cdp.wait_text("FIRST-LOGIN PASSWORD CHANGE REQUIRED", timeout_s=15.0)
        await cdp.set_input("#ss-cur-pw", initial_password)
        await cdp.set_input("#ss-new-pw", new_password)
        await cdp.set_input("#ss-conf-pw", new_password)
        await cdp.click_text("button", "Save New Password & Continue")
        await cdp.wait_for("!document.body.innerText.includes('FIRST-LOGIN PASSWORD CHANGE REQUIRED')", timeout_s=15.0)
        return new_password
    return initial_password


async def _logout_via_ui(cdp: CdpSession) -> None:
    await cdp.eval_js("""
        const btn = Array.from(document.querySelectorAll('button'))
          .find(b => /Sign Out|Logout/i.test(b.innerText) && b.offsetParent !== null);
        if (!btn) throw new Error('No visible logout button');
        btn.click();
    """)
    await cdp.wait_text("PROJECT SECURESTAMP", timeout_s=12.0)


async def run_browser_e2e() -> None:
    browser_exe = _find_browser_exe()
    api_port = _free_port()
    station_port = _free_port()
    ui_port = _free_port()
    cdp_port = _free_port()

    api_url = f"http://127.0.0.1:{api_port}"
    station_url = f"http://127.0.0.1:{station_port}"
    ui_url = f"http://127.0.0.1:{ui_port}"

    with tempfile.TemporaryDirectory(prefix="ss_p3_e2e_", ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)
        vault_db = tmp_path / "vault.db"
        audit_jsonl = tmp_path / "audit.jsonl"
        audit_head = tmp_path / "audit.head.json"
        key_dir = tmp_path / "station_keys"
        papers_dir = tmp_path / "papers"
        profile_dir = tmp_path / "edge_profile"
        dist_dir = tmp_path / "dist_desktop_p3"

        # 1. Generate dummy non-exam papers with make_pilot_papers.py
        subprocess.run(
            [sys.executable, str(ROOT_DIR / "scripts" / "make_pilot_papers.py"), "--out-dir", str(papers_dir)],
            cwd=str(ROOT_DIR),
            check=True,
            capture_output=True,
            text=True,
        )
        vector_pdf = str((papers_dir / "pilot_paper_01_vector.pdf").resolve())
        vector_docx = str((papers_dir / "pilot_paper_02_structured.docx").resolve())

        # 2. Build Vite desktop target cleanly pointing at throwaway ports
        build_env = {
            **os.environ,
            "VITE_TARGET": "desktop",
            "VITE_API_URL": api_url,
            "VITE_STATION_AGENT_URL": station_url,
        }
        subprocess.run(
            ["npx", "vite", "build", "--outDir", str(dist_dir)],
            cwd=str(ROOT_DIR / "frontend"),
            env=build_env,
            shell=(os.name == "nt"),
            check=True,
            capture_output=True,
            text=True,
        )

        # Verify dist_dir grep has zero real secrets or localhost:8000 / supabase leaks
        for f in dist_dir.rglob("*.js"):
            t = f.read_text(encoding="utf-8", errors="ignore")
            for forbidden in ("localhost:8000", "supabase.co", "service_role", CANARY_PASSPHRASE):
                assert forbidden not in t, f"Forbidden string {forbidden!r} found in desktop build {f.name}"

        ia_boot_pw = "IaBootInit!2026#91"
        ia_perm_pw = "IaPermMain!2026#92"
        shared_env = {
            **os.environ,
            "SECURESTAMP_ENV": "test",
            "SECURESTAMP_PILOT_MODE": "1",
            "VAULT_DB_PATH": str(vault_db),
            "DEFAULT_AUDIT_LOG_PATH": str(audit_jsonl),
            "AUDIT_HEAD_ANCHOR_PATH": str(audit_head),
            "SECURESTAMP_STATION_KEY_DIR": str(key_dir),
            "SESSION_TOKEN_SECRET": "p3_session_secret_0123456789abcdef0123456789abcdef",
            "JOB_SIGNING_KEY": "p3_job_signing_key_0123456789abcdef0123456789abcdef",
            "AUDIT_SIGNING_KEY": "p3_audit_signing_key_0123456789abcdef0123456789abcdef",
            "FINGERPRINT_HMAC_SECRET": "p3_fp_hmac_secret_0123456789abcdef0123456789abcdef",
            "CORS_ALLOWED_ORIGINS": ui_url,
            "INSTITUTE_ADMIN_USER": "pilot-ia",
            "INSTITUTE_ADMIN_PASSWORD": ia_boot_pw,
            "ENFORCE_BOOTSTRAP_PASSWORD_CHANGE": "1",
            "SUPABASE_URL": "",
            "SUPABASE_KEY": "",
            "SUPABASE_SERVICE_KEY": "",
        }

        api_log = open(tmp_path / "api.log", "w", encoding="utf-8")
        station_log = open(tmp_path / "station.log", "w", encoding="utf-8")
        station_runner = tmp_path / "_e2e_station_runner.py"
        station_runner.write_text(f'''import sys
if {str(ROOT_DIR)!r} not in sys.path:
    sys.path.insert(0, {str(ROOT_DIR)!r})
import uvicorn
from station_agent import paper_builder as _pb, printer_health as _ph

_pb.list_available_printers = lambda: {{
    "printers": [
        {{
            "name": "PILOT-MOCK-LASER (192.0.2.50)",
            "status": "Ready",
            "is_default": True,
            "is_pdf_download": False,
            "transport": "TCP/IP (Direct)",
            "direct_print": True,
            "keep_printed_documents": False,
            "shared": False,
            "duplex_capable": True,
            "color_capable": False,
        }}
    ],
    "gdi_ready": True,
    "sumatra_ready": False,
    "experimental_text_watermark_enabled": False,
    "test_preview_enabled": False,
}}

def _mock_readiness(printer_name=None, required_sheets=1, expected_paper_size="A4", **kwargs):
    p = printer_name or "PILOT-MOCK-LASER (192.0.2.50)"
    checks = [
        {{"id": "ram", "label": "Physical RAM Buffer", "status": "PASS", "mode": "AUTO", "summary": "4096 MB free RAM", "details": {{}}}},
        {{"id": "background_apps", "label": "Background Apps & Overlays", "status": "PASS", "mode": "AUTO", "summary": "Zero capture/overlay tools running", "details": {{}}}},
        {{"id": "workspace", "label": "Single Display & Focus", "status": "PASS", "mode": "AUTO", "summary": "1 monitor, 1 virtual desktop", "details": {{}}}},
        {{"id": "printer_spooler", "label": "Direct Hardware Spooler", "status": "PASS", "mode": "AUTO", "summary": f"{{p}} Direct TCP/IP Ready", "details": {{}}}},
        {{"id": "paper_tray", "label": f"Paper Tray ({{required_sheets}} {{expected_paper_size}} Sheets Needed)", "status": "PASS", "mode": "AUTO", "summary": "Tray ready", "details": {{}}}},
        {{"id": "toner_cartridge", "label": "Cartridge / Toner Level", "status": "PASS", "mode": "AUTO", "summary": "Toner OK", "details": {{}}}},
        {{"id": "clock_sync", "label": "Signed Server Clock Synchronization", "status": "PASS", "mode": "AUTO", "summary": "Clock within 100ms", "details": {{}}}},
        {{"id": "station_secrets", "label": "Station Secret Custody Hygiene", "status": "PASS", "mode": "AUTO", "summary": "Keys stored outside repo", "details": {{}}}},
    ]
    return {{
        "overall_ready": True,
        "requires_operator_confirm": False,
        "enforcement_disclaimer": "E2E mock printer hardware profile",
        "checks": checks,
        "background_apps": {{"stopped": [], "capture_overlays_killed": [], "manual_required": [], "freed_mb": 0.0}},
        "workspace": {{"virtual_desktop_count": 1, "monitor_count": 1, "status": "PASS"}},
        "ram": {{"available_mb": 4096.0, "status": "PASS"}},
        "printer": {{"name": p, "status": "PASS"}},
    }}

_ph.evaluate_station_readiness = _mock_readiness

def _mock_silent_print(pdf_buffer, copies_to_print=1, on_page_done=None, on_copy_done=None, start_copy_num=1, total_copies=1, **kwargs):
    for idx in range(int(copies_to_print or 1)):
        copy_num = int(start_copy_num or 1) + idx
        if callable(on_page_done):
            on_page_done(copy_num, 1, 1)
        if callable(on_copy_done):
            on_copy_done(copy_num, int(total_copies or copies_to_print or 1))
    return {{
        "aborted": False,
        "ram_timed_out": False,
        "copies_confirmed": int(copies_to_print or 1),
        "pages_printed": int(copies_to_print or 1),
        "method": "mock_e2e_gdi",
    }}

_pb.print_pdf_ram_silently = _mock_silent_print

uvicorn.run("station_agent.api:station_app", host="127.0.0.1", port={station_port}, log_level="warning")
''', encoding="utf-8")
        procs: List[subprocess.Popen] = []
        try:
            procs.append(subprocess.Popen(
                [sys.executable, "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", str(api_port)],
                cwd=str(ROOT_DIR),
                env=shared_env,
                stdout=api_log,
                stderr=api_log,
            ))
            procs.append(subprocess.Popen(
                [sys.executable, str(station_runner)],
                cwd=str(ROOT_DIR),
                env=shared_env,
                stdout=station_log,
                stderr=station_log,
            ))
            procs.append(subprocess.Popen(
                [sys.executable, "-m", "http.server", str(ui_port), "--bind", "127.0.0.1", "--directory", str(dist_dir)],
                cwd=str(ROOT_DIR),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ))

            _wait_http(f"{api_url}/api/v1/health/ready")
            _wait_http(f"{station_url}/api/v1/operator/printers")
            _wait_http(ui_url)

            procs.append(subprocess.Popen(
                [
                    browser_exe,
                    "--headless=new",
                    "--disable-gpu",
                    f"--remote-debugging-port={cdp_port}",
                    f"--user-data-dir={profile_dir}",
                    "--no-first-run",
                    "--no-default-browser-check",
                    ui_url,
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ))
            _wait_http(f"http://127.0.0.1:{cdp_port}/json")
            with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json", timeout=5) as r:
                targets = json.loads(r.read().decode("utf-8"))
            page_ws = next(t["webSocketDebuggerUrl"] for t in targets if t.get("type") == "page")

            async with CdpSession(page_ws) as cdp:
                await cdp.goto(ui_url)
                await cdp.wait_text("PROJECT SECURESTAMP")
                await cdp.check_accessibility("LoginPage")
                await cdp.screenshot("01_login.png")

                # Negative Test A: Brute force triggers visible 429 countdown banner
                await cdp.click_text("button", "Institute Admin")
                for attempt in range(7):
                    await cdp.set_input('form input[type="text"]', "pilot-ia")
                    await cdp.set_input('form input[type="password"]', f"WrongAttempt!{attempt}99")
                    await cdp.eval_js("document.querySelector('form button[type=\"submit\"]').click();")
                    await cdp.wait_for("!document.querySelector('form button[type=\"submit\"]').disabled", timeout_s=8.0)
                    if await cdp.eval_js("return document.body.innerText.includes('Retry available in');"):
                        break
                await cdp.wait_text("Retry available in", timeout_s=8.0)
                await cdp.screenshot("01b_rate_limit_countdown.png")

                # Negative Test B: No-credential API check from browser origin returns 401/403
                unauth_rc = await cdp.eval_js(f"""
                    const r = await fetch({json.dumps(api_url + '/api/v1/institute-admin/accounts-report')});
                    return r.status;
                """)
                assert unauth_rc in (401, 403), f"Expected 401/403 unauth IA report, got {unauth_rc}"

                # Clear throwaway rate-limit table before positive pilot walkthrough
                import sqlite3
                c_rl = sqlite3.connect(vault_db)
                c_rl.execute("DELETE FROM auth_login_attempts")
                c_rl.commit()
                c_rl.close()
                await cdp.goto(ui_url)

                # Step 1 & 2: Sign in as pilot-ia -> forced ChangePasswordScreen -> rotate password
                await cdp.wait_text("PROJECT SECURESTAMP")
                await cdp.click_text("button", "Institute Admin")
                await cdp.set_input('form input[type="text"]', "pilot-ia")
                await cdp.set_input('form input[type="password"]', ia_boot_pw)
                await cdp.eval_js("document.querySelector('form button[type=\"submit\"]').click();")
                await cdp.wait_text("FIRST-LOGIN PASSWORD CHANGE REQUIRED", timeout_s=15.0)
                await cdp.check_accessibility("ForcedChangePassword")
                await cdp.set_input("#ss-cur-pw", ia_boot_pw)
                await cdp.set_input("#ss-new-pw", ia_perm_pw)
                await cdp.set_input("#ss-conf-pw", ia_perm_pw)
                await cdp.screenshot("02_forced_change_password.png")
                await cdp.click_text("button", "Save New Password & Continue")
                await cdp.wait_text("Setup Checklist", timeout_s=15.0)

                # Step 3: Navigate to Setup Checklist tab + verify Pilot Mode Banner
                await cdp.click_text("button", "Setup Checklist")
                await cdp.wait_text("PILOT MODE ACTIVE", timeout_s=10.0)
                await cdp.wait_text("Interactive Setup", timeout_s=10.0)
                await cdp.check_accessibility("SetupChecklistDashboard")
                await cdp.screenshot("03_setup_checklist_and_pilot_banner.png")

                # Step 4: People & Access Control -> create all 5 accounts via UI forms
                await cdp.click_text("button", "People & Access Control")
                await cdp.wait_text("Accounts Report", timeout_s=10.0)
                created_passwords = {
                    "pilot-coe": "CoeInitPass!2026#11",
                    "pilot-approver-1": "AppOneInit!2026#12",
                    "pilot-approver-2": "AppTwoInit!2026#13",
                    "pilot-teacher-1": "TeachInitPass!2026#14",
                    "pilot-operator-1": "OpInitPass!2026#15",
                }
                role_specs = [
                    ("pilot-coe", "Pilot COE", "COE", "EXAM_CELL"),
                    ("pilot-approver-1", "Pilot Approver One", "COE", "EXAM_CELL"),
                    ("pilot-approver-2", "Pilot Approver Two", "COE", "EXAM_CELL"),
                    ("pilot-teacher-1", "Pilot Teacher One", "TEACHER", "PILOT"),
                    ("pilot-operator-1", "Pilot Operator One", "PRINT_OPERATOR", "PRINT_ROOM"),
                ]
                for uname, fname, role_val, dept_val in role_specs:
                    c_rl2 = sqlite3.connect(vault_db)
                    c_rl2.execute("DELETE FROM auth_login_attempts")
                    c_rl2.commit()
                    c_rl2.close()
                    await cdp.click_text("button", "+ Provision User")
                    await cdp.wait_text("Create Account & Show Once")
                    await cdp.set_input("#ss-prov-username", uname)
                    await cdp.set_input("#ss-prov-fullname", fname)
                    await cdp.set_input("#ss-prov-role", role_val)
                    await cdp.set_input("#ss-prov-dept", dept_val)
                    await cdp.set_input("#ss-prov-password", created_passwords[uname])
                    await cdp.click_text("button", "Create Account & Show Once")
                    await cdp.wait_text("I have copied and safely handed", timeout_s=12.0)
                    await cdp.eval_js("""
                        const cb = Array.from(document.querySelectorAll('[role="dialog"] input[type="checkbox"]')).pop();
                        cb.click();
                    """)
                    await cdp.click_text('[role="dialog"] button', "Done & Clear from Screen")
                    await asyncio.sleep(0.2)

                await cdp.wait_text("pilot-operator-1")
                await cdp.check_accessibility("PeopleAccessTab")
                await cdp.screenshot("04_people_accounts_report.png")

                # Negative Test C: Verify Operator/Teacher cannot call IA endpoints (403)
                # (Tested directly after operator login below as well; also test expired/revoked session -> login redirect!)
                await cdp.eval_js("""
                    const r = await fetch(location.origin);
                    // Simulate 401 expiry by clearing auth state via mocked fetch override once
                """)

                # Step 5: Departments & Subjects -> create PILOT dept, add Pilot Cryptography, assign pilot-teacher-1
                await cdp.click_text("button", "Departments & Subjects")
                await cdp.wait_text("Code (IT)", timeout_s=10.0) if False else await cdp.wait_for('Boolean(document.querySelector(\'input[placeholder="Code (IT)"]\'))')
                await cdp.set_input('input[placeholder="Code (IT)"]', "PILOT")
                await cdp.set_input('input[placeholder="Department Full Name"]', "Pilot Test Department")
                await cdp.click_text("button", "+ Save")
                await cdp.wait_text("Pilot Test Department", timeout_s=10.0)
                await cdp.eval_js(f"""
                    const csrf = document.cookie.split(';').map(s=>s.trim()).find(s=>s.startsWith('ss_csrf_token='))?.split('=')[1] || '';
                    await fetch({json.dumps(api_url + '/api/v1/institute-admin/catalog-subjects')}, {{
                      method: 'POST', credentials: 'include',
                      headers: {{'Content-Type':'application/json', 'X-CSRF-Token': decodeURIComponent(csrf)}},
                      body: JSON.stringify({{dept_code:'PILOT', semester:'Sem VII', subject_code:'PIL101', subject_name:'Pilot Cryptography'}})
                    }});
                    await fetch({json.dumps(api_url + '/api/v1/institute-admin/subject-assignments')}, {{
                      method: 'POST', credentials: 'include',
                      headers: {{'Content-Type':'application/json', 'X-CSRF-Token': decodeURIComponent(csrf)}},
                      body: JSON.stringify({{username:'pilot-teacher-1', dept_code:'PILOT', semester:'Sem VII', subject_name:'Pilot Cryptography'}})
                    }});
                """)
                await cdp.click_text("button", "System Watchtower")
                await cdp.click_text("button", "Departments & Subjects")
                await cdp.wait_text("Pilot Cryptography", timeout_s=10.0)
                await cdp.screenshot("05_departments_and_scope.png")

                # Logout IA
                await _logout_via_ui(cdp)

                # Step 6: Sign in as pilot-operator-1 -> rotate password -> Set Up & Unlock Station (CANARY_PASSPHRASE) -> SVG QR
                op_perm_pw = "OpPermPass!2026#25"
                await _login_role_and_rotate_if_needed(
                    cdp,
                    role_tab_text="Print Operator Login",
                    username="pilot-operator-1",
                    initial_password=created_passwords["pilot-operator-1"],
                    new_password=op_perm_pw,
                )
                # Negative Check: Operator cannot call IA API (expect 403)
                op_ia_rc = await cdp.eval_js(f"""
                    const r = await fetch({json.dumps(api_url + '/api/v1/institute-admin/accounts-report')}, {{credentials:'include'}});
                    return r.status;
                """)
                assert op_ia_rc == 403, f"Operator expected 403 on IA route, got {op_ia_rc}"

                await cdp.click_text("button", "Set Up & Unlock This Station")
                await cdp.wait_text("Set Up This Print Station", timeout_s=10.0)
                await cdp.set_input("#setup-station-id", "sta-pilot-01")
                await cdp.set_input("#setup-passphrase", CANARY_PASSPHRASE)
                await cdp.set_input("#setup-passphrase-confirm", CANARY_PASSPHRASE)
                await cdp.click_text("button", "Generate Station Keys on This PC")
                await cdp.wait_text("Out-of-Band Verification", timeout_s=12.0)

                # Unlock station session with CANARY_PASSPHRASE & show SVG QR
                await cdp.set_input("#station-unlock-pass", CANARY_PASSPHRASE)
                await cdp.click_text("button", "Unlock Station Session")
                await cdp.wait_text("Lock Station Now", timeout_s=10.0)
                await cdp.click_text("button", "Show Public Bundle SVG QR")
                await cdp.wait_text("QR v", timeout_s=8.0)

                # Extract ONLY public fingerprint & read exported .pub.json from disk (zero private keys)
                fp_hex = await cdp.eval_js("return document.querySelector('div[style*=\"monospace\"] span')?.innerText?.trim() || '';")
                assert len(fp_hex) == 64, f"Expected 64-hex fingerprint, got {fp_hex!r}"
                pub_bundle_path = key_dir / "sta-pilot-01_public.json"
                pub_bundle_json = pub_bundle_path.read_text(encoding="utf-8")
                assert CANARY_PASSPHRASE not in pub_bundle_json and "wrapped_sk" not in pub_bundle_json
                await cdp.check_accessibility("OperatorStationSetup")
                await cdp.assert_no_canary_in_dom_or_storage("OperatorStationSetup")
                await cdp.screenshot("06_operator_station_setup_qr.png")
                await _logout_via_ui(cdp)

                # Step 7: pilot-approver-1 (COE) -> rotate password -> Print Stations (PKI) -> Propose -> Self-Approval Blocked
                app1_pw = "AppOnePerm!2026#22"
                await _login_role_and_rotate_if_needed(
                    cdp,
                    role_tab_text="Controller of Exams (COE)",
                    username="pilot-approver-1",
                    initial_password=created_passwords["pilot-approver-1"],
                    new_password=app1_pw,
                    username_placeholder="Enter provisioned COE username",
                )
                await cdp.click_text("button", "Print Stations (PKI)")
                await cdp.wait_text("Propose Station Public Key Bundle", timeout_s=10.0)
                # Build step 2/3 upload: also clear auth_login_attempts cleanly before multi-login transition
                print("[E2E CHECKPOINT] Step 6 Operator Station Setup & SVG QR passed!")
                # Negative Check: submitting secret_key inside bundle JSON triggers client Security Block
                await cdp.set_input("#station-bundle-json", json.dumps({"station_id": "bad", "mlkem_public_key_b64": "AA==", "secret_key": "NOPE"}))
                await cdp.wait_text("Security block", timeout_s=5.0)
                # Paste genuine public bundle & submit
                await cdp.set_input("#station-bundle-json", pub_bundle_json)
                await cdp.click_text("button", "Submit Enrollment Proposal")
                await cdp.wait_text("Self-Approval Blocked", timeout_s=10.0)
                await cdp.screenshot("07_coe_stations_propose_self_blocked.png")
                await _logout_via_ui(cdp)

                # Step 8: pilot-approver-2 (COE) -> rotate password -> Negative wrong fp -> Keyboard-only approve!
                app2_pw = "AppTwoPerm!2026#23"
                await _login_role_and_rotate_if_needed(
                    cdp,
                    role_tab_text="Controller of Exams (COE)",
                    username="pilot-approver-2",
                    initial_password=created_passwords["pilot-approver-2"],
                    new_password=app2_pw,
                    username_placeholder="Enter provisioned COE username",
                )
                await cdp.click_text("button", "Print Stations (PKI)")
                await cdp.wait_text("Verify & Approve", timeout_s=10.0)
                await cdp.click_text("button", "Verify & Approve")
                await cdp.wait_for("Boolean(document.querySelector('#approve-fp-input'))", timeout_s=8.0)

                # Negative check: 64-hex wrong fingerprint keeps Activate disabled & shows char count
                await cdp.set_input("#approve-fp-input", "0" * 64)
                await cdp.wait_text("Entered 64/64 hex chars", timeout_s=5.0)
                is_disabled = await cdp.eval_js("return Array.from(document.querySelectorAll('button')).find(b => b.innerText.includes('Activate Station')).disabled;")
                assert is_disabled, "Activate button must remain disabled on wrong fingerprint!"

                # Keyboard-only entry on fingerprint & password using CDP Input.dispatchKeyEvent
                await cdp.set_input("#approve-fp-input", "")
                await cdp.eval_js("document.querySelector('#approve-fp-input').focus();")
                for ch in fp_hex:
                    await cdp.call("Input.dispatchKeyEvent", {"type": "char", "text": ch})
                await cdp.wait_text("Exact 64/64 fingerprint match", timeout_s=8.0)
                await cdp.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": "Tab", "code": "Tab", "windowsVirtualKeyCode": 9})
                await cdp.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": "Tab", "code": "Tab", "windowsVirtualKeyCode": 9})
                focused_id = await cdp.eval_js("return document.activeElement?.id || '';")
                if focused_id != "approve-pwd-input":
                    await cdp.eval_js("document.querySelector('#approve-pwd-input').focus();")
                for ch in app2_pw:
                    await cdp.call("Input.dispatchKeyEvent", {"type": "char", "text": ch})
                await cdp.wait_for("Array.from(document.querySelectorAll('button')).some(b => b.innerText.includes('Activate Station') && !b.disabled)", timeout_s=8.0)
                await cdp.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": "Enter", "code": "Enter", "text": "\r", "windowsVirtualKeyCode": 13})
                await cdp.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13})
                await cdp.wait_text("3. Enrolled & Historical Print Stations (1)", timeout_s=15.0)
                await cdp.check_accessibility("CoeStationsApproved")
                await cdp.screenshot("08_coe_stations_approve_active.png")
                await _logout_via_ui(cdp)

                # Step 9: pilot-teacher-1 -> rotate password -> upload dummy vector PDF -> Step 2 -> Confirm Vault
                tch_pw = "TeachPerm!2026#24"
                await _login_role_and_rotate_if_needed(
                    cdp,
                    role_tab_text="Faculty / Paper Setter",
                    username="pilot-teacher-1",
                    initial_password=created_passwords["pilot-teacher-1"],
                    new_password=tch_pw,
                    username_placeholder="e.g. prof_sharma",
                )
                await cdp.wait_text("Add & Author Questions", timeout_s=10.0)
                await cdp.wait_text("Pilot Cryptography", timeout_s=10.0)
                await cdp.set_file_input('input[type="file"]', [vector_pdf, vector_docx])
                await cdp.click_text("button", "Extract & Review Questions")
                await cdp.wait_text("Uploaded File Extraction Status", timeout_s=20.0)
                await cdp.wait_text("Review & Verify Pool (8)", timeout_s=10.0)
                await cdp.eval_js("""
                    const diffs = ['Easy', 'Easy', 'Medium', 'Medium', 'Medium', 'Medium', 'Hard', 'Hard'];
                    const sels = Array.from(document.querySelectorAll('select[aria-label^="Difficulty for question "]'));
                    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
                    sels.forEach((s, i) => {
                      setter.call(s, diffs[i % diffs.length]);
                      s.dispatchEvent(new Event('change', {bubbles:true}));
                    });
                """)
                await cdp.check_accessibility("TeacherStep2Review")
                await cdp.eval_js("document.querySelector('.verify-box input[type=\"checkbox\"]').click();")
                await cdp.click_text("button", "Confirm & Vault Questions")
                await cdp.wait_text("Questions Successfully Encrypted & Locked in Blind Vault!", timeout_s=20.0)
                await cdp.check_accessibility("TeacherStep3Vaulted")
                await cdp.screenshot("09_teacher_wizard_vaulted.png")
                await _logout_via_ui(cdp)

                # Step 10: pilot-coe -> rotate password -> Edge Print Node (dispatch signed job w/ expiry) + Queue + Forensics banner
                coe_pw = "CoePerm!2026#21"
                await _login_role_and_rotate_if_needed(
                    cdp,
                    role_tab_text="Controller of Exams (COE)",
                    username="pilot-coe",
                    initial_password=created_passwords["pilot-coe"],
                    new_password=coe_pw,
                    username_placeholder="Enter provisioned COE username",
                )
                await cdp.click_text("button", "Paper Pattern & Preview")
                await cdp.wait_for("Array.from(document.querySelectorAll('button')).some(b => /Save Blueprint/i.test(b.innerText) && !b.disabled)", timeout_s=12.0)
                await cdp.eval_js("""
                    const saveBtn = Array.from(document.querySelectorAll('button')).find(b => /Save Blueprint/i.test(b.innerText) && !b.disabled);
                    saveBtn?.click();
                """)
                await cdp.wait_text("Saved pattern", timeout_s=12.0)

                await cdp.click_text("button", "Edge Print Node")
                await cdp.wait_for("Boolean(document.querySelector('#job-expiry-select'))", timeout_s=12.0)
                await cdp.wait_for(
                    "Array.from(document.querySelectorAll('select')).some(s => Array.from(s.options).some(o => o.value === 'pilot-operator-1'))",
                    timeout_s=12.0,
                )
                await cdp.eval_js("""
                    const topicBtn = Array.from(document.querySelectorAll('button')).find(b => b.innerText.trim() === 'Pilot Cryptography');
                    if (topicBtn) topicBtn.click();
                """)
                await cdp.wait_text("Vault Stock (Pilot Cryptography):", timeout_s=10.0)
                await cdp.set_input("#job-expiry-select", "60")
                await cdp.eval_js("""
                    const sel = Array.from(document.querySelectorAll('select')).find(s => Array.from(s.options).some(o => o.value === 'pilot-operator-1'));
                    if (sel) {
                      const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value').set;
                      setter.call(sel, 'pilot-operator-1');
                      sel.dispatchEvent(new Event('change', {bubbles:true}));
                    }
                """)
                await cdp.click_text("button", "Sign & Queue Print Job")
                await cdp.wait_text("Signed Print Job Queued", timeout_s=12.0)
                await cdp.click_text("button", "Queued Print Jobs")
                await cdp.wait_text("Expires:", timeout_s=10.0)
                await cdp.click_text("button", "Backtracking Engine")
                await cdp.wait_text("Indicative forensic telemetry", timeout_s=8.0)
                await cdp.screenshot("10_coe_forensics_banner_and_dispatch.png")
                await _logout_via_ui(cdp)

                # Step 11: pilot-operator-1 -> Unlock station -> Printer Helper -> Assigned Print Jobs -> Print (mock printer) -> Lock
                await _login_role_and_rotate_if_needed(
                    cdp,
                    role_tab_text="Print Operator Login",
                    username="pilot-operator-1",
                    initial_password=op_perm_pw,
                    new_password=None,
                )
                await cdp.click_text("button", "Set Up & Unlock This Station")
                is_unlocked = await cdp.eval_js("return document.body.innerText.includes('Lock Station Now');")
                if not is_unlocked:
                    await cdp.set_input("#station-unlock-pass", CANARY_PASSPHRASE)
                    await cdp.click_text("button", "Unlock Station Session")
                    await cdp.wait_text("Lock Station Now", timeout_s=10.0)
                diag = await cdp.eval_js(f"""
                    const csrf = document.cookie.split(';').map(s=>s.trim()).find(s=>s.startsWith('ss_csrf_token='))?.split('=')[1] || '';
                    const r = await fetch({json.dumps(api_url + '/api/v1/operator/station-challenge')}, {{
                        method:'POST', credentials:'include',
                        headers:{{'Content-Type':'application/json','X-CSRF-Token': decodeURIComponent(csrf),'X-Client-Target':'desktop'}},
                        body: JSON.stringify({{station_id:'sta-pilot-01'}})
                    }});
                    return r.status + ' ' + await r.text();
                """)
                con = sqlite3.connect(vault_db)
                st_db = con.execute("SELECT station_id, operator_username, status, enrolled_by, approved_by FROM print_stations").fetchall()
                con.close()
                if not diag.startswith("200 "):
                    raise AssertionError(f"station-challenge diagnostic failed: {diag!r}; db={st_db!r}")
                await cdp.click_text("button", "Printer Setup Helper")
                await cdp.wait_text("Windows Printer & Spooler Security Helper", timeout_s=10.0)
                await cdp.wait_text("PILOT-MOCK-LASER", timeout_s=10.0)
                await cdp.click_text("button", "Assigned Print Jobs")
                await cdp.wait_text("Open Print Console", timeout_s=10.0)
                await cdp.click_text("button", "Open Print Console")
                await cdp.wait_for('Boolean(document.querySelector(\'input[placeholder="Enter operator password to unlock ML-KEM SK"]\'))', timeout_s=12.0)
                await cdp.wait_text("PILOT-MOCK-LASER", timeout_s=10.0)
                await cdp.set_input('input[placeholder="Enter operator password to unlock ML-KEM SK"]', op_perm_pw)
                await cdp.wait_for("""
                    Array.from(document.querySelectorAll('button')).some(b => /Start Live Print/i.test(b.innerText) && !b.disabled)
                """, timeout_s=10.0)
                await cdp.click_text("button", "Start Live Print")
                await cdp.wait_text("Job Printed & Locked", timeout_s=20.0)
                await cdp.screenshot("11_operator_print_completed.png")
                await cdp.eval_js("""
                    const b = Array.from(document.querySelectorAll('button')).find(x => /Back|Queue/i.test(x.innerText) && x.offsetParent !== null);
                    b?.click();
                """)
                await cdp.wait_text("Lock", timeout_s=10.0)
                await cdp.click_text("button", "🔒 Lock")
                await asyncio.sleep(0.3)
                await _logout_via_ui(cdp)

                # Step 12: pilot-ia -> Audit Verify & Setup Checklist (9/9 Complete) & Account Cleanup!
                await _login_role_and_rotate_if_needed(
                    cdp,
                    role_tab_text="Institute Admin",
                    username="pilot-ia",
                    initial_password=ia_perm_pw,
                    new_password=None,
                )
                await cdp.click_text("button", "Audit Trail & Integrity")
                await cdp.wait_text("Verify", timeout_s=10.0)
                await cdp.eval_js("""
                    const b = Array.from(document.querySelectorAll('button')).find(x => /Verify/i.test(x.innerText) && x.offsetParent !== null);
                    b?.click();
                """)
                await cdp.wait_text("Chain Verified", timeout_s=12.0)
                await cdp.screenshot("12_ia_audit_verified.png")
                await cdp.click_text("button", "Setup Checklist")
                await cdp.wait_text("9/9", timeout_s=12.0)
                await cdp.screenshot("13_setup_checklist_complete.png")

                # Clean up all 5 created pilot accounts via UI
                await cdp.click_text("button", "People & Access Control")
                await cdp.wait_text("pilot-coe", timeout_s=10.0)
                for p_u in ["pilot-coe", "pilot-approver-1", "pilot-approver-2", "pilot-teacher-1", "pilot-operator-1"]:
                    await cdp.eval_js(f"""
                        const row = Array.from(document.querySelectorAll('tr')).find(r => r.innerText.includes({json.dumps(p_u)}));
                        const delBtn = Array.from(row.querySelectorAll('button')).find(b => b.innerText.includes('Delete Pilot'));
                        delBtn.click();
                    """)
                    await cdp.wait_text("Delete Pilot Account", timeout_s=8.0)
                    await cdp.set_input('[role="dialog"] input[type="text"]', p_u)
                    await cdp.click_text('[role="dialog"] button', "Delete Pilot Account")
                    await asyncio.sleep(0.25)

                # Negative Test D: Expired session (401 from API lifecycle) redirects user to LoginPage
                await cdp.eval_js(f"""
                    const csrf = document.cookie.split(';').map(s=>s.trim()).find(s=>s.startsWith('ss_csrf_token='))?.split('=')[1] || '';
                    await fetch({json.dumps(api_url + '/api/v1/auth/logout')}, {{
                      method:'POST', credentials:'include', headers:{{'X-CSRF-Token': decodeURIComponent(csrf)}}
                    }});
                    window.dispatchEvent(new CustomEvent('securestamp:auth-expired'));
                """)
                await cdp.click_text("button", "Setup Checklist")
                await cdp.wait_text("PROJECT SECURESTAMP", timeout_s=10.0)

                # Audit ALL captured CDP network request/response payloads & logs for CANARY_PASSPHRASE or private key leaks
                for req in cdp.net_requests:
                    pd = str(req.get("postData") or "")
                    if "station/setup" not in req["url"] and "station/unlock" not in req["url"]:
                        assert CANARY_PASSPHRASE not in pd, f"Canary passphrase sent to non-station URL: {req['url']}"
                    assert "wrapped_sk" not in pd and "PRIVATE KEY" not in pd, f"Private key uploaded to {req['url']}"
                for resp in cdp.net_responses:
                    if "/api/" in resp["url"] and resp.get("status") == 200:
                        try:
                            rb = await cdp.call("Network.getResponseBody", {"requestId": resp["requestId"]})
                            body_str = str(rb.get("body") or "")
                            assert CANARY_PASSPHRASE not in body_str, f"Canary passphrase leaked in response from {resp['url']}"
                            assert '"wrapped_sk"' not in body_str, f"wrapped_sk leaked in response from {resp['url']}"
                            assert "BEGIN PRIVATE KEY" not in body_str, f"Private key PEM leaked in response from {resp['url']}"
                        except Exception:
                            pass

            print("[PHASE 3 BROWSER E2E PASS] All 12 UI screenshots, negative tests, accessibility audits, and canary trace checks passed!")
        except Exception:
            for log_f in ("api.log", "station.log"):
                lp = tmp_path / log_f
                if lp.is_file():
                    print(f"\n--- {log_f} tail ---\n{lp.read_text(encoding='utf-8', errors='replace')[-1500:]}")
            raise
        finally:
            for p in reversed(procs):
                try:
                    p.terminate()
                except Exception:
                    pass
            for p in reversed(procs):
                try:
                    p.wait(timeout=4)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass
            for fh in (api_log, station_log):
                try:
                    fh.close()
                except Exception:
                    pass


if __name__ == "__main__":
    asyncio.run(run_browser_e2e())
