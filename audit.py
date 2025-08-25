#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Octo anti-detect audit:
1) Browserleaks IP
2) Browserleaks WebRTC
3) UA ↔ Client Hints mismatch
4) CreepJS (lies/errors/anomalies)
5) PixelScan (Red flags)
+ local: ICE, Canvas/WebGL, Function.toString probe

Outputs: octo_check_results.csv / octo_check_results.json / octo_check_report.md
Deps: requests, python-dotenv, websocket-client
"""

from __future__ import annotations
import os, sys, time, json, csv, re, ipaddress, argparse, math, random
from typing import Any, Dict, List, Tuple, Optional
import requests
from dotenv import load_dotenv
from websocket import create_connection  # pip install websocket-client

# ───────────── CLI / ENV ─────────────
load_dotenv()

def parse_args():
    ap = argparse.ArgumentParser(description="Octo profiles fingerprint audit")
    ap.add_argument("--headless", action="store_true", default=(os.getenv("HEADLESS","false").lower() in ("1","true","yes")))
    ap.add_argument("--retries", type=int, default=int(os.getenv("RETRIES", "2")), help="Retries per dynamic page")
    ap.add_argument("--wait-ps", type=int, default=int(os.getenv("WAIT_PS", "12000")), help="Extra wait (ms) for PixelScan")
    ap.add_argument("--wait-cj", type=int, default=int(os.getenv("WAIT_CJ", "12000")), help="Extra wait (ms) for CreepJS")
    ap.add_argument("--extra-wait", type=int, default=int(os.getenv("EXTRA_WAIT", "8000")), help="Fallback extra wait (ms)")
    ap.add_argument("--nav-timeout", type=int, default=int(os.getenv("NAV_TIMEOUT", "18")), help="Navigation readyState timeout (sec)")
    ap.add_argument("--tag-filter", type=str, default=os.getenv("TAG_FILTER","").strip())
    return ap.parse_args()

ARGS = parse_args()

API_TOKEN   = (os.getenv("OCTO_API_TOKEN") or "").strip()
LOCAL_PORT  = int(os.getenv("OCTO_LOCAL_PORT", "58888"))
if not API_TOKEN:
    sys.exit("⛔ OCTO_API_TOKEN отсутствует. Укажите его в .env")

REMOTE_BASE = "https://app.octobrowser.net/api/v2/automation"
LOCAL_BASE  = f"http://127.0.0.1:{LOCAL_PORT}"
H = {"X-Octo-Api-Token": API_TOKEN, "Accept": "application/json", "Content-Type": "application/json"}

REQ_TIMEOUT = 30
NAV_TIMEOUT = ARGS.nav_timeout   # sec
EXTRA_WAIT  = ARGS.extra_wait    # ms
WAIT_PS     = ARGS.wait_ps       # ms
WAIT_CJ     = ARGS.wait_cj       # ms
RETRIES     = max(0, ARGS.retries)

# ───────────── HTTP ─────────────
def _get(url: str, params: Dict[str, Any] | None = None) -> Any:
    r = requests.get(url, headers=H, params=params or {}, timeout=REQ_TIMEOUT)
    r.raise_for_status()
    return r.json()

def _post(url: str, payload: Dict[str, Any]) -> Any:
    r = requests.post(url, headers=H, json=payload, timeout=REQ_TIMEOUT)
    r.raise_for_status()
    try:
        return r.json()
    except Exception:
        return r.text

# ───────────── Облако: профили ─────────────
def list_profiles(tag_filter: Optional[str] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    page, page_len = 0, 100
    while True:
        params = {"page_len": page_len, "page": page, "fields": "title"}
        if tag_filter:
            params["search"] = tag_filter
        try:
            data = _get(f"{REMOTE_BASE}/profiles", params=params)
        except requests.HTTPError as e:
            if e.response is not None and e.response.status_code == 400:
                data = _get(f"{REMOTE_BASE}/profiles", params={"page_len": page_len, "page": page})
            else:
                raise
        items = data.get("data") or []
        if not items:
            break
        out.extend(items)
        if len(items) < page_len:
            break
        page += 1
    return out

# ───────────── Локалка: старт/стоп ─────────────
def start_profile(uuid: str, headless: bool) -> int:
    payload = {
        "uuid": uuid,
        "headless": headless,
        "debug_port": True,
        "flags": ["--remote-allow-origins=*"]
    }
    data = _post(f"{LOCAL_BASE}/api/profiles/start", payload)
    if not isinstance(data, dict) or "debug_port" not in data:
        raise RuntimeError(f"Unexpected start response: {data}")
    return int(data["debug_port"])

def stop_profile(uuid: str) -> None:
    try:
        _post(f"{LOCAL_BASE}/api/profiles/stop", {"uuid": uuid})
    except Exception as e:
        print(f"⚠️ stop failed {uuid}: {e}")

# ───────────── CDP helpers ─────────────
_MSG_ID = 0
def _send(ws, method: str, params: Dict[str, Any] | None = None, await_result: bool = True) -> Any:
    global _MSG_ID
    _MSG_ID += 1
    ws.send(json.dumps({"id": _MSG_ID, "method": method, "params": params or {}}))
    if not await_result:
        return None
    while True:
        resp = json.loads(ws.recv())
        if resp.get("id") == _MSG_ID:
            if "error" in resp:
                raise RuntimeError(f"CDP error: {resp['error']}")
            return resp.get("result")

def _eval(ws, expression: str, await_promise: bool = True) -> Any:
    res = _send(ws, "Runtime.evaluate", {
        "expression": expression,
        "returnByValue": True,
        "awaitPromise": await_promise,
    })
    return res.get("result", {}).get("value")

def get_page_ws_url(debug_port: int) -> str:
    j = requests.get(f"http://127.0.0.1:{debug_port}/json", timeout=REQ_TIMEOUT).json()
    for t in j:
        if t.get("type") == "page" and "webSocketDebuggerUrl" in t:
            return t["webSocketDebuggerUrl"]
    jv = requests.get(f"http://127.0.0.1:{debug_port}/json/version", timeout=REQ_TIMEOUT).json()
    bws = jv["webSocketDebuggerUrl"]
    ws = create_connection(bws, timeout=REQ_TIMEOUT)
    try:
        _send(ws, "Target.createTarget", {"url": "about:blank"})
    finally:
        ws.close()
    j = requests.get(f"http://127.0.0.1:{debug_port}/json", timeout=REQ_TIMEOUT).json()
    for t in j:
        if t.get("type") == "page" and "webSocketDebuggerUrl" in t:
            return t["webSocketDebuggerUrl"]
    raise RuntimeError("No page websocket url")

def navigate(ws, url: str, wait_complete: float = NAV_TIMEOUT) -> None:
    _send(ws, "Page.enable"); _send(ws, "Runtime.enable")
    _send(ws, "Page.navigate", {"url": url})
    t0 = time.time()
    while time.time() - t0 < wait_complete:
        state = _eval(ws, "document && document.readyState", await_promise=False)
        if state == "complete":
            return
        time.sleep(0.2)

def get_inner_text(ws, extra_wait_ms: int = 0) -> str:
    expr = """
      new Promise(r => setTimeout(r, %d))
        .then(()=>document.documentElement && document.documentElement.innerText || '')
    """ % max(0, extra_wait_ms)
    txt = _eval(ws, expr, await_promise=True) or ""
    return txt

def get_text_by_selectors(ws, selectors: List[str], timeout_sec: float = 10.0) -> str:
    t0 = time.time()
    sel_js_list = json.dumps(selectors)
    while time.time() - t0 < timeout_sec:
        script = (
            "(function(){"
            "const sels = " + sel_js_list + ";"
            "for (const s of sels) {"
            "  const el = document.querySelector(s);"
            "  if (el && el.innerText && el.innerText.trim()) return el.innerText;"
            "}"
            "return '';"
            "})()"
        )
        val = _eval(ws, script, await_promise=False) or ""
        if val.strip():
            return val
        time.sleep(0.4)
    return ""

# ───────────── Local JS ─────────────
JS_WEBRTC = r"""
new Promise(async (resolve) => {
  const out = { local: [], public: [] };
  try {
    const pc = new RTCPeerConnection({iceServers:[{urls:'stun:stun.l.google.com:19302'}]});
    pc.createDataChannel('x');
    pc.onicecandidate = (e) => {
      if (!e || !e.candidate) { resolve(out); return; }
      const c = e.candidate.candidate || '';
      const m = c.match(/candidate:\d+ \d+ (udp|tcp) \d+ ([0-9a-f:.]+) \d+ typ (\w+)/i);
      if (m) {
        const ip = m[2], typ = (m[3] || '').toLowerCase();
        if (typ === 'host') out.local.push(ip); else out.public.push(ip);
      }
    };
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    setTimeout(() => resolve(out), 2500);
  } catch (e) { resolve(out); }
});
"""

JS_UA_CH = r"""
new Promise(async (resolve) => {
  const data = {
    ua: navigator.userAgent || null,
    brands: (navigator.userAgentData && navigator.userAgentData.brands) || [],
    platform: (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || null,
    fullVersionList: [],
    platformVersion: null,
    ch_present: !!navigator.userAgentData
  };
  try {
    if (navigator.userAgentData && navigator.userAgentData.getHighEntropyValues) {
      const v = await navigator.userAgentData.getHighEntropyValues(['fullVersionList','platformVersion']);
      data.fullVersionList = v.fullVersionList || [];
      data.platformVersion = v.platformVersion || null;
    }
  } catch(e){}
  resolve(data);
});
"""

JS_FP = r"""
(() => {
  function hash(s){let h=0;for(let i=0;i<s.length;i++){h=((h<<5)-h+s.charCodeAt(i))|0;}return ('00000000'+(h>>>0).toString(16)).slice(-8);}
  const c=document.createElement('canvas'); const ctx=c.getContext('2d');
  c.width=220; c.height=60; ctx.textBaseline='top'; ctx.font='14px Arial';
  ctx.fillStyle='#f0f'; ctx.fillRect(0,0,220,60);
  ctx.fillStyle='#0ff'; ctx.fillText('C4nvas_f1ngerprint', 4, 4);
  const canvasHash = hash(c.toDataURL());

  let webglVendor=null, webglRenderer=null;
  try{
    const gl = c.getContext('webgl') || c.getContext('experimental-webgl');
    if (gl) {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      webglVendor   = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
      webglRenderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
    }
  }catch(e){}

  let ftsErrors = 0;
  try { Function.prototype.toString.call(Object.getOwnPropertyDescriptor); } catch(e){ ftsErrors++; }
  try { const p=new Proxy(function(){},{}); Function.prototype.toString.call(p); } catch(e){ ftsErrors++; }
  try { (function f(){ 'use strict'; return f.caller; })(); } catch(e){ ftsErrors++; }

  return {canvasHash, webglVendor, webglRenderer, ftsErrors};
})();
"""

# ───────────── Parsing helpers ─────────────
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

def _all_ipv4(text: str) -> List[str]:
    ips = []
    for m in IPV4_RE.finditer(text or ""):
        ip = m.group(0)
        try:
            ipaddress.IPv4Address(ip)
            ips.append(ip)
        except Exception:
            continue
    return list(dict.fromkeys(ips))

def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except Exception:
        return False

def parse_browserleaks_ip(text: str) -> Optional[str]:
    ips = _all_ipv4(text)
    return ips[0] if ips else None

def parse_browserleaks_webrtc(text: str) -> Tuple[List[str], List[str]]:
    ips = _all_ipv4(text)
    local  = [ip for ip in ips if _is_private(ip)]
    public = [ip for ip in ips if not _is_private(ip)]
    return (list(dict.fromkeys(local)), list(dict.fromkeys(public)))

def parse_pixelscan_red_flags_from_text(text: str) -> Optional[int]:
    m = re.search(r"(red\s*flags?|красн\w*\s*флаг\w*)\D+(\d+)", text, re.IGNORECASE)
    return int(m.group(2)) if m else None

def parse_creepjs_lies_errors_from_text(text: str) -> Tuple[Optional[int], Optional[int], Optional[int]]:
    m_l = re.search(r"\blies?\b\D+?(\d+)", text, re.IGNORECASE)
    m_e = re.search(r"\berrors?\b\D+?(\d+)", text, re.IGNORECASE)
    lies = int(m_l.group(1)) if m_l else None
    errs = int(m_e.group(1)) if m_e else None
    anomalies = (lies or 0) + (errs or 0) if (lies is not None or errs is not None) else None
    return lies, errs, anomalies

# ───────────── устойчивое чтение страницы ─────────────
def robust_read(ws, url: str, selectors: List[str], wait_ms: int, retries: int) -> str:
    """
    Навигация + селекторы + fallback text; повтор с экспоненциальным бэкоффом.
    """
    attempt = 0
    last_text = ""
    while True:
        attempt += 1
        try:
            navigate(ws, url, wait_complete=NAV_TIMEOUT)
            txt = get_text_by_selectors(ws, selectors=selectors, timeout_sec=12.0)
            if not txt.strip():
                txt = get_inner_text(ws, wait_ms)
            if txt.strip():
                return txt
            last_text = txt
        except Exception as e:
            last_text = f"ERR:{e}"
        if attempt > retries:
            return last_text
        # backoff 0.5s, 1.5s, 3s … + jitter
        sleep_s = (0.5 * (2 ** (attempt-1))) + random.uniform(0, 0.4)
        time.sleep(sleep_s)

# ───────────── Проверки профиля ─────────────
def run_checks(debug_port: int) -> Dict[str, Any]:
    ws_url = get_page_ws_url(debug_port)
    ws = create_connection(ws_url, timeout=REQ_TIMEOUT)
    try:
        # UA/CH
        uach = _eval(ws, JS_UA_CH, await_promise=True) or {}
        ua = (uach.get("ua") or "")
        ch_present = bool(uach.get("ch_present"))
        major_ua = None
        m = re.search(r"Chrome/(\d+)", ua)
        if m:
            try: major_ua = int(m.group(1))
            except: major_ua = None
        major_ch = None
        for b in (uach.get("fullVersionList") or uach.get("brands") or []):
            name = (b.get("brand") or "").lower()
            if "chromium" in name or "google chrome" in name or "chrome" in name:
                v = str(b.get("version") or "")
                try:
                    major_ch = int(v.split(".")[0])
                except: pass
        ch_status = "present" if ch_present else "absent"
        ch_mismatch = bool(ch_present and major_ua and major_ch and major_ua != major_ch)

        # Canvas/WebGL/FTS
        fp = _eval(ws, JS_FP, await_promise=False) or {}
        canvas_hash    = fp.get("canvasHash")
        webgl_vendor   = fp.get("webglVendor")
        webgl_renderer = fp.get("webglRenderer")
        fts_errors     = int(fp.get("ftsErrors") or 0)

        # Local ICE
        webrtc = _eval(ws, JS_WEBRTC, await_promise=True) or {}
        ice_local  = list(dict.fromkeys(webrtc.get("local", [])))
        ice_public = list(dict.fromkeys(webrtc.get("public", [])))
        webrtc_local_leak = len(ice_local) > 0

        # Browserleaks IP
        bl_ip_text = robust_read(ws, "https://browserleaks.com/ip",
                                 selectors=["#content",".content","body"],
                                 wait_ms=EXTRA_WAIT, retries=RETRIES)
        bl_ip = parse_browserleaks_ip(bl_ip_text)

        # Browserleaks WebRTC
        bl_webrtc_text = robust_read(ws, "https://browserleaks.com/webrtc",
                                     selectors=["#webrtc","#content",".content","body"],
                                     wait_ms=EXTRA_WAIT, retries=RETRIES)
        bl_local_ips, bl_public_ips = parse_browserleaks_webrtc(bl_webrtc_text)

        # PixelScan
        ps_text = robust_read(ws, "https://pixelscan.net/",
                              selectors=["[class*='flag'][class*='red']","[class*='red'][class*='flag']",
                                         "[data-testid*='flag']","main","body"],
                              wait_ms=WAIT_PS, retries=RETRIES)
        pixelscan_red_flags = parse_pixelscan_red_flags_from_text(ps_text)

        # CreepJS
        cj_text = robust_read(ws, "https://abrahamjuliot.github.io/creepjs/",
                              selectors=["#fingerprint","#summary","main","body"],
                              wait_ms=WAIT_CJ, retries=RETRIES)
        creep_lies, creep_errors, creep_anomalies = parse_creepjs_lies_errors_from_text(cj_text)

        # HTTP IP (dup)
        http_ip = None
        try:
            navigate(ws, "https://httpbin.org/ip", wait_complete=NAV_TIMEOUT)
            body = _eval(ws, "document.body && document.body.innerText || ''", await_promise=False)
            http_ip = json.loads(body).get("origin")
        except Exception:
            pass

        return {
            "ua": ua,
            "major_ua": major_ua,
            "major_ch": major_ch,
            "ch_status": ch_status,
            "ch_mismatch": ch_mismatch,
            "canvas_hash": canvas_hash,
            "webgl_vendor": webgl_vendor,
            "webgl_renderer": webgl_renderer,
            "fts_errors": fts_errors,
            "webrtc_local_ips": ice_local,
            "webrtc_public_ips": ice_public,
            "webrtc_local_leak": webrtc_local_leak,
            "bl_ip_ip": bl_ip,
            "bl_webrtc_local_ips": bl_local_ips,
            "bl_webrtc_public_ips": bl_public_ips,
            "pixelscan_red_flags": pixelscan_red_flags,
            "creep_lies": creep_lies,
            "creep_errors": creep_errors,
            "creep_anomalies": creep_anomalies,
            "http_ip": http_ip,
        }
    finally:
        try: ws.close()
        except Exception: pass

# ───────────── Автосчёт рейтинга ─────────────
def compute_score(rows: List[Dict[str, Any]]) -> None:
    """
    Добавляет в каждый row:
      - final_score (0..100)
      - penalties_breakdown (dict JSON)
    и применяет штраф за дубликаты Canvas в когорте.
    """
    # Подготовка: частоты Canvas
    freq: Dict[str,int] = {}
    for r in rows:
        ch = (r.get("canvas_hash") or "").strip()
        if ch:
            freq[ch] = freq.get(ch, 0) + 1

    for r in rows:
        score = 100
        reasons = {}

        # 1) WebRTC local leak
        if r.get("webrtc_local_leak"):
            score -= 30; reasons["webrtc_local_leak"] = -30

        # 2) IP mismatch (HTTP vs BL vs BL WebRTC public)
        http_ip = (r.get("http_ip") or "").strip()
        bl_ip   = (r.get("bl_ip_ip") or "").strip()
        bl_pub  = (r.get("bl_webrtc_public_ips") or [])
        ip_set = set([ip for ip in [http_ip, bl_ip] if ip])
        ip_set.update([ip for ip in bl_pub if ip])
        if len(ip_set) > 1:
            score -= 20; reasons["ip_inconsistency"] = -20

        # 3) CH mismatch / absent
        ch_status = (r.get("ch_status") or "absent")
        if ch_status == "present":
            if r.get("ch_mismatch"):
                score -= 20; reasons["ch_mismatch"] = -20
        else:
            score -= 5; reasons["ch_absent"] = -5

        # 4) PixelScan red flags
        rf = r.get("pixelscan_red_flags")
        if isinstance(rf, int):
            pen = -5 * min(5, max(0, rf))  # до -25
            score += pen; 
            if pen: reasons["pixelscan_red_flags"] = pen
        else:
            # нет данных → мягкий штраф
            score -= 5; reasons["pixelscan_missing"] = -5

        # 5) CreepJS anomalies (lies + errors)
        anom = r.get("creep_anomalies")
        if isinstance(anom, int):
            pen = -3 * min(10, max(0, anom))  # до -30
            score += pen
            if pen: reasons["creepjs_anomalies"] = pen
        else:
            score -= 5; reasons["creepjs_missing"] = -5

        # 6) FTS errors
        fts = r.get("fts_errors") or 0
        pen = -2 * min(5, max(0, int(fts)))  # до -10
        score += pen
        if pen: reasons["fts_errors"] = pen

        # 7) WebGL missing
        if not (r.get("webgl_vendor") or r.get("webgl_renderer")):
            score -= 5; reasons["webgl_missing"] = -5

        # 8) Start speed
        start_s = float(r.get("start_duration_sec") or 0.0)
        if start_s > 20: score -= 15; reasons["slow_start_20+"] = -15
        elif start_s > 12: score -= 8; reasons["slow_start_12+"] = -8
        elif start_s > 8: score -= 3; reasons["slow_start_8+"] = -3

        # 9) Canvas duplicates in cohort
        ch = (r.get("canvas_hash") or "").strip()
        if ch and freq.get(ch,0) > 1:
            # штраф за повтор (для всех, кроме первого; приближённо)
            dup_pen = -3
            score += dup_pen; reasons["canvas_duplicate"] = dup_pen

        # clamp
        score = int(max(0, min(100, score)))
        r["final_score"] = score
        r["penalties_breakdown"] = json.dumps(reasons, ensure_ascii=False)

# ───────────── Отчёт MD ─────────────
def write_markdown(rows: List[Dict[str, Any]]) -> None:
    rows_sorted = sorted(rows, key=lambda x: x.get("final_score",0), reverse=True)
    lines = []
    lines.append("# Octo fingerprint audit — summary\n")
    lines.append("| Rank | Title | Score | IP | WebRTC leak | CH | PixelScan | CreepJS (anom) | Canvas | WebGL | Start s |")
    lines.append("|---:|---|---:|---|---|---|---:|---:|---|---|---:|")
    for i, r in enumerate(rows_sorted, 1):
        title = r.get("title","")
        score = r.get("final_score","")
        ip = r.get("bl_ip_ip") or r.get("http_ip") or ""
        leak = "yes" if r.get("webrtc_local_leak") else "no"
        chst = ("CH ok" if (r.get("ch_status")=="present" and not r.get("ch_mismatch")) 
                else ("CH mismatch" if r.get("ch_mismatch") else "CH absent"))
        ps = r.get("pixelscan_red_flags")
        cj = r.get("creep_anomalies")
        canv = r.get("canvas_hash") or ""
        webgl = (r.get("webgl_vendor") or "")[:12] + ("/" + (r.get("webgl_renderer") or "")[:12] if r.get("webgl_renderer") else "")
        start = r.get("start_duration_sec")
        lines.append(f"| {i} | {title} | {score} | {ip} | {leak} | {chst} | {ps if ps is not None else '—'} | {cj if cj is not None else '—'} | {canv} | {webgl or '—'} | {start} |")
    lines.append("\n**Notes:** score=100 − penalties. Основные штрафы: WebRTC-утечки (−30), IP-несостыковки (−20), CH-рассинхрон (−20), PixelScan (−5/флаг, до −25), CreepJS (−3/аномалию, до −30), FTS (−2/шт, до −10), пустой WebGL (−5), медленный старт (до −15), дубликат Canvas (−3). Отсутствие данных по PixelScan/CreepJS даёт мягкий штраф −5 за каждый сервис.")
    with open("octo_check_report.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

# ───────────── Main ─────────────
def main():
    print("🔗 Подключение к Octo (облако)…")
    try:
        profiles = list_profiles(ARGS.tag_filter or None)
    except requests.HTTPError as e:
        msg = getattr(e, "response", None) and e.response.text
        sys.exit(f"⛔ Ошибка запроса профилей (облако): {e}\n{msg or ''}")
    except Exception as e:
        sys.exit(f"⛔ Не удалось получить список профилей: {e}")

    if not profiles:
        print("ℹ️ Профили не найдены.")
        return

    print(f"Найдено профилей: {len(profiles)}" + (f" (фильтр: {ARGS.tag_filter})" if ARGS.tag_filter else ""))

    results: List[Dict[str, Any]] = []

    for i, p in enumerate(profiles, 1):
        uuid  = p.get("uuid") or p.get("id") or ""
        title = p.get("title") or p.get("name") or ""
        if not uuid:
            continue

        print(f"\n▶️  [{i}/{len(profiles)}] Старт профиля: {title} ({uuid})")
        t0 = time.time()
        try:
            debug_port = start_profile(uuid, headless=ARGS.headless)
        except requests.HTTPError as e:
            print(f"⛔ Ошибка старта: {e} — {(getattr(e, 'response', None) and e.response.text) or ''}")
            continue
        except Exception as e:
            print(f"⛔ Не удалось запустить профиль: {e}")
            continue

        start_duration = time.time() - t0
        print(f"⏱  Время старта: {start_duration:.2f} с (debug_port={debug_port})")

        try:
            checks = run_checks(debug_port)
        except Exception as e:
            print(f"⛔ Ошибка во время проверок: {e}")
            checks = {}
        finally:
            stop_profile(uuid)

        row = {"uuid": uuid, "title": title, "start_duration_sec": round(start_duration, 2), **checks}
        results.append(row)
        print(f"✅ {title}: BL_IP={row.get('bl_ip_ip')} | CH={row.get('ch_status')}/mismatch={row.get('ch_mismatch')} | "
              f"PS={row.get('pixelscan_red_flags')} | CJ_anom={row.get('creep_anomalies')} | WebRTC_leak={row.get('webrtc_local_leak')}")

    if results:
        # подсчёт рейтинга
        compute_score(results)

        fields = list(results[0].keys())
        # упорядочим столбцы: score и penalties в конец
        for extra in ["final_score","penalties_breakdown"]:
            if extra not in fields: fields.append(extra)

        with open("octo_check_results.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=fields); w.writeheader(); w.writerows(results)
        with open("octo_check_results.json", "w", encoding="utf-8") as fh:
            json.dump(results, fh, ensure_ascii=False, indent=2)

        write_markdown(results)
        print("\n📄 Сохранено: octo_check_results.csv, octo_check_results.json, octo_check_report.md")

    print("\n🏁 Готово.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n⏹ Прервано пользователем.")
