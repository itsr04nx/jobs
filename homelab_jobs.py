#!/usr/bin/env python3
"""homelab-jobs: Unified Scheduled Job Monitor, Control Plane & Audit Trail.

Discovers systemd timers/services, system cron entries, and internal app
background loops; allows admins to inspect journal logs, trigger manual runs,
and pause/resume schedules with immutable SQLite audit logging.
"""

from __future__ import annotations

import datetime
import html
import json
import logging
import os
import re
import sqlite3
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("homelab-jobs")

HOST = os.getenv("JOBS_BIND_HOST", "0.0.0.0")
PORT = int(os.getenv("JOBS_PORT", "17172"))
DB_PATH = os.getenv("JOBS_DB_PATH", "/home/ubuntu/Workspace/jobs/data/jobs.db")
GATEWAY_HEALTH_URL = os.getenv("GATEWAY_HEALTH_URL", "http://127.0.0.1:8080/health")
TRUSTED_PEERS = {"127.0.0.1", "::1", "172.18.0.4", "172.30.0.2"}

UNIT_NAME_RE = re.compile(r"^[a-zA-Z0-9_.@-]+\.(timer|service)$")
CUSTOM_PREFIXES = (
    "a1-",
    "dnsexit-",
    "homelab-",
    "mailstack-",
    "opencode-",
    "openhands-",
    "paperclip-",
    "workspace-",
)
ALLOWED_SYSTEM_TIMERS = {
    "certbot.timer",
    "logrotate.timer",
    "fstrim.timer",
    "e2scrub_all.timer",
    "sysstat-collect.timer",
    "sysstat-summary.timer",
    "apt-daily.timer",
    "apt-daily-upgrade.timer",
    "dpkg-db-backup.timer",
    "systemd-tmpfiles-clean.timer",
}

_db_lock = threading.Lock()


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with _db_lock:
        conn = _db()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS job_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    job_id TEXT NOT NULL,
                    prev_state TEXT DEFAULT '',
                    new_state TEXT DEFAULT '',
                    client_ip TEXT DEFAULT '',
                    result TEXT NOT NULL,
                    detail TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_job_audit_ts ON job_audit(ts DESC);
                CREATE INDEX IF NOT EXISTS idx_job_audit_job ON job_audit(job_id, ts DESC);

                CREATE TABLE IF NOT EXISTS job_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    job_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    status TEXT NOT NULL,
                    exit_code INTEGER,
                    duration_ms INTEGER,
                    trigger_source TEXT DEFAULT 'schedule',
                    actor TEXT DEFAULT 'system',
                    summary TEXT DEFAULT ''
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_job_runs_uniq ON job_runs(job_id, ts);
                CREATE INDEX IF NOT EXISTS idx_job_runs_ts ON job_runs(ts DESC);

                CREATE TABLE IF NOT EXISTS app_loops (
                    job_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    source TEXT NOT NULL,
                    schedule TEXT NOT NULL,
                    description TEXT DEFAULT '',
                    last_run_ts INTEGER DEFAULT 0,
                    last_status TEXT DEFAULT 'unknown',
                    duration_ms INTEGER DEFAULT 0,
                    detail TEXT DEFAULT '',
                    updated_ts INTEGER DEFAULT 0
                );
                """
            )
            conn.commit()
        finally:
            conn.close()


def record_audit(
    actor: str,
    action: str,
    job_id: str,
    prev_state: str = "",
    new_state: str = "",
    client_ip: str = "",
    result: str = "ok",
    detail: str = "",
) -> None:
    with _db_lock:
        conn = _db()
        try:
            conn.execute(
                """
                INSERT INTO job_audit (ts, actor, action, job_id, prev_state, new_state, client_ip, result, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(time.time()),
                    actor[:128],
                    action[:64],
                    job_id[:128],
                    prev_state[:128],
                    new_state[:128],
                    client_ip[:64],
                    result[:32],
                    detail[:500],
                ),
            )
            conn.commit()
        finally:
            conn.close()


def record_run_snapshot(
    ts: int,
    job_id: str,
    kind: str,
    status: str,
    exit_code: Optional[int],
    duration_ms: Optional[int],
    trigger_source: str = "schedule",
    actor: str = "system",
    summary: str = "",
) -> None:
    if ts <= 0:
        return
    with _db_lock:
        conn = _db()
        try:
            conn.execute(
                """
                INSERT OR IGNORE INTO job_runs
                    (ts, job_id, kind, status, exit_code, duration_ms, trigger_source, actor, summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, job_id, kind, status, exit_code, duration_ms, trigger_source, actor, summary[:400]),
            )
            conn.commit()
        finally:
            conn.close()


def _run_cmd(args: List[str], timeout: float = 8.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _parse_systemd_ts(raw: str) -> int:
    raw = (raw or "").strip()
    if not raw or raw in ("n/a", "0", "-"):
        return 0
    for fmt in ("%a %Y-%m-%d %H:%M:%S %Z", "%Y-%m-%d %H:%M:%S %Z"):
        try:
            dt = datetime.datetime.strptime(raw, fmt)
            return int(dt.replace(tzinfo=datetime.timezone.utc).timestamp())
        except ValueError:
            continue
    return 0


def _classify_timer(unit: str, fragment_path: str) -> str:
    if unit.startswith(CUSTOM_PREFIXES) or fragment_path.startswith("/etc/systemd/system/"):
        return "homelab"
    return "system"


def _is_controllable_timer(timer_unit: str, fragment_path: str) -> bool:
    if not UNIT_NAME_RE.match(timer_unit) or not timer_unit.endswith(".timer"):
        return False
    return (
        timer_unit.startswith(CUSTOM_PREFIXES)
        or fragment_path.startswith("/etc/systemd/system/")
        or timer_unit in ALLOWED_SYSTEM_TIMERS
    )


def _parse_show_blocks(output: str) -> Dict[str, Dict[str, str]]:
    blocks: Dict[str, Dict[str, str]] = {}
    cur: Dict[str, str] = {}
    for line in output.splitlines():
        if not line.strip():
            if cur.get("Id"):
                blocks[cur["Id"]] = cur
            cur = {}
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip()] = v.strip()
    if cur.get("Id"):
        blocks[cur["Id"]] = cur
    return blocks


_TIMERS_CACHE: Dict[str, Any] = {"ts": 0.0, "data": []}
_TIMERS_TTL = float(os.environ.get("JOBS_TIMERS_TTL", "10"))
_TIMERS_LOCK = threading.Lock()


def invalidate_timers_cache() -> None:
    """Drop the cached timer list after a control action."""
    with _TIMERS_LOCK:
        _TIMERS_CACHE["ts"] = 0.0
        _TIMERS_CACHE["data"] = []


def discover_systemd_timers(force: bool = False) -> List[Dict[str, Any]]:
    """Cached timer discovery.

    Each call runs four systemctl commands. A 10 second cache keeps page
    views fast while staying fresh enough for a monitor.
    """
    now = time.time()
    if not force:
        with _TIMERS_LOCK:
            if _TIMERS_CACHE["data"] and now - _TIMERS_CACHE["ts"] < _TIMERS_TTL:
                return _TIMERS_CACHE["data"]
    data = _discover_systemd_timers_uncached()
    with _TIMERS_LOCK:
        _TIMERS_CACHE["ts"] = time.time()
        _TIMERS_CACHE["data"] = data
    return data


def _discover_systemd_timers_uncached() -> List[Dict[str, Any]]:
    uf_proc = _run_cmd(["systemctl", "list-unit-files", "--type=timer", "--output=json", "--no-pager"])
    unit_files: Dict[str, str] = {}
    if uf_proc.returncode == 0 and uf_proc.stdout.strip():
        try:
            for item in json.loads(uf_proc.stdout):
                u = item.get("unit_file", "")
                if u:
                    unit_files[u] = item.get("state", "unknown")
        except Exception as exc:
            log.warning("failed parsing list-unit-files: %s", exc)

    lt_proc = _run_cmd(["systemctl", "list-timers", "--all", "--output=json", "--no-pager"])
    live_timers: Dict[str, Dict[str, Any]] = {}
    if lt_proc.returncode == 0 and lt_proc.stdout.strip():
        try:
            for item in json.loads(lt_proc.stdout):
                u = item.get("unit", "")
                if u:
                    live_timers[u] = item
        except Exception as exc:
            log.warning("failed parsing list-timers: %s", exc)

    all_timers = sorted(u for u in (set(unit_files.keys()) | set(live_timers.keys())) if not u.endswith('@.timer'))
    if not all_timers:
        return []

    timer_show = _run_cmd(
        [
            "systemctl",
            "show",
            *all_timers,
            "-p",
            "Id,Description,ActiveState,SubState,UnitFileState,FragmentPath,Triggers",
            "--no-pager",
        ],
        timeout=12.0,
    )
    timer_meta = _parse_show_blocks(timer_show.stdout)

    paired_services: List[str] = []
    for t in all_timers:
        svc = (live_timers.get(t, {}).get("activates") or timer_meta.get(t, {}).get("Triggers") or "").strip()
        if not svc:
            svc = t[:-6] + ".service"
        if svc and not svc.endswith('@.service') and svc not in paired_services:
            paired_services.append(svc)

    svc_show = _run_cmd(
        [
            "systemctl",
            "show",
            *paired_services,
            "-p",
            "Id,Description,ActiveState,SubState,Result,ExecMainStatus,ExecMainStartTimestamp,ExecMainExitTimestamp,ExecStart",
            "--no-pager",
        ],
        timeout=12.0,
    )
    svc_meta = _parse_show_blocks(svc_show.stdout)

    results: List[Dict[str, Any]] = []
    for t in all_timers:
        tm = timer_meta.get(t, {})
        lt = live_timers.get(t, {})
        svc_name = (lt.get("activates") or tm.get("Triggers") or (t[:-6] + ".service")).strip()
        sm = svc_meta.get(svc_name, {})

        frag = tm.get("FragmentPath", "")
        category = _classify_timer(t, frag)
        unit_state = tm.get("UnitFileState") or unit_files.get(t, "unknown")
        active_state = tm.get("ActiveState", "inactive")
        sub_state = tm.get("SubState", "dead")

        last_us = lt.get("last") or 0
        next_us = lt.get("next") or 0
        last_ts = int(last_us / 1_000_000) if last_us else _parse_systemd_ts(sm.get("ExecMainStartTimestamp", ""))
        next_ts = int(next_us / 1_000_000) if next_us else 0

        start_ts = _parse_systemd_ts(sm.get("ExecMainStartTimestamp", ""))
        exit_ts = _parse_systemd_ts(sm.get("ExecMainExitTimestamp", ""))
        duration_ms = max(0, (exit_ts - start_ts) * 1000) if (start_ts and exit_ts and exit_ts >= start_ts) else None

        svc_result = sm.get("Result", "")
        exit_code_raw = sm.get("ExecMainStatus", "")
        exit_code = int(exit_code_raw) if exit_code_raw.lstrip("-").isdigit() else None
        svc_active = sm.get("ActiveState", "inactive")

        if svc_active in ("activating", "active"):
            health = "running"
        elif unit_state in ("disabled", "masked") or active_state != "active":
            health = "paused"
        elif svc_result in ("", "success") and (exit_code is None or exit_code == 0):
            health = "ok"
        else:
            health = "failed"

        exec_raw = sm.get("ExecStart", "")
        exec_path = ""
        m = re.search(r"path=([^;\s]+)", exec_raw)
        if m:
            exec_path = m.group(1)

        controllable = _is_controllable_timer(t, frag)
        results.append(
            {
                "id": t,
                "service_unit": svc_name,
                "kind": "systemd_timer",
                "category": category,
                "description": tm.get("Description") or sm.get("Description") or t,
                "unit_state": unit_state,
                "active_state": active_state,
                "sub_state": sub_state,
                "service_state": svc_active,
                "service_result": svc_result or "never-run",
                "exit_code": exit_code,
                "health": health,
                "last_run_ts": last_ts,
                "next_run_ts": next_ts,
                "duration_ms": duration_ms,
                "exec_path": exec_path,
                "fragment_path": frag,
                "controllable": controllable,
            }
        )

    results.sort(key=lambda x: (0 if x["category"] == "homelab" else 1, x["id"]))
    return results


def discover_cron_jobs() -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    files = ["/etc/crontab"]
    cron_d = "/etc/cron.d"
    if os.path.isdir(cron_d):
        for name in sorted(os.listdir(cron_d)):
            if name.startswith("."):
                continue
            files.append(os.path.join(cron_d, name))

    for path in files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for idx, line in enumerate(f, 1):
                    s = line.strip()
                    if not s or s.startswith("#") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", s):
                        continue
                    parts = s.split(None, 6)
                    if len(parts) < 7:
                        continue
                    sched = " ".join(parts[:5])
                    user = parts[5]
                    cmd = parts[6]
                    guarded = "test -x /usr/bin/certbot -a \\! -d /run/systemd/system" in cmd or "test -e /run/systemd/system ||" in cmd
                    entries.append(
                        {
                            "id": f"{os.path.basename(path)}:{idx}",
                            "source": path,
                            "schedule": sched,
                            "user": user,
                            "command": cmd,
                            "note": "Skipped when systemd is active" if guarded else "Active cron rule",
                            "guarded_by_systemd": guarded,
                        }
                    )
        except OSError:
            continue

    for folder in ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"):
        if not os.path.isdir(folder):
            continue
        cadence = os.path.basename(folder).replace("cron.", "")
        for name in sorted(os.listdir(folder)):
            if name.startswith(".") or name == ".placeholder":
                continue
            full = os.path.join(folder, name)
            if os.path.isfile(full):
                entries.append(
                    {
                        "id": f"{os.path.basename(folder)}/{name}",
                        "source": full,
                        "schedule": f"@{cadence}",
                        "user": "root",
                        "command": full,
                        "note": "run-parts script",
                        "guarded_by_systemd": False,
                    }
                )
    return entries


def poll_gateway_loops() -> List[Dict[str, Any]]:
    now = int(time.time())
    try:
        with urllib.request.urlopen(GATEWAY_HEALTH_URL, timeout=2.5) as r:
            data = json.loads(r.read().decode("utf-8"))
        for item in data.get("loops") or []:
            jid = item.get("job_id")
            if not jid:
                continue
            with _db_lock:
                conn = _db()
                try:
                    conn.execute(
                        """
                        INSERT INTO app_loops (job_id, title, source, schedule, description, last_run_ts, last_status, duration_ms, detail, updated_ts)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(job_id) DO UPDATE SET
                            title=excluded.title,
                            source=excluded.source,
                            schedule=excluded.schedule,
                            description=excluded.description,
                            last_run_ts=excluded.last_run_ts,
                            last_status=excluded.last_status,
                            duration_ms=excluded.duration_ms,
                            detail=excluded.detail,
                            updated_ts=excluded.updated_ts
                        """,
                        (
                            jid,
                            item.get("title", jid),
                            item.get("source", "browser-gateway"),
                            item.get("schedule", ""),
                            item.get("description", ""),
                            int(item.get("last_run_ts") or 0),
                            item.get("last_status", "ok"),
                            int(item.get("duration_ms") or 0),
                            item.get("detail", ""),
                            now,
                        ),
                    )
                    conn.commit()
                finally:
                    conn.close()
    except Exception as exc:
        log.debug("gateway health poll skipped: %s", exc)

    with _db_lock:
        conn = _db()
        try:
            rows = conn.execute("SELECT * FROM app_loops ORDER BY job_id ASC").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def snapshot_collector_loop() -> None:
    while True:
        try:
            timers = discover_systemd_timers()
            for t in timers:
                if t["category"] == "homelab" and t["last_run_ts"] > 0:
                    record_run_snapshot(
                        ts=t["last_run_ts"],
                        job_id=t["id"],
                        kind="systemd_timer",
                        status=t["health"],
                        exit_code=t["exit_code"],
                        duration_ms=t["duration_ms"],
                        trigger_source="schedule",
                        actor="systemd",
                        summary=f"result={t['service_result']} exit={t['exit_code']}",
                    )
            poll_gateway_loops()
        except Exception as exc:
            log.warning("snapshot collector error: %s", exc)
        time.sleep(60)


def get_journal_logs(timer_unit: str, lines: int = 120) -> Dict[str, Any]:
    timers = {t["id"]: t for t in discover_systemd_timers()}
    info = timers.get(timer_unit)
    if not info:
        return {"ok": False, "error": "Unknown unit"}
    svc_unit = info["service_unit"]
    lines = max(10, min(lines, 400))
    proc = _run_cmd(
        [
            "journalctl",
            "-u",
            svc_unit,
            "-u",
            timer_unit,
            "-n",
            str(lines),
            "--no-pager",
            "-o",
            "short-iso",
        ],
        timeout=8.0,
    )
    return {
        "ok": True,
        "unit": timer_unit,
        "service_unit": svc_unit,
        "logs": proc.stdout or proc.stderr or "(no journal entries yet)",
        "info": info,
    }


def control_timer(timer_unit: str, action: str, actor: str, client_ip: str) -> Dict[str, Any]:
    timers = {t["id"]: t for t in discover_systemd_timers()}
    info = timers.get(timer_unit)
    if not info:
        return {"ok": False, "status_code": 404, "error": "Timer not found"}
    if not info["controllable"]:
        record_audit(actor, action, timer_unit, info["unit_state"], info["unit_state"], client_ip, "denied", "non-controllable OS unit")
        return {"ok": False, "status_code": 403, "error": "OS-managed unit is read-only"}

    svc_unit = info["service_unit"]
    prev_state = f"{info['unit_state']}/{info['active_state']}"

    if action == "run":
        t0 = time.perf_counter()
        proc = _run_cmd(["systemctl", "start", svc_unit], timeout=60.0)
        dur = round((time.perf_counter() - t0) * 1000)
        ok = proc.returncode == 0
        detail = (proc.stderr or proc.stdout or "").strip() or ("Completed" if ok else f"rc={proc.returncode}")
        record_audit(actor, "run_now", timer_unit, prev_state, "triggered", client_ip, "ok" if ok else "error", detail)
        record_run_snapshot(int(time.time()), timer_unit, "systemd_timer", "ok" if ok else "failed", proc.returncode, dur, "manual", actor, detail)
        invalidate_timers_cache()
        return {"ok": ok, "status_code": 200 if ok else 500, "detail": detail, "duration_ms": dur}

    if action == "disable":
        proc = _run_cmd(["systemctl", "disable", "--now", timer_unit], timeout=15.0)
        ok = proc.returncode == 0
        detail = (proc.stderr or proc.stdout or "").strip() or "Paused timer"
        record_audit(actor, "pause_timer", timer_unit, prev_state, "disabled/inactive", client_ip, "ok" if ok else "error", detail)
        invalidate_timers_cache()
        return {"ok": ok, "status_code": 200 if ok else 500, "detail": detail}

    if action == "enable":
        proc = _run_cmd(["systemctl", "enable", "--now", timer_unit], timeout=15.0)
        ok = proc.returncode == 0
        detail = (proc.stderr or proc.stdout or "").strip() or "Resumed timer"
        record_audit(actor, "resume_timer", timer_unit, prev_state, "enabled/active", client_ip, "ok" if ok else "error", detail)
        invalidate_timers_cache()
        return {"ok": ok, "status_code": 200 if ok else 500, "detail": detail}

    return {"ok": False, "status_code": 400, "error": "Unsupported action"}


def build_health_payload() -> Dict[str, Any]:
    timers = discover_systemd_timers()
    homelab = [t for t in timers if t["category"] == "homelab"]
    failed = [t["id"] for t in homelab if t["health"] == "failed"]
    paused = [t["id"] for t in homelab if t["health"] == "paused"]
    loops = poll_gateway_loops()
    failed_loops = [l["job_id"] for l in loops if l.get("last_status") not in ("ok", "running", "unknown")]
    ok = (len(failed) == 0) and (len(failed_loops) == 0)
    return {
        "ok": ok,
        "homelab_timers": len(homelab),
        "total_timers": len(timers),
        "failed_homelab_timers": failed,
        "paused_homelab_timers": paused,
        "failed_loops": failed_loops,
        "timestamp": int(time.time()),
    }


def query_audit_and_runs(limit: int = 120) -> Dict[str, Any]:
    with _db_lock:
        conn = _db()
        try:
            audit = [dict(r) for r in conn.execute("SELECT * FROM job_audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]
            runs = [dict(r) for r in conn.execute("SELECT * FROM job_runs ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()]
            return {"audit": audit, "runs": runs}
        finally:
            conn.close()


DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Scheduled Jobs &amp; Audit | Rohan Run Place</title>
<link rel="icon" type="image/png" sizes="32x32" href="https://ui.rohan.run.place/brand/assets/jobs/favicon-32.png">
  <link rel="icon" type="image/x-icon" href="https://ui.rohan.run.place/brand/assets/jobs/favicon.ico">
  <link rel="apple-touch-icon" sizes="180x180" href="https://ui.rohan.run.place/brand/assets/jobs/apple-touch-icon.png">
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui.css?v=20261223_global2">
  <script>(function(){try{var c=document.cookie,s=c.indexOf("rui_theme=dark")!==-1?"dark":c.indexOf("rui_theme=light")!==-1?"light":localStorage.getItem("rui-theme"),t=(s==="dark"||s==="light")?s:(window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");document.documentElement.setAttribute("data-theme",t);}catch(e){}})();</script>
<script src="https://ui.rohan.run.place/run-ui.js?v=20261223_global2" defer></script>
<link rel="stylesheet" href="https://ui.rohan.run.place/run-ui-loader.css?v=20261219">
<script src="https://ui.rohan.run.place/run-ui-loader.js?v=20261219" defer></script>
<style>
  .jobs-kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:14px; margin-bottom:20px; }
  .jobs-kpi { background:var(--rui-surface,#fff); border:1px solid var(--rui-border,#e2e8f0); border-radius:var(--rui-radius-lg,12px); padding:16px 18px; }
  .jobs-kpi-label { font-size:.72rem; font-weight:700; text-transform:uppercase; letter-spacing:.06em; color:var(--rui-muted,#64748b); }
  .jobs-kpi-val { font-size:1.7rem; font-weight:800; color:var(--rui-text,#0f172a); margin-top:4px; line-height:1.1; }
  .jobs-kpi-sub { font-size:.78rem; color:var(--rui-muted,#64748b); margin-top:4px; }
  .jobs-tabs { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:16px; }
  .jobs-tab { border:1px solid var(--rui-border,#e2e8f0); background:#fff; color:#475569; border-radius:999px; padding:7px 14px; font-size:.82rem; font-weight:600; cursor:pointer; }
  .jobs-tab.active { background:#2563eb; border-color:#2563eb; color:#fff; }
  .jobs-mono { font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; font-size:.78rem; }
  .rui-icon-actions { display:inline-flex; align-items:center; gap:4px; flex-wrap:nowrap; }
  .rui-icon-btn { display:inline-flex; align-items:center; justify-content:center; width:30px; height:30px; padding:0; border:none !important; background:transparent !important; border-radius:6px; color:var(--rui-text-secondary,#475569); cursor:pointer; text-decoration:none; transition:background-color .15s ease, color .15s ease; }
  .rui-icon-btn:hover { background:var(--rui-surface-subtle,#f1f5f9) !important; color:var(--rui-text,#0f172a); }
  .rui-icon-btn svg { width:16px; height:16px; display:block; flex-shrink:0; }
  .rui-icon-btn-primary { color:#2563eb; }
  .rui-icon-btn-primary:hover { background:#eff6ff !important; color:#1d4ed8; }
  .rui-icon-btn-success { color:#16a34a; }
  .rui-icon-btn-success:hover { background:#f0fdf4 !important; color:#15803d; }
  .rui-icon-btn-danger { color:#dc2626; }
  .rui-icon-btn-danger:hover { background:#fef2f2 !important; color:#b91c1c; }
  .rui-icon-btn-nav { color:rgba(255,255,255,.9); }
  .rui-icon-btn-nav:hover { background:rgba(255,255,255,.16) !important; color:#ffffff; }
  .jobs-actions { display:flex; gap:6px; flex-wrap:wrap; }
  .jobs-modal { position:fixed; inset:0; z-index:999; display:none; align-items:center; justify-content:center; padding:20px; background:rgba(15,23,42,.45); backdrop-filter:blur(2px); }
  .jobs-modal.open { display:flex; }
  .jobs-modal-card { width:100%; max-width:860px; max-height:85vh; display:flex; flex-direction:column; background:#fff; border:1px solid #e2e8f0; border-radius:14px; box-shadow:0 24px 60px rgba(15,23,42,.22); overflow:hidden; }
  .jobs-modal-head { display:flex; align-items:center; justify-content:space-between; padding:16px 20px; border-bottom:1px solid #e2e8f0; }
  .jobs-modal-body { padding:16px 20px; overflow:auto; background:#0f172a; color:#e2e8f0; font-family:ui-monospace,monospace; font-size:.78rem; line-height:1.5; white-space:pre-wrap; }

  /* Matte Black Fix v2 — jobs */
  html[data-theme="dark"] .jobs-modal { background: var(--rui-backdrop, rgba(0,0,0,0.78)) !important; }
  html[data-theme="dark"] .jobs-modal-card {
    background: var(--rui-surface, #0c0c10) !important;
    border-color: var(--rui-border, #22222c) !important;
    color: var(--rui-text, #f4f4f6) !important;
    box-shadow: var(--rui-shadow-md) !important;
  }
  html[data-theme="dark"] .jobs-modal-head {
    background: var(--rui-surface-subtle, #141419) !important;
    border-bottom-color: var(--rui-border, #22222c) !important;
    color: var(--rui-text, #f4f4f6) !important;
  }
  html[data-theme="dark"] .jobs-modal-head h2,
  html[data-theme="dark"] .jobs-modal-head h3,
  html[data-theme="dark"] .jobs-modal-head strong,
  html[data-theme="dark"] .jobs-modal-head div {
    color: var(--rui-text, #f4f4f6) !important;
  }
  html[data-theme="dark"] .jobs-modal-body {
    background: var(--rui-code-bg, #09090c) !important;
    color: var(--rui-text, #f4f4f6) !important;
  }
  html[data-theme="dark"] .jobs-tab {
    background: var(--rui-surface, #0c0c10) !important;
    border-color: var(--rui-border, #22222c) !important;
    color: var(--rui-text-secondary, #c2c2cc) !important;
  }
  html[data-theme="dark"] .jobs-tab.active {
    background: var(--rui-primary-soft, rgba(59,130,246,0.14)) !important;
    border-color: var(--rui-primary-border, rgba(96,165,250,0.3)) !important;
    color: var(--rui-primary-hover, #60a5fa) !important;
  }

    .rui-navbar-brand .rui-theme-toggle { background: rgba(255,255,255,0.14); border: 1px solid rgba(255,255,255,0.28); color: #fff; }
    .rui-navbar-brand .rui-theme-toggle:hover { background: rgba(255,255,255,0.24); color: #fff; }
    html[data-theme="dark"] .rui-navbar-brand .rui-theme-toggle { background: #141419; border-color: #22222c; color: #f4f4f6; }
    html[data-theme="dark"] .rui-icon-btn-primary:hover { background: rgba(59,130,246,0.18) !important; color: #93c5fd !important; }
    html[data-theme="dark"] .rui-icon-btn-success:hover { background: rgba(34,197,94,0.18) !important; color: #86efac !important; }
    html[data-theme="dark"] .rui-icon-btn-danger:hover { background: rgba(239,68,68,0.18) !important; color: #fca5a5 !important; }
    html[data-theme="dark"] .jobs-kpi { background: #0c0c10 !important; border-color: #22222c !important; }
    html[data-theme="dark"] .jobs-kpi-val { color: #f4f4f6 !important; }
    html[data-theme="dark"] .jobs-tab.active { background: #2563eb !important; border-color: #3b82f6 !important; color: #ffffff !important; }
    html[data-theme="dark"] .rui-badge-success { background: rgba(34,197,94,0.16) !important; color: #86efac !important; }
    html[data-theme="dark"] .rui-badge-danger { background: rgba(239,68,68,0.16) !important; color: #fca5a5 !important; }
    html[data-theme="dark"] .rui-badge-warning { background: rgba(245,158,11,0.16) !important; color: #fcd34d !important; }
    html[data-theme="dark"] .rui-badge-primary { background: rgba(59,130,246,0.16) !important; color: #93c5fd !important; }
    html[data-theme="dark"] .rui-badge-neutral { background: #1a1a22 !important; color: #d4d4dc !important; }
</style>
</head>
<body class="rui-page">
  <header class="rui-navbar rui-navbar-brand">
    <a class="rui-brand" href="/">
      <div class="rui-brand-logo" style="background:transparent!important;border:none!important;padding:0!important;box-shadow:none!important;width:34px;height:34px;"><img src="https://ui.rohan.run.place/brand/assets/jobs/icon-128.png" width="34" height="34" alt="" style="display:block;width:34px;height:34px;object-fit:contain;" /></div>
      <div>
        <div class="rui-brand-title">Scheduled Jobs &amp; Audit</div>
        <div class="rui-brand-sub"><span class="rui-dot rui-dot-success"></span> Internal Control Plane</div>
      </div>
    </a>
    <div class="rui-nav-actions rui-icon-actions">
      <a class="rui-user-badge" href="https://auth.rohan.run.place/whoami" data-rui-user-badge><img class="rui-avatar-img" src="https://auth.rohan.run.place/whoami/avatar" alt="__USER__"><div><div class="rui-user-name">__USER__</div><div class="rui-user-role">...</div></div></a>
      <a class="rui-icon-btn rui-icon-btn-nav" href="https://status.rohan.run.place/" target="_blank" rel="noopener" title="Status Page" aria-label="Status Page"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg></a>
      <a class="rui-icon-btn rui-icon-btn-nav" href="https://auth.rohan.run.place/" title="SSO Portal" aria-label="SSO Portal"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg></a>
      <button class="rui-icon-btn rui-icon-btn-nav" id="refreshBtn" type="button" title="Refresh" aria-label="Refresh"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg></button>
    </div>
  </header>

  <main class="rui-container" style="max-width:1240px;padding-top:24px;padding-bottom:48px;">
    <div class="jobs-kpis" id="kpis"></div>

    <div class="rui-controls" style="margin-bottom:14px;">
      <div class="rui-search-box" style="flex:1;min-width:240px;">
        <input class="rui-input" id="searchInput" type="search" placeholder="Filter jobs, commands, actors, or units...">
      </div>
      <div class="jobs-tabs" id="tabs" style="margin-bottom:0;">
        <button class="jobs-tab active" data-tab="homelab">Homelab Timers</button>
        <button class="jobs-tab" data-tab="system">OS Timers</button>
        <button class="jobs-tab" data-tab="cron">Cron Rules</button>
        <button class="jobs-tab" data-tab="loops">App Loops</button>
        <button class="jobs-tab" data-tab="audit">Audit Log</button>
        <button class="jobs-tab" data-tab="runs">Run History</button>
      </div>
    </div>

    <section class="rui-card">
      <div class="rui-card-header" style="display:flex;justify-content:space-between;align-items:center;gap:12px;">
        <div>
          <h2 class="rui-card-title" id="panelTitle">Homelab Timers</h2>
          <p class="rui-card-subtitle" id="panelSub">Custom systemd timers managed on host a1.</p>
        </div>
        <span class="rui-badge rui-badge-neutral" id="lastSync">Loading…</span>
      </div>
      <div class="rui-table-wrap" id="panelBody"></div>
    </section>
  </main>

  <div class="jobs-modal" id="logModal" role="dialog" aria-modal="true">
    <div class="jobs-modal-card">
      <div class="jobs-modal-head">
        <div>
          <strong id="logTitle">Unit Journal</strong>
          <div id="logSub" style="font-size:.78rem;color:#64748b;"></div>
        </div>
        <button type="button" class="rui-icon-btn" id="closeModalBtn" title="Close" aria-label="Close"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
      </div>
      <pre class="jobs-modal-body" id="logContent">Loading…</pre>
    </div>
  </div>

<script>
let STATE = null;
let ACTIVE_TAB = 'homelab';

function esc(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function fmtTs(ts) {
  if (!ts) return '—';
  const d = new Date(Number(ts) * 1000);
  if (isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, { month:'short', day:'numeric', hour:'2-digit', minute:'2-digit', second:'2-digit' });
}
function badge(status) {
  const s = String(status || 'unknown').toLowerCase();
  if (s === 'ok' || s === 'success' || s === 'enabled' || s === 'active') return `<span class="rui-badge rui-badge-success">${esc(status)}</span>`;
  if (s === 'running') return `<span class="rui-badge rui-badge-primary">${esc(status)}</span>`;
  if (s === 'paused' || s === 'disabled' || s === 'warning') return `<span class="rui-badge rui-badge-warning">${esc(status)}</span>`;
  if (s === 'failed' || s === 'error' || s === 'denied') return `<span class="rui-badge rui-badge-danger">${esc(status)}</span>`;
  return `<span class="rui-badge rui-badge-neutral">${esc(status)}</span>`;
}

async function api(path, opts) {
  const res = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts || {}));
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || data.detail || ('HTTP ' + res.status));
  return data;
}

async function act(unit, action) {
  const label = action === 'run' ? 'Run ' + unit + ' now?' : (action === 'disable' ? 'Pause/disable ' + unit + '?' : 'Enable/resume ' + unit + '?');
  if (!confirm(label)) return;
  try {
    const res = await api('/api/jobs/' + encodeURIComponent(unit) + '/' + action, { method: 'POST' });
    if (window.RunUI && RunUI.toast) RunUI.toast((res.ok ? 'Done: ' : 'Failed: ') + (res.detail || action));
    await load();
  } catch (e) {
    alert('Action failed: ' + e.message);
  }
}

async function viewLogs(unit) {
  const modal = document.getElementById('logModal');
  document.getElementById('logTitle').textContent = unit;
  document.getElementById('logSub').textContent = 'Fetching journalctl output…';
  document.getElementById('logContent').textContent = 'Loading…';
  modal.classList.add('open');
  try {
    const data = await api('/api/jobs/' + encodeURIComponent(unit) + '/logs?lines=150');
    document.getElementById('logSub').textContent = `${data.service_unit} · ${data.info.fragment_path || ''}`;
    document.getElementById('logContent').textContent = data.logs || '(empty)';
  } catch (e) {
    document.getElementById('logContent').textContent = 'Error: ' + e.message;
  }
}

function render() {
  if (!STATE) return;
  const timers = STATE.timers || [];
  const homelab = timers.filter(t => t.category === 'homelab');
  const system = timers.filter(t => t.category !== 'homelab');
  const cron = STATE.cron || [];
  const loops = STATE.loops || [];
  const audit = STATE.audit || [];
  const runs = STATE.runs || [];
  const failed = homelab.filter(t => t.health === 'failed').length + loops.filter(l => l.last_status === 'failed').length;

  document.getElementById('kpis').innerHTML = `
    <div class="jobs-kpi"><div class="jobs-kpi-label">Homelab Timers</div><div class="jobs-kpi-val">${homelab.length}</div><div class="jobs-kpi-sub">${homelab.filter(t=>t.health==='ok'||t.health==='running').length} healthy · ${homelab.filter(t=>t.health==='paused').length} paused</div></div>
    <div class="jobs-kpi"><div class="jobs-kpi-label">OS &amp; Cron Jobs</div><div class="jobs-kpi-val">${system.length + cron.length}</div><div class="jobs-kpi-sub">${system.length} OS timers · ${cron.length} cron rules</div></div>
    <div class="jobs-kpi"><div class="jobs-kpi-label">App Loops</div><div class="jobs-kpi-val">${loops.length}</div><div class="jobs-kpi-sub">Gateway &amp; worker loops</div></div>
    <div class="jobs-kpi"><div class="jobs-kpi-label">Failing Jobs</div><div class="jobs-kpi-val" style="color:${failed?'#dc2626':'#16a34a'}">${failed}</div><div class="jobs-kpi-sub">${audit.length} audit events logged</div></div>
  `;

  const q = (document.getElementById('searchInput').value || '').toLowerCase().trim();
  const match = obj => !q || JSON.stringify(obj).toLowerCase().includes(q);
  const titleEl = document.getElementById('panelTitle');
  const subEl = document.getElementById('panelSub');
  const bodyEl = document.getElementById('panelBody');

  if (ACTIVE_TAB === 'homelab' || ACTIVE_TAB === 'system') {
    const list = (ACTIVE_TAB === 'homelab' ? homelab : system).filter(match);
    titleEl.textContent = ACTIVE_TAB === 'homelab' ? 'Homelab Timers' : 'OS & System Timers';
    subEl.textContent = ACTIVE_TAB === 'homelab' ? 'Custom scheduled services running on host a1 with full control & audit logging.' : 'Standard Ubuntu/vendor timers discovered via systemd.';
    bodyEl.innerHTML = `<table class="rui-table"><thead><tr><th>Unit</th><th>Health</th><th>Schedule State</th><th>Last Run</th><th>Next Run</th><th>Duration</th><th>Exit</th><th>Actions</th></tr></thead><tbody>` +
      (list.map(t => `<tr>
        <td><strong>${esc(t.id)}</strong><div style="font-size:.76rem;color:#64748b">${esc(t.description)}</div><div class="jobs-mono" style="color:#94a3b8">${esc(t.exec_path || t.service_unit)}</div></td>
        <td>${badge(t.health)}</td>
        <td>${badge(t.unit_state)} <span style="font-size:.75rem;color:#64748b">${esc(t.active_state)}</span></td>
        <td>${esc(fmtTs(t.last_run_ts))}</td>
        <td>${esc(fmtTs(t.next_run_ts))}</td>
        <td class="jobs-mono">${t.duration_ms != null ? esc(t.duration_ms + ' ms') : '—'}</td>
        <td class="jobs-mono">${t.exit_code != null ? esc(t.exit_code) : '—'}</td>
        <td><div class="rui-icon-actions">
          <button class="rui-icon-btn" title="View Logs" aria-label="View Logs" onclick="viewLogs('${esc(t.id)}')"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg></button>
          ${t.controllable ? `<button class="rui-icon-btn rui-icon-btn-primary" title="Run Now" aria-label="Run Now" onclick="act('${esc(t.id)}','run')"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 3 20 12 6 21 6 3"/></svg></button>` : ''}
          ${t.controllable ? (t.unit_state === 'disabled'
            ? `<button class="rui-icon-btn rui-icon-btn-success" title="Resume Timer" aria-label="Resume Timer" onclick="act('${esc(t.id)}','enable')"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polygon points="10 8 16 12 10 16 10 8"/></svg></button>`
            : `<button class="rui-icon-btn rui-icon-btn-danger" title="Pause Timer" aria-label="Pause Timer" onclick="act('${esc(t.id)}','disable')"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></svg></button>`) : ''}
        </div></td>
      </tr>`).join('') || '<tr><td colspan="8" style="color:#64748b">No matching timers.</td></tr>') + '</tbody></table>';
  } else if (ACTIVE_TAB === 'cron') {
    const list = cron.filter(match);
    titleEl.textContent = 'System Cron Rules';
    subEl.textContent = 'Parsed from /etc/crontab, /etc/cron.d/*, and /etc/cron.{hourly,daily,weekly,monthly}.';
    bodyEl.innerHTML = `<table class="rui-table"><thead><tr><th>Source</th><th>Schedule</th><th>User</th><th>Command</th><th>Status</th></tr></thead><tbody>` +
      (list.map(c => `<tr>
        <td class="jobs-mono">${esc(c.source)}</td>
        <td class="jobs-mono">${esc(c.schedule)}</td>
        <td>${esc(c.user)}</td>
        <td class="jobs-mono" style="max-width:440px;overflow-wrap:anywhere">${esc(c.command)}</td>
        <td>${badge(c.guarded_by_systemd ? 'skipped (systemd)' : 'active')}</td>
      </tr>`).join('') || '<tr><td colspan="5">No cron rules found.</td></tr>') + '</tbody></table>';
  } else if (ACTIVE_TAB === 'loops') {
    const list = loops.filter(match);
    titleEl.textContent = 'Application Background Loops';
    subEl.textContent = 'Async scheduled loops inside services like browser-gateway.';
    bodyEl.innerHTML = `<table class="rui-table"><thead><tr><th>Job ID</th><th>Source</th><th>Cadence</th><th>Last Status</th><th>Last Run</th><th>Duration</th><th>Detail</th></tr></thead><tbody>` +
      (list.map(l => `<tr>
        <td><strong>${esc(l.title)}</strong><div class="jobs-mono" style="color:#64748b">${esc(l.job_id)}</div></td>
        <td>${esc(l.source)}</td>
        <td class="jobs-mono">${esc(l.schedule)}</td>
        <td>${badge(l.last_status)}</td>
        <td>${esc(fmtTs(l.last_run_ts))}</td>
        <td class="jobs-mono">${esc((l.duration_ms || 0) + ' ms')}</td>
        <td style="font-size:.78rem;color:#475569">${esc(l.detail || l.description)}</td>
      </tr>`).join('') || '<tr><td colspan="7">No app loops reported yet.</td></tr>') + '</tbody></table>';
  } else if (ACTIVE_TAB === 'audit') {
    const list = audit.filter(match);
    titleEl.textContent = 'Control & Change Audit Log';
    subEl.textContent = 'Immutable audit trail of every manual run, pause, resume, or denied action.';
    bodyEl.innerHTML = `<table class="rui-table"><thead><tr><th>Timestamp</th><th>Actor</th><th>Action</th><th>Target Job</th><th>State Change</th><th>Result</th><th>Detail</th></tr></thead><tbody>` +
      (list.map(a => `<tr>
        <td>${esc(fmtTs(a.ts))}</td>
        <td><strong>${esc(a.actor)}</strong><div class="jobs-mono" style="color:#94a3b8">${esc(a.client_ip)}</div></td>
        <td class="jobs-mono">${esc(a.action)}</td>
        <td class="jobs-mono">${esc(a.job_id)}</td>
        <td class="jobs-mono">${esc(a.prev_state)} &rarr; ${esc(a.new_state)}</td>
        <td>${badge(a.result)}</td>
        <td style="font-size:.78rem;color:#475569">${esc(a.detail)}</td>
      </tr>`).join('') || '<tr><td colspan="7" style="color:#64748b">No audit events recorded yet.</td></tr>') + '</tbody></table>';
  } else if (ACTIVE_TAB === 'runs') {
    const list = runs.filter(match);
    titleEl.textContent = 'Execution Snapshot History';
    subEl.textContent = 'Persisted execution outcomes captured across scheduled and manual runs.';
    bodyEl.innerHTML = `<table class="rui-table"><thead><tr><th>Run Time</th><th>Job</th><th>Trigger</th><th>Actor</th><th>Status</th><th>Exit</th><th>Duration</th><th>Summary</th></tr></thead><tbody>` +
      (list.map(r => `<tr>
        <td>${esc(fmtTs(r.ts))}</td>
        <td class="jobs-mono">${esc(r.job_id)}</td>
        <td>${esc(r.trigger_source)}</td>
        <td>${esc(r.actor)}</td>
        <td>${badge(r.status)}</td>
        <td class="jobs-mono">${r.exit_code != null ? esc(r.exit_code) : '—'}</td>
        <td class="jobs-mono">${r.duration_ms != null ? esc(r.duration_ms + ' ms') : '—'}</td>
        <td class="jobs-mono">${esc(r.summary)}</td>
      </tr>`).join('') || '<tr><td colspan="8">No run snapshots recorded yet.</td></tr>') + '</tbody></table>';
  }
}

async function load() {
  try {
    STATE = await api('/api/state');
    document.getElementById('lastSync').textContent = 'Updated ' + new Date().toLocaleTimeString();
    render();
  } catch (e) {
    document.getElementById('lastSync').textContent = 'Error: ' + e.message;
  }
}

document.getElementById('tabs').addEventListener('click', e => {
  const btn = e.target.closest('.jobs-tab');
  if (!btn) return;
  document.querySelectorAll('.jobs-tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  ACTIVE_TAB = btn.dataset.tab;
  render();
});
document.getElementById('searchInput').addEventListener('input', render);
document.getElementById('refreshBtn').addEventListener('click', load);
document.getElementById('closeModalBtn').addEventListener('click', () => document.getElementById('logModal').classList.remove('open'));
document.getElementById('logModal').addEventListener('click', e => { if (e.target.id === 'logModal') e.target.classList.remove('open'); });
load();
setInterval(() => { if (!document.hidden) load(); }, 15000);
</script>
</body>
</html>
"""


class JobsHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        log.info("%s - %s", self.client_address[0], fmt % args)

    def _send_json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, code: int, body_str: str) -> None:
        body = body_str.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _caller(self) -> tuple[str, set[str], str]:
        peer = self.client_address[0]
        if peer not in TRUSTED_PEERS and not peer.startswith("172.18.") and not peer.startswith("172.30."):
            return "", set(), peer
        user = (self.headers.get("Remote-User") or "").strip()
        groups = {g.strip().lower() for g in (self.headers.get("Remote-Groups") or "").split(",") if g.strip()}
        ip = (self.headers.get("X-Real-IP") or peer).strip()
        return user, groups, ip

    def _require_admin(self) -> Optional[tuple[str, str]]:
        user, groups, ip = self._caller()
        if not user or ("admins" not in groups and user != "admin"):
            self._send_json(403, {"ok": False, "error": "Admins only"})
            return None
        return user, ip

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            payload = build_health_payload()
            self._send_json(200 if payload["ok"] else 503, payload)
            return

        if path == "/":
            user, groups, _ = self._caller()
            if not user or ("admins" not in groups and user != "admin"):
                self._send_html(403, "<h1>403 Forbidden</h1><p>Admins only.</p>")
                return
            self._send_html(200, DASHBOARD_HTML.replace("__USER__", html.escape(user)))
            return

        if path == "/api/state":
            if not self._require_admin():
                return
            hist = query_audit_and_runs()
            self._send_json(
                200,
                {
                    "ok": True,
                    "timers": discover_systemd_timers(),
                    "cron": discover_cron_jobs(),
                    "loops": poll_gateway_loops(),
                    "audit": hist["audit"],
                    "runs": hist["runs"],
                },
            )
            return

        m = re.fullmatch(r"/api/jobs/([^/]+)/logs", path)
        if m:
            if not self._require_admin():
                return
            unit = urllib.parse.unquote(m.group(1))
            if not UNIT_NAME_RE.match(unit):
                self._send_json(400, {"ok": False, "error": "Invalid unit name"})
                return
            qs = urllib.parse.parse_qs(parsed.query)
            lines = int((qs.get("lines") or ["120"])[0])
            res = get_journal_logs(unit, lines=lines)
            self._send_json(200 if res["ok"] else 404, res)
            return

        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/checkin":
            peer = self.client_address[0]
            if peer not in TRUSTED_PEERS and not peer.startswith("172.18.") and not peer.startswith("172.30."):
                self._send_json(403, {"ok": False, "error": "Forbidden"})
                return
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(min(length, 65536)) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"ok": False, "error": "Invalid JSON"})
                return
            jid = (data.get("job_id") or "").strip()
            if not jid:
                self._send_json(400, {"ok": False, "error": "Missing job_id"})
                return
            now = int(time.time())
            with _db_lock:
                conn = _db()
                try:
                    conn.execute(
                        """
                        INSERT INTO app_loops (job_id, title, source, schedule, description, last_run_ts, last_status, duration_ms, detail, updated_ts)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(job_id) DO UPDATE SET
                            title=excluded.title,
                            source=excluded.source,
                            schedule=excluded.schedule,
                            description=excluded.description,
                            last_run_ts=excluded.last_run_ts,
                            last_status=excluded.last_status,
                            duration_ms=excluded.duration_ms,
                            detail=excluded.detail,
                            updated_ts=excluded.updated_ts
                        """,
                        (
                            jid,
                            data.get("title", jid),
                            data.get("source", peer),
                            data.get("schedule", ""),
                            data.get("description", ""),
                            int(data.get("last_run_ts") or now),
                            data.get("last_status", "ok"),
                            int(data.get("duration_ms") or 0),
                            data.get("detail", ""),
                            now,
                        ),
                    )
                    conn.commit()
                finally:
                    conn.close()
            self._send_json(200, {"ok": True})
            return

        m = re.fullmatch(r"/api/jobs/([^/]+)/(run|enable|disable)", path)
        if m:
            auth = self._require_admin()
            if not auth:
                return
            user, ip = auth
            unit = urllib.parse.unquote(m.group(1))
            action = m.group(2)
            if not UNIT_NAME_RE.match(unit):
                self._send_json(400, {"ok": False, "error": "Invalid unit name"})
                return
            res = control_timer(unit, action, user, ip)
            self._send_json(res.get("status_code", 200), res)
            return

        self._send_json(404, {"ok": False, "error": "Not found"})


def main() -> None:
    init_db()
    t = threading.Thread(target=snapshot_collector_loop, daemon=True)
    t.start()
    server = ThreadingHTTPServer((HOST, PORT), JobsHandler)
    log.info("homelab-jobs listening on %s:%d", HOST, PORT)
    server.serve_forever()


if __name__ == "__main__":
    main()
