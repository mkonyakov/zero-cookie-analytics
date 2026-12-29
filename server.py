#!/usr/bin/env python3
"""
zero-cookie-analytics: Lightweight privacy-first web analytics server (Python stdlib + SQLite WAL).
No cookies, no third-party trackers, no raw IP storage (daily salted SHA-256).
Designed for 152-FZ / GDPR-friendly self-hosting.
Author: Matvey Konyakov (https://mkonyakov.ru)
License: MIT
"""

from __future__ import annotations

import datetime
import hashlib
import http.server
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from typing import Any

DB_PATH = os.environ.get("ANALYTICS_DB", "analytics.db")
HOST = os.environ.get("ANALYTICS_HOST", "127.0.0.1")
PORT = int(os.environ.get("ANALYTICS_PORT", "8090"))
SALT_SEED = os.environ.get("ANALYTICS_SALT", "") or secrets.token_hex(24)
MAX_BODY = 16 * 1024

BOT_RE = re.compile(
    r"bot|crawl|spider|slurp|yandex|googlebot|bingbot|duckduck|headless|playwright|"
    r"puppeteer|selenium|curl|wget|python-requests|go-http-client|lighthouse|uptime",
    re.I,
)

RATE_LOCK = threading.Lock()
RATE_BUCKETS: dict[str, list[float]] = {}


def allow_rate(ip: str, limit: int = 120, window: float = 60.0) -> bool:
    now = time.monotonic()
    with RATE_LOCK:
        arr = [t for t in RATE_BUCKETS.get(ip, []) if now - t < window]
        if len(arr) >= limit:
            RATE_BUCKETS[ip] = arr
            return False
        arr.append(now)
        RATE_BUCKETS[ip] = arr
        return True


def init_db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH, check_same_thread=False)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=5000")
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            session_id   TEXT PRIMARY KEY,
            visitor_hash TEXT NOT NULL,
            day          TEXT NOT NULL,
            started_at   TEXT NOT NULL,
            last_seen    TEXT NOT NULL,
            entry_path   TEXT NOT NULL,
            referrer     TEXT DEFAULT '',
            utm_source   TEXT DEFAULT '',
            device       TEXT DEFAULT 'desktop',
            os_name      TEXT DEFAULT 'Другая ОС',
            browser      TEXT DEFAULT 'Другой',
            duration_sec INTEGER DEFAULT 0,
            max_scroll   INTEGER DEFAULT 0,
            is_passive   INTEGER DEFAULT 1
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_day ON sessions(day);
        """
    )
    con.commit()
    return con


DB = init_db()
DB_LOCK = threading.Lock()


def parse_os(ua: str) -> str:
    u = ua.lower()
    if "iphone" in u or "ipad" in u or "ipod" in u:
        return "iOS"
    if "android" in u:
        return "Android"
    if "windows" in u:
        return "Windows"
    if "mac os x" in u or "macintosh" in u:
        return "macOS"
    if "linux" in u or "x11" in u:
        return "Linux"
    return "Другая ОС"


def parse_browser(ua: str) -> str:
    u = ua.lower()
    if "telegram" in u or "tgwebapp" in u:
        return "Telegram"
    if "vkandroid" in u or "vkclient" in u:
        return "VK"
    if "whatsapp" in u:
        return "WhatsApp"
    if "yabrowser" in u:
        return "Яндекс"
    if "edg/" in u or "edga/" in u:
        return "Edge"
    if "opr/" in u or "opera" in u:
        return "Opera"
    if "firefox/" in u or "fxios/" in u:
        return "Firefox"
    if "samsungbrowser" in u:
        return "Samsung"
    if "chrome/" in u or "crios/" in u:
        return "Chrome"
    if "safari/" in u:
        return "Safari"
    return "Другой"


def parse_device(ua: str) -> str:
    u = ua.lower()
    if "ipad" in u or "tablet" in u:
        return "tablet"
    if "mobile" in u or "iphone" in u or ("android" in u and "mobile" in u):
        return "mobile"
    return "desktop"


def daily_visitor_hash(ip: str, ua: str, day: str) -> str:
    raw = f"{SALT_SEED}|{day}|{ip}|{ua[:120]}".encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:24]


class AnalyticsHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _client_ip(self) -> str:
        return (self.headers.get("X-Real-IP") or self.client_address[0] or "0.0.0.0").strip()

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        if self.path != "/api/track":
            self._send_json(404, {"error": "not_found"})
            return

        ip = self._client_ip()
        if not allow_rate(ip):
            self._send_json(429, {"error": "rate_limited"})
            return

        ua = self.headers.get("User-Agent", "")
        if not ua or BOT_RE.search(ua):
            self._send_json(204, {})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "bad_length"})
            return
        if length <= 0 or length > MAX_BODY:
            self.close_connection = True
            self._send_json(413, {"error": "payload_too_large"})
            return

        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "bad_json"})
            return

        sid = re.sub(r"[^a-zA-Z0-9_-]", "", str(data.get("sid", "")))[:32]
        if len(sid) < 8:
            self._send_json(400, {"error": "bad_sid"})
            return

        path = str(data.get("path", "/"))[:120]
        ref = str(data.get("ref", ""))[:160]
        utm = str(data.get("utm", ""))[:60]
        dur = max(0, min(7200, int(data.get("dur", 0) or 0)))
        scroll = max(0, min(100, int(data.get("scroll", 0) or 0)))
        interacted = 1 if data.get("interacted") else 0

        now_utc = datetime.datetime.now(datetime.timezone.utc)
        now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        day = now_utc.strftime("%Y-%m-%d")
        vhash = daily_visitor_hash(ip, ua, day)

        with DB_LOCK:
            row = DB.execute("SELECT duration_sec, max_scroll, is_passive FROM sessions WHERE session_id=?", (sid,)).fetchone()
            if row is None:
                DB.execute(
                    """
                    INSERT INTO sessions (
                        session_id, visitor_hash, day, started_at, last_seen,
                        entry_path, referrer, utm_source, device, os_name, browser,
                        duration_sec, max_scroll, is_passive
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sid, vhash, day, now_iso, now_iso,
                        path, ref, utm, parse_device(ua), parse_os(ua), parse_browser(ua),
                        dur, scroll, 0 if interacted else 1,
                    ),
                )
            else:
                new_dur = max(int(row[0]), dur)
                new_scroll = max(int(row[1]), scroll)
                new_passive = 0 if (interacted or int(row[2]) == 0) else 1
                DB.execute(
                    "UPDATE sessions SET last_seen=?, duration_sec=?, max_scroll=?, is_passive=? WHERE session_id=?",
                    (now_iso, new_dur, new_scroll, new_passive, sid),
                )
            DB.commit()

        self._send_json(200, {"ok": True})

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self._send_json(200, {"ok": True})
            return
        if self.path == "/api/stats":
            with DB_LOCK:
                total = DB.execute("SELECT COUNT(*), COUNT(DISTINCT visitor_hash), AVG(duration_sec), AVG(max_scroll) FROM sessions").fetchone()
                by_os = DB.execute("SELECT os_name, COUNT(*) FROM sessions GROUP BY os_name ORDER BY COUNT(*) DESC").fetchall()
                by_br = DB.execute("SELECT browser, COUNT(*) FROM sessions GROUP BY browser ORDER BY COUNT(*) DESC").fetchall()
            self._send_json(
                200,
                {
                    "visits": int(total[0] or 0),
                    "unique_visitors": int(total[1] or 0),
                    "avg_duration_sec": round(float(total[2] or 0), 1),
                    "avg_scroll_pct": round(float(total[3] or 0), 1),
                    "os": [{"name": r[0], "count": r[1]} for r in by_os],
                    "browsers": [{"name": r[0], "count": r[1]} for r in by_br],
                },
            )
            return
        self._send_json(404, {"error": "not_found"})


def main() -> None:
    srv = http.server.ThreadingHTTPServer((HOST, PORT), AnalyticsHandler)
    print(f"zero-cookie-analytics listening on http://{HOST}:{PORT}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
