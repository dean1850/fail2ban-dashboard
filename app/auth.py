"""Built-in login: one user from .env, a signed session cookie, and a brute-force limit.

Failed logins are also written to DATA_DIR/auth.log in a fail2ban-friendly format, so the
dashboard can be protected by the very fail2ban it watches.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from .cf_ranges import is_cloudflare

log = logging.getLogger("f2bd.auth")

COOKIE = "f2bd_session"
MAX_FAILURES = 5
WINDOW = 15 * 60


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


class Auth:
    def __init__(self, data_dir: Path, username: str, password: str, secret_key: str = "",
                 session_hours: int = 12, trust_proxy: bool = False, tz: ZoneInfo | None = None):
        self.tz = tz  # auth.log times are written in this zone, the one fail2ban reads them in
        self.username = username
        self.password = password
        self.enabled = bool(password)
        self.session_seconds = session_hours * 3600
        self.trust_proxy = trust_proxy
        self.data_dir = Path(data_dir)
        self.secret = self._load_secret(secret_key)
        # Sessions die when the password changes
        self.generation = hashlib.sha256(self.secret + password.encode()).hexdigest()[:12]
        self._failures: dict[str, deque] = {}
        self._lock = threading.Lock()
        self.auth_log = self.data_dir / "auth.log"

    def _load_secret(self, configured: str) -> bytes:
        if configured:
            return configured.encode()
        path = self.data_dir / ".secret_key"
        try:
            if path.exists():
                return path.read_bytes().strip()
            self.data_dir.mkdir(parents=True, exist_ok=True)
            key = secrets.token_hex(32).encode()
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(key)
            return key
        except OSError as exc:
            log.warning("Cannot store a session key in %s (%s); sessions end on restart", path, exc)
            return secrets.token_hex(32).encode()

    # ── tokens ───────────────────────────────────────────────
    def _sign(self, body: str) -> str:
        return _b64(hmac.new(self.secret, body.encode(), hashlib.sha256).digest())

    def issue(self, remember: bool) -> tuple[str, int]:
        lifetime = 30 * 86400 if remember else self.session_seconds
        body = _b64(json.dumps({"u": self.username, "exp": int(time.time()) + lifetime,
                                "g": self.generation}).encode())
        return f"{body}.{self._sign(body)}", lifetime

    def verify(self, token: str | None) -> str | None:
        """The user name for a valid session token, else None."""
        if not self.enabled:
            return None
        if not token or "." not in token:
            return None
        body, _, sig = token.rpartition(".")
        if not hmac.compare_digest(sig, self._sign(body)):
            return None
        try:
            data = json.loads(_unb64(body))
        except (ValueError, TypeError):
            return None
        if data.get("g") != self.generation or data.get("u") != self.username:
            return None
        if int(data.get("exp", 0)) < time.time():
            return None
        return data["u"]

    # ── login attempts ───────────────────────────────────────
    def client_ip(self, request) -> str:
        """The visitor's address. With TRUST_PROXY, taken from the headers the reverse proxy sets.

        X-Real-IP (which Nginx Proxy Manager overwrites with the address it sees) comes first,
        then the last X-Forwarded-For hop (appended by the nearest proxy). The first
        X-Forwarded-For entry is never used: the visitor can write anything there. When that
        address is a Cloudflare edge, CF-Connecting-IP, which Cloudflare sets, names the visitor.
        """
        peer = request.client.host if request.client else "unknown"
        if not self.trust_proxy:
            return peer
        hop = _valid_ip(request.headers.get("x-real-ip"))
        if hop is None:
            forwarded = [p for p in (request.headers.get("x-forwarded-for") or "").split(",") if p.strip()]
            hop = _valid_ip(forwarded[-1]) if forwarded else None
        if hop is None:
            hop = _valid_ip(peer)
        if hop is not None and is_cloudflare(hop):
            visitor = _valid_ip(request.headers.get("cf-connecting-ip"))
            if visitor is not None:
                return visitor
        return hop or peer

    def locked_for(self, ip: str) -> int:
        """Seconds until this address may try again (0 = allowed)."""
        now = time.time()
        with self._lock:
            q = self._failures.get(ip)
            if not q:
                return 0
            while q and q[0] < now - WINDOW:
                q.popleft()
            if len(q) < MAX_FAILURES:
                return 0
            return int(q[0] + WINDOW - now) + 1

    def check(self, username: str, password: str, ip: str) -> bool:
        ok_user = hmac.compare_digest(username.encode(), self.username.encode())
        ok_pass = hmac.compare_digest(password.encode(), self.password.encode())
        if ok_user and ok_pass:
            with self._lock:
                self._failures.pop(ip, None)
            return True
        with self._lock:
            q = self._failures.setdefault(ip, deque())
            q.append(time.time())
            if len(self._failures) > 10000:  # don't grow without bound
                self._failures.pop(next(iter(self._failures)))
        self._log_failure(username, ip)
        return False

    def _log_failure(self, username: str, ip: str) -> None:
        safe_user = "".join(ch for ch in username[:64] if ch.isprintable() and ch not in "'\"")
        stamp = datetime.now(self.tz).strftime("%Y-%m-%d %H:%M:%S") if self.tz else time.strftime("%Y-%m-%d %H:%M:%S")
        line = f"{stamp} fail2ban-dashboard: Failed login for '{safe_user}' from {ip}\n"
        log.warning(line.strip())
        try:
            with open(self.auth_log, "a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError:
            pass


def _valid_ip(value: str | None) -> str | None:
    """A header value as a canonical IP address, or None. Keeps arbitrary text out of auth.log."""
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        return None
