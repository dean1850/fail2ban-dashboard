"""fail2ban-dashboard: FastAPI app serving the JSON API, the live event stream and the page."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .auth import COOKIE, Auth
from .cf_block import CloudflareAPIError
from .classify import Classifier
from .collector import Collector
from .config import VERSION, load_settings
from .db import Database
from .f2b_socket import F2BError
from .queries import Filters, Queries, normalize_range

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper(),
                    format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
log = logging.getLogger("f2bd")

STATIC_DIR = Path(__file__).parent / "static"
PUBLIC_API = {"/api/session", "/api/login", "/api/logout", "/api/health"}
# Everything the page needs is served from here; inline styles are allowed for the flag-font polyfill.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
       "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
       "frame-ancestors 'none'")


class Hub:
    """Fans collector updates out to Server-Sent Event clients."""

    def __init__(self):
        self.loop: asyncio.AbstractEventLoop | None = None
        self.clients: set[asyncio.Queue] = set()

    def publish(self, message: dict) -> None:
        if self.loop is None:
            return
        for q in list(self.clients):
            self.loop.call_soon_threadsafe(_offer, q, message)


def _offer(q: asyncio.Queue, message: dict) -> None:
    if q.full():
        try:
            q.get_nowait()  # drop the oldest; the client refetches anyway
        except asyncio.QueueEmpty:
            pass
    q.put_nowait(message)


def create_app(settings=None, collector: Collector | None = None, start_collector: bool = True) -> FastAPI:
    settings = settings or load_settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    db = collector.db if collector else Database(settings.data_dir / "dashboard.db")

    if collector is None:
        if settings.demo_mode:
            from .demo import make_demo_collector
            collector = make_demo_collector(settings, db)
        else:
            collector = Collector(settings, db)

    classifier = Classifier(settings.jail_labels)
    queries = Queries(db, classifier, settings, collector)
    auth = Auth(settings.data_dir, settings.username, settings.password, settings.secret_key,
                settings.session_hours, settings.trust_proxy, tz=settings.tz)
    hub = Hub()

    def on_update(payload: dict) -> None:
        events = queries.enrich_new_events(payload.get("events") or []) if payload.get("events") else []
        hub.publish({"seq": payload["seq"], "new": payload["new"], "latest": events})

    collector.subscribe(on_update)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        hub.loop = asyncio.get_running_loop()
        if start_collector:
            collector.start()
        log.info("fail2ban-dashboard %s started (login %s, log %s)", VERSION,
                 "on" if auth.enabled else "off", settings.log_file)
        yield
        collector.stop()

    app = FastAPI(title="fail2ban-dashboard", version=VERSION, lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url=None)
    app.state.settings = settings
    app.state.collector = collector
    app.state.queries = queries
    app.state.auth = auth

    def current_user(request: Request) -> str | None:
        return auth.verify(request.cookies.get(COOKIE))

    def can_control(request: Request) -> bool:
        return auth.enabled and current_user(request) is not None and collector.snapshot is not None

    def can_edge(request: Request) -> bool:
        return auth.enabled and current_user(request) is not None and collector.edge.enabled

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        if path.startswith("/api/"):
            if auth.enabled and path not in PUBLIC_API and current_user(request) is None:
                return JSONResponse({"detail": "Not authenticated"}, status_code=401)
            if request.method == "POST" and request.headers.get("x-requested-with") != "fetch":
                return JSONResponse({"detail": "Missing X-Requested-With header"}, status_code=403)
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Content-Security-Policy", CSP)
        if path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # ── session ──────────────────────────────────────────────
    @app.get("/api/health")
    def health():
        return {"ok": True, "version": VERSION}

    @app.get("/api/session")
    def session(request: Request):
        user = current_user(request)
        return {"auth_enabled": auth.enabled, "authenticated": user is not None, "user": user,
                "can_control": can_control(request), "version": VERSION}

    @app.post("/api/login")
    def login(request: Request, body: dict = Body(...)):
        if not auth.enabled:
            return {"ok": True}
        ip = auth.client_ip(request)
        wait = auth.locked_for(ip)
        if wait:
            raise HTTPException(429, f"Too many failed attempts. Try again in {max(1, round(wait / 60))} min.")
        username = str(body.get("username") or "")[:128]
        password = str(body.get("password") or "")[:256]
        if not auth.check(username, password, ip):
            raise HTTPException(401, "Invalid username or password")
        token, lifetime = auth.issue(bool(body.get("remember")))
        response = JSONResponse({"ok": True})
        secure = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        response.set_cookie(COOKIE, token, max_age=lifetime if body.get("remember") else None, httponly=True,
                            samesite="strict", secure=secure, path="/")
        return response

    @app.post("/api/logout")
    def logout():
        response = JSONResponse({"ok": True})
        response.delete_cookie(COOKIE, path="/")
        return response

    # ── data ─────────────────────────────────────────────────
    @app.get("/api/summary")
    def summary(range: str = Query("24h")):
        return queries.summary(normalize_range(range))

    @app.get("/api/map")
    def map_data(range: str = Query("24h")):
        return queries.map_data(normalize_range(range))

    @app.get("/api/ips")
    def ips(range: str = "24h", country: str | None = None, attack_type: str | None = None,
            service: str | None = None, jail: str | None = None, status: str | None = None,
            kind: str | None = None, q: str | None = None, sort: str = "last_seen", order: str = "desc",
            limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
        f = Filters.from_params(country, attack_type, service, jail, status, kind, q)
        return queries.ip_list(normalize_range(range), f, sort, order, limit, offset)

    @app.get("/api/events")
    def events(range: str = "24h", country: str | None = None, attack_type: str | None = None,
               service: str | None = None, jail: str | None = None, q: str | None = None,
               action: str | None = None, ip: str | None = None, status: str | None = None,
               limit: int = Query(200, ge=1, le=1000), offset: int = Query(0, ge=0)):
        f = Filters.from_params(country, attack_type, service, jail, status, None, q)
        actions = {a.strip().lower() for a in action.split(",")} if action else None
        return queries.events(normalize_range(range), f, actions, _clean_ip(ip) if ip else None, limit, offset)

    @app.get("/api/ip/{ip}")
    def ip_detail(ip: str, request: Request):
        detail = queries.ip_detail(_clean_ip(ip), can_control(request), can_edge(request))
        if detail is None:
            raise HTTPException(404, "No record of this IP")
        return detail

    @app.get("/api/analytics")
    def analytics(range: str = Query("30d")):
        return queries.analytics(normalize_range(range))

    @app.get("/api/jails")
    def jails():
        return queries.jails()

    # ── control ──────────────────────────────────────────────
    def _require_control(request: Request) -> None:
        if not auth.enabled:
            raise HTTPException(403, "Ban and unban need a login: set DASHBOARD_PASSWORD in .env")
        if current_user(request) is None:
            raise HTTPException(403, "Not logged in")
        if not collector.socket.exists():
            raise HTTPException(503, "The fail2ban socket isn't available to the dashboard")

    def _check_jail(jail: str | None) -> str | None:
        if jail is None:
            return None
        jail = str(jail)
        known = [j["name"] for j in (collector.snapshot or {}).get("jails", [])]
        if jail not in known:
            raise HTTPException(400, f"Unknown jail {jail!r}")
        return jail

    @app.post("/api/ip/{ip}/unban")
    def unban(ip: str, request: Request, body: dict = Body(default={})):
        _require_control(request)
        ip = _clean_ip(ip)
        jail = _check_jail(body.get("jail") if isinstance(body, dict) else None)
        try:
            count = collector.socket.unban(ip, jail)
        except F2BError as exc:
            raise HTTPException(502, f"fail2ban refused: {exc}") from None
        collector.edge.expedite(ip)
        collector.request_refresh()
        log.info("Unbanned %s from %s (%s)", ip, jail or "all jails", current_user(request))
        where = jail or "every jail"
        return {"ok": True, "count": count,
                "message": f"Unbanned {ip} from {where}" if count else f"{ip} wasn't banned in {where}"}

    @app.post("/api/ban")
    def ban(request: Request, body: dict = Body(...)):
        _require_control(request)
        ip = _clean_ip(str(body.get("ip") or ""))
        jail = _check_jail(body.get("jail"))
        if jail is None:
            raise HTTPException(400, "Choose a jail")
        try:
            count = collector.socket.ban(ip, jail)
        except F2BError as exc:
            raise HTTPException(502, f"fail2ban refused: {exc}") from None
        collector.request_refresh()
        log.info("Banned %s in %s (%s)", ip, jail, current_user(request))
        return {"ok": True, "count": count,
                "message": f"Banned {ip} in {jail}" if count else f"{ip} was already banned in {jail}"}

    # ── Cloudflare edge blocks ───────────────────────────────
    def _require_edge(request: Request) -> None:
        if not auth.enabled:
            raise HTTPException(403, "Blocking at Cloudflare needs a login: set DASHBOARD_PASSWORD in .env")
        if current_user(request) is None:
            raise HTTPException(403, "Not logged in")
        if not collector.edge.enabled:
            raise HTTPException(503, "Blocking at Cloudflare is off: set CF_BLOCK=auto (or manual) in .env")

    @app.post("/api/ip/{ip}/cf-block")
    def cf_block(ip: str, request: Request):
        _require_edge(request)
        ip = _clean_ip(ip)
        try:
            result = collector.edge.block(ip, current_user(request))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None
        except CloudflareAPIError as exc:
            raise HTTPException(502, f"Cloudflare refused: {exc}") from None
        log.info("Blocked %s at Cloudflare by hand (%s)", ip, current_user(request))
        if result["error"] and not result["blocked"]:
            raise HTTPException(502, f"Cloudflare refused: {result['error']}")
        where = "the account" if collector.edge.scopes[0][0] == "accounts" else \
            f"{result['blocked']} of {result['scopes']} zone{'s' if result['scopes'] != 1 else ''}"
        return {"ok": True, **result, "message": f"Blocked {ip} at Cloudflare in {where}"}

    @app.post("/api/ip/{ip}/cf-unblock")
    def cf_unblock(ip: str, request: Request):
        _require_edge(request)
        ip = _clean_ip(ip)
        try:
            result = collector.edge.unblock(ip)
        except CloudflareAPIError as exc:
            raise HTTPException(502, f"Cloudflare refused: {exc}") from None
        log.info("Removed the manual Cloudflare block on %s (%s)", ip, current_user(request))
        if result["kept"]:
            message = (f"{ip} is still banned by fail2ban in {result['jail']}, so Cloudflare keeps blocking it "
                       "until that ban ends. Unban it to lift both.")
        elif result.get("error"):
            raise HTTPException(502, f"Cloudflare refused: {result['error']}")
        else:
            message = f"Removed the Cloudflare block on {ip}" if result["removed"] else f"{ip} wasn't blocked at Cloudflare"
        return {"ok": True, **result, "message": message}

    # ── live stream ──────────────────────────────────────────
    @app.get("/api/stream")
    async def stream(request: Request):
        q: asyncio.Queue = asyncio.Queue(maxsize=50)
        hub.clients.add(q)

        async def gen():
            try:
                yield "retry: 5000\n\n"
                yield f"event: hello\ndata: {json.dumps({'seq': collector.seq})}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        message = await asyncio.wait_for(q.get(), timeout=15)
                        yield f"event: update\ndata: {json.dumps(message)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": ping\n\n"
            finally:
                hub.clients.discard(q)

        return StreamingResponse(gen(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
    return app


def _clean_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]")))
    except ValueError:
        raise HTTPException(400, "Not a valid IP address") from None


app = create_app() if os.environ.get("F2BD_NO_AUTOAPP") != "1" else None
