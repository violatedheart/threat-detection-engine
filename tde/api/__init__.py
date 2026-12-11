"""FastAPI routes for local management, ingestion, and live updates."""

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from hmac import compare_digest
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from tde.collect import Pipeline
from tde.collect.live import SyslogProtocol, follow_journal, tail_file
from tde.collect.windows import follow_channel
from tde.config import Settings, Source
from tde.health import (
    journal_active,
    monitored_tails,
    ready,
    silence_worker,
    snapshot,
    windows_channels,
)
from tde.intel import feed_worker
from tde.investigate import (
    EXPORT_TYPES,
    AlertPatch,
    Filters,
    daily_trends,
    detail,
    export_alerts,
    list_alerts,
    patch_alert,
    report,
    stats,
    timeline,
)
from tde.maintenance import maintenance_worker
from tde.notify import active_channels, notification_worker
from tde.security import COOKIE, Security, validate_bind

LOG = logging.getLogger(__name__)
WEB = Path(__file__).resolve().parents[1] / "web"


def create_app(config: Settings) -> FastAPI:
    validate_bind(config)
    security = Security(config)
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with Pipeline(config) as pipeline:
            app.state.pipeline = pipeline
            sources = [asyncio.create_task(tail_file(tail, pipeline)) for tail in monitored_tails(pipeline)]
            if journal_active(pipeline):
                sources.append(asyncio.create_task(follow_journal(config.journal, pipeline)))
            for channel in windows_channels(pipeline):
                sources.append(asyncio.create_task(follow_channel(channel, config.windows_events, pipeline)))
            if active_channels(config):
                sources.append(asyncio.create_task(notification_worker(pipeline.store, config)))
                if config.source_silent_minutes or any(tail.silent_minutes for tail in config.tails):
                    sources.append(asyncio.create_task(silence_worker(pipeline)))
            if config.retention.enabled:
                sources.append(asyncio.create_task(maintenance_worker(pipeline.store, config)))
            if config.intel_daily_fetch and config.intel_feed_url:
                sources.append(asyncio.create_task(feed_worker(config)))
            transport = None
            try:
                if config.syslog_port:
                    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                        lambda: SyslogProtocol(pipeline), local_addr=("127.0.0.1", config.syslog_port)
                    )
                for task in sources:
                    task.add_done_callback(source_finished)
                yield
            finally:
                if transport:
                    transport.close()
                for task in sources:
                    task.cancel()
                await asyncio.gather(*sources, return_exceptions=True)

    app = FastAPI(title="Threat Detection Engine", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=list({"127.0.0.1", "localhost", config.host, *config.trusted_hosts}),
        www_redirect=False,
    )

    def store(request: Request):
        return request.app.state.pipeline.store

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "alive"}

    @app.get("/readyz")
    def readyz(request: Request):
        available = ready(request.app.state.pipeline)
        return JSONResponse({"status": "ready" if available else "unready"},
                            status_code=200 if available else 503)

    @app.get("/api/health")
    def source_health(request: Request) -> dict:
        return snapshot(request.app.state.pipeline)

    @app.middleware("http")
    async def protect_local_ui(request: Request, call_next):
        path = request.url.path
        origin = request.headers.get("origin")
        expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
        write = request.method in {"PATCH", "POST", "DELETE", "PUT"}
        public = {"/login", "/login.js", "/styles.css", "/healthz", "/readyz", "/api/ingest", "/api/login"}
        session = security.get(request.cookies.get(COOKIE))
        if write and origin and origin != expected:
            response = PlainTextResponse("Cross-origin write refused", status_code=403)
        elif security.config.enabled and path not in public and session is None:
            response = (JSONResponse({"detail": "Login required"}, status_code=401)
                        if path.startswith("/api/") or path == "/metrics" else RedirectResponse("/login", 303))
        elif security.config.enabled and path not in public and write and (
            not compare_digest(request.headers.get("X-CSRF-Token", "").encode(), session.csrf.encode())
        ):
            response = JSONResponse({"detail": "CSRF token required"}, status_code=403)
        else:
            response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
        if path.startswith("/api/") or path in {"/", "/login"}:
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/login", include_in_schema=False)
    def login_page():
        return FileResponse(WEB / "login.html") if security.config.enabled else RedirectResponse("/")

    @app.post("/api/login", include_in_schema=False)
    async def login(request: Request):
        if not security.config.enabled:
            raise HTTPException(404)
        if request.headers.get("content-type", "").split(";", 1)[0] != "application/json":
            raise HTTPException(415)
        if security.remote and request.url.scheme != "https":
            raise HTTPException(403, "Remote login requires HTTPS")
        if not security.admit(request.client.host if request.client else "local"):
            raise HTTPException(429, "Too many login attempts", headers={"Retry-After": "60"})
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 4096:
                raise HTTPException(413)
            body.extend(chunk)
        try:
            data = json.loads(body)
            username, password = data["username"], data["password"]
            if not isinstance(username, str) or not isinstance(password, str) or len(username) > 64 or len(password) > 256:
                raise ValueError
            verified = await asyncio.to_thread(security.verify, username, password)
        except (ValueError, TypeError, KeyError, RecursionError):
            verified = False
        if not verified:
            LOG.info("dashboard_login_failed")
            raise HTTPException(401, "Invalid credentials")
        response = JSONResponse({"status": "signed in"})
        response.set_cookie(COOKIE, security.issue(), max_age=security.config.hours * 3600, httponly=True,
                            secure=security.config.secure_cookie or security.remote or request.url.scheme == "https",
                            samesite="strict")
        return response

    @app.get("/api/session", include_in_schema=False)
    def session_status(request: Request) -> dict:
        session = security.get(request.cookies.get(COOKIE))
        return {"required": security.config.enabled, "csrf": session.csrf if session else None}

    @app.post("/api/logout", include_in_schema=False)
    def logout(request: Request):
        security.revoke(request.cookies.get(COOKIE, ""))
        response = JSONResponse({"status": "signed out"})
        response.delete_cookie(COOKIE, samesite="strict", httponly=True,
                               secure=security.remote or security.config.secure_cookie or request.url.scheme == "https")
        return response

    @app.get("/api/stats")
    def get_stats(request: Request, filters: Annotated[Filters, Depends()]) -> dict:
        return stats(store(request), filters)

    @app.get("/api/alerts")
    def get_alerts(
        request: Request, filters: Annotated[Filters, Depends()],
        limit: Annotated[int, Query(ge=1, le=250)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict:
        return list_alerts(store(request), filters, limit, offset)

    def required(request: Request, alert_id: str) -> dict:
        item = detail(store(request), alert_id)
        if item is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        return item

    @app.get("/api/export")
    def export_queue(
        request: Request, filters: Annotated[Filters, Depends()],
        format: Literal["csv", "md", "json"] = "csv", limit: Annotated[int, Query(ge=1, le=2500)] = 1000,
    ):
        return PlainTextResponse(export_alerts(store(request), filters, format, limit),
                                 media_type=EXPORT_TYPES[format],
                                 headers={"Content-Disposition": f'attachment; filename="alerts.{format}"'})

    @app.get("/api/trends/daily")
    def get_daily(
        request: Request, filters: Annotated[Filters, Depends()],
        days: Annotated[int, Query(ge=1, le=3650)] = 30,
    ) -> list[dict]:
        return daily_trends(store(request), filters, days)

    @app.get("/api/alerts/{alert_id}")
    def get_detail(request: Request, alert_id: str) -> dict:
        return required(request, alert_id)

    @app.get("/api/alerts/{alert_id}/timeline")
    def get_timeline(request: Request, alert_id: str) -> dict:
        return timeline(store(request), required(request, alert_id))

    @app.get("/api/alerts/{alert_id}/report")
    def get_report(request: Request, alert_id: str, format: Literal["md", "json", "csv"] = "md"):
        item = required(request, alert_id)
        return PlainTextResponse(
            report(store(request), item, format),
            media_type=EXPORT_TYPES[format],
            headers={"Content-Disposition": f'attachment; filename="alert-{item["id"]}.{format}"'},
        )

    @app.patch("/api/alerts/{alert_id}")
    async def update(request: Request, alert_id: str, patch: AlertPatch) -> dict:
        if request.headers.get("content-type", "").split(";", 1)[0] != "application/json":
            raise HTTPException(status_code=415, detail="Expected application/json")
        try:
            actor = security.config.username if security.config.enabled else "local analyst"
            result = await asyncio.to_thread(patch_alert, store(request), alert_id, patch, actor)
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if result is None:
            raise HTTPException(status_code=404, detail="Alert not found")
        request.app.state.pipeline.notify()
        return result

    @app.get("/api/rules")
    def get_rules(request: Request) -> list[dict]:
        return [rule.model_dump() for rule in request.app.state.pipeline.detector.rules]

    @app.post("/api/ingest", status_code=202)
    async def ingest(
        request: Request, source: Source = "auto",
        api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    ) -> dict:
        if not config.ingest_key or not config.ingest_key.get_secret_value():
            raise HTTPException(status_code=503, detail="Set TDE_INGEST_KEY to enable HTTP ingestion")
        expected_key = config.ingest_key.get_secret_value().encode()
        if not api_key or not compare_digest(api_key.encode(), expected_key):
            raise HTTPException(status_code=401, detail="Invalid ingestion key")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 1_048_576:
                raise HTTPException(status_code=413, detail="Request exceeds 1 MiB")
            body.extend(chunk)
        payload = body.decode("utf-8", errors="replace")
        content_type = request.headers.get("content-type", "").split(";", 1)[0]
        if content_type == "application/json":
            try:
                parsed = json.loads(payload)
                items = [json.dumps(item) for item in parsed] if isinstance(parsed, list) else [payload]
            except (ValueError, RecursionError):
                items = [payload]
        elif content_type in {"text/plain", "application/x-ndjson", "application/ndjson"}:
            items = payload.splitlines()
        else:
            raise HTTPException(status_code=415, detail="Expected JSON, NDJSON, or text/plain")
        if not items or len(items) > 256:
            raise HTTPException(status_code=422, detail="Send between 1 and 256 records")
        pipeline = request.app.state.pipeline
        for item in items:
            await pipeline.submit((item, source))
        return {"accepted": len(items)}

    @app.get("/api/stream")
    async def stream(request: Request):
        pipeline = request.app.state.pipeline

        async def updates():
            seen = -1
            while True:
                revision, signal = pipeline.revision, pipeline.changed
                if seen != revision:
                    seen = revision
                    yield f"event: update\ndata: {revision}\n\n"
                else:
                    try:
                        await asyncio.wait_for(signal.wait(), timeout=15)
                    except TimeoutError:
                        yield ": keepalive\n\n"

        return StreamingResponse(updates(), media_type="text/event-stream",
                                 headers={"X-Accel-Buffering": "no"})

    if config.enable_metrics:
        @app.get("/metrics", response_class=PlainTextResponse, include_in_schema=False)
        def metrics(request: Request) -> str:
            counts = store(request).counts()
            counts["syslog_dropped"] = request.app.state.pipeline.udp_dropped
            return "".join(
                f"# TYPE tde_{key}_total counter\ntde_{key}_total {value}\n"
                for key, value in counts.items()
            )

    app.mount("/", StaticFiles(directory=WEB, html=True), name="dashboard")
    return app


def source_finished(task: asyncio.Task) -> None:
    if not task.cancelled() and (exc := task.exception()):
        LOG.error("collector_stopped", extra={"reason": type(exc).__name__})
