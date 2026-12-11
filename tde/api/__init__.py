"""FastAPI routes for local management, ingestion, and live updates."""

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from hmac import compare_digest
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from tde.collect import Pipeline, replay
from tde.collect.live import SyslogProtocol, tail_file
from tde.config import Settings, Source
from tde.investigate import (
    AlertPatch,
    Filters,
    detail,
    list_alerts,
    patch_alert,
    report,
    stats,
    timeline,
)

LOG = logging.getLogger(__name__)
WEB = Path(__file__).resolve().parents[1] / "web"


def create_app(config: Settings, demo_path: Path | None = None, demo_speed: float = 0) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with Pipeline(config) as pipeline:
            app.state.pipeline = pipeline
            sources = [asyncio.create_task(tail_file(tail, pipeline)) for tail in config.tails]
            if demo_path:
                sources.append(asyncio.create_task(replay(demo_path, pipeline, demo_speed)))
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

    app = FastAPI(title="Threat Detection Engine", lifespan=lifespan)
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=list({"127.0.0.1", "localhost", config.host}),
        www_redirect=False,
    )

    def store(request: Request):
        return request.app.state.pipeline.store

    @app.middleware("http")
    async def protect_local_ui(request: Request, call_next):
        origin = request.headers.get("origin")
        expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
        if request.method in {"PATCH", "POST"} and origin and origin != expected:
            return PlainTextResponse("Cross-origin write refused", status_code=403)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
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

    @app.get("/api/alerts/{alert_id}")
    def get_detail(request: Request, alert_id: str) -> dict:
        return required(request, alert_id)

    @app.get("/api/alerts/{alert_id}/timeline")
    def get_timeline(request: Request, alert_id: str) -> dict:
        return timeline(store(request), required(request, alert_id))

    @app.get("/api/alerts/{alert_id}/report")
    def get_report(request: Request, alert_id: str, format: Literal["md", "json"] = "md"):
        item = required(request, alert_id)
        return PlainTextResponse(
            report(store(request), item, format),
            media_type="application/json" if format == "json" else "text/markdown",
            headers={"Content-Disposition": f'attachment; filename="alert-{item["id"]}.{format}"'},
        )

    @app.patch("/api/alerts/{alert_id}")
    async def update(request: Request, alert_id: str, patch: AlertPatch) -> dict:
        if request.headers.get("content-type", "").split(";", 1)[0] != "application/json":
            raise HTTPException(status_code=415, detail="Expected application/json")
        try:
            result = await asyncio.to_thread(patch_alert, store(request), alert_id, patch)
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
        LOG.error("collector_stopped", exc_info=(type(exc), exc, exc.__traceback__))
