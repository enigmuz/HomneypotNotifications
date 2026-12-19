"""Real-time dashboard: FastAPI + Server-Sent Events."""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import time
from datetime import datetime
from typing import Any, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from .config import Config
from .store import Store

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


class Hub:
    """Fan-out of live events to every connected dashboard (SSE)."""

    def __init__(self) -> None:
        self.subscribers: set[asyncio.Queue] = set()

    def publish(self, kind: str, data: dict[str, Any]) -> None:
        msg = json.dumps({"type": kind, "data": data, "ts": time.time()}, default=str)
        for q in list(self.subscribers):
            if q.qsize() < 500:
                q.put_nowait(msg)

    async def subscribe(self):
        q: asyncio.Queue = asyncio.Queue()
        self.subscribers.add(q)
        try:
            while True:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
        finally:
            self.subscribers.discard(q)


def build_app(cfg: Config, store: Store, hub: Hub, status_fn) -> FastAPI:
    app = FastAPI(title="Beelzebub Sentinel", docs_url=None, redoc_url=None, openapi_url=None)
    basic = HTTPBasic(auto_error=False)

    def auth(creds: Optional[HTTPBasicCredentials] = Depends(basic)) -> None:
        if not (cfg.dashboard_user and cfg.dashboard_password):
            return
        ok = creds is not None and secrets.compare_digest(creds.username, cfg.dashboard_user) \
            and secrets.compare_digest(creds.password, cfg.dashboard_password)
        if not ok:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, headers={"WWW-Authenticate": "Basic"})

    def day_start() -> float:
        now = datetime.now(cfg.tz)
        return now.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()

    @app.get("/healthz")
    def health():
        return {"ok": True, **status_fn()}

    @app.get("/", dependencies=[Depends(auth)])
    def index():
        return FileResponse(os.path.join(STATIC_DIR, "dashboard.html"))

    @app.get("/api/stats", dependencies=[Depends(auth)])
    def stats():
        s = store.stats(day_start())
        s.update(status_fn())
        s["sensor"] = cfg.sensor_name
        s["cooldown_minutes"] = cfg.cooldown_minutes
        s["tz"] = str(cfg.tz)
        return s

    @app.get("/api/events", dependencies=[Depends(auth)])
    def events(limit: int = 200):
        rows = store.recent_events(min(max(limit, 1), 1000))
        if not cfg.include_credentials:
            for r in rows:
                r["password"] = "hidden" if r.get("password") else ""
        return JSONResponse(rows)

    @app.get("/api/ips", dependencies=[Depends(auth)])
    def ips(limit: int = 100):
        rows = store.top_ips(min(max(limit, 1), 1000))
        now = time.time()
        for r in rows:
            last = r.get("last_alert_at")
            r["cooldown_left"] = max(0, int(cfg.cooldown_minutes * 60 - (now - last))) if last else 0
        return JSONResponse(rows)

    @app.get("/api/stream", dependencies=[Depends(auth)])
    async def stream(request: Request):
        return StreamingResponse(
            hub.subscribe(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    return app
