"""Send emails through the Resend REST API (with retries + idempotency keys)."""
from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from dataclasses import dataclass

import httpx

from .config import Config

log = logging.getLogger("sentinel.mailer")

RESEND_URL = "https://api.resend.com/emails"


@dataclass
class SendResult:
    ok: bool
    status: str          # sent | dry-run | failed
    resend_id: str = ""
    error: str = ""


class Mailer:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.http = httpx.AsyncClient(timeout=20.0)

    async def close(self) -> None:
        await self.http.aclose()

    async def send(self, subject: str, html: str, text: str, idempotency_key: str,
                   tags: dict[str, str] | None = None) -> SendResult:
        if self.cfg.dry_run:
            return self._write_outbox(subject, html, text, idempotency_key)

        payload: dict = {
            "from": self.cfg.mail_from,
            "to": self.cfg.mail_to,
            "subject": subject,
            "html": html,
            "text": text,
        }
        if self.cfg.mail_reply_to:
            payload["reply_to"] = self.cfg.mail_reply_to
        if tags:
            # Resend tag values: ASCII letters, numbers, underscores, dashes only.
            payload["tags"] = [
                {"name": k, "value": re.sub(r"[^A-Za-z0-9_-]", "_", v)[:256]} for k, v in tags.items()
            ]
        headers = {
            "Authorization": f"Bearer {self.cfg.resend_api_key}",
            "Idempotency-Key": idempotency_key[:256],
        }

        delay = 2.0
        last_err = ""
        for attempt in range(1, 5):
            try:
                r = await self.http.post(RESEND_URL, json=payload, headers=headers)
            except httpx.HTTPError as exc:
                last_err = f"network error: {exc}"
            else:
                if r.status_code < 300:
                    rid = r.json().get("id", "")
                    log.info("email sent via Resend id=%s subject=%r", rid, subject)
                    return SendResult(True, "sent", resend_id=rid)
                last_err = f"HTTP {r.status_code}: {r.text[:300]}"
                if r.status_code not in (429, 500, 502, 503, 504):
                    break  # 4xx = config problem, retrying won't help
            log.warning("Resend attempt %d failed: %s", attempt, last_err)
            await asyncio.sleep(delay)
            delay *= 2
        log.error("giving up on email %r: %s", subject, last_err)
        return SendResult(False, "failed", error=last_err)

    def _write_outbox(self, subject: str, html: str, text: str, key: str) -> SendResult:
        os.makedirs(self.cfg.outbox_dir, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", key)[:120]
        base = os.path.join(self.cfg.outbox_dir, f"{int(time.time())}_{safe}")
        with open(base + ".html", "w", encoding="utf-8") as fh:
            fh.write(html)
        with open(base + ".txt", "w", encoding="utf-8") as fh:
            fh.write(f"Subject: {subject}\nTo: {', '.join(self.cfg.mail_to)}\n\n{text}")
        log.info("DRY_RUN: email written to %s.html (%r)", base, subject)
        return SendResult(True, "dry-run")
