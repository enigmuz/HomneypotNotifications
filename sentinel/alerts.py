"""Alert pipeline: per-IP cooldown, short collection window, hourly cap + digest."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Callable

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .config import Config
from .enrich import Enricher
from .mailer import Mailer
from .parser import HoneypotEvent
from .store import Store

log = logging.getLogger("sentinel.alerts")

TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "templates")


class Renderer:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.env = Environment(
            loader=FileSystemLoader(TEMPLATE_DIR),
            autoescape=select_autoescape(enabled_extensions=("html", "j2"), default=True),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self.env.filters["localtime"] = self.localtime
        self.env.filters["ago"] = self.ago
        self.text_env = Environment(loader=FileSystemLoader(TEMPLATE_DIR), autoescape=False,
                                    trim_blocks=True, lstrip_blocks=True)
        self.text_env.filters.update(self.env.filters)

    def localtime(self, ts: float | None, fmt: str = "%d %b %Y %H:%M:%S", zone: bool = True) -> str:
        if not ts:
            return "n/a"
        dt = datetime.fromtimestamp(ts, tz=timezone.utc).astimezone(self.cfg.tz)
        out = dt.strftime(fmt)
        if zone:
            off = int(dt.utcoffset().total_seconds() // 60)
            sign = "+" if off >= 0 else "-"
            out += f" UTC{sign}{abs(off) // 60:02d}:{abs(off) % 60:02d}"
        return out

    @staticmethod
    def ago(ts: float | None) -> str:
        if not ts:
            return "never"
        s = int(time.time() - ts)
        if s < 60:
            return f"{s}s ago"
        if s < 3600:
            return f"{s // 60}m ago"
        if s < 86400:
            return f"{s // 3600}h {s % 3600 // 60}m ago"
        return f"{s // 86400}d ago"

    def render(self, name: str, ctx: dict[str, Any]) -> tuple[str, str]:
        html = self.env.get_template(f"{name}.html.j2").render(**ctx)
        text = self.text_env.get_template(f"{name}.txt.j2").render(**ctx)
        return html, text


def _uniq(items, key=lambda x: x, limit: int = 30):
    seen, out = set(), []
    for it in items:
        k = key(it)
        if k in seen:
            continue
        seen.add(k)
        out.append(it)
        if len(out) >= limit:
            break
    return out


def intel_links(ip: str) -> list[tuple[str, str]]:
    return [
        ("AbuseIPDB", f"https://www.abuseipdb.com/check/{ip}"),
        ("VirusTotal", f"https://www.virustotal.com/gui/ip-address/{ip}"),
        ("Shodan", f"https://www.shodan.io/host/{ip}"),
        ("GreyNoise", f"https://viz.greynoise.io/ip/{ip}"),
        ("Censys", f"https://search.censys.io/hosts/{ip}"),
        ("ipinfo", f"https://ipinfo.io/{ip}"),
    ]


class AlertManager:
    def __init__(self, cfg: Config, store: Store, enricher: Enricher, mailer: Mailer,
                 publish: Callable[[str, dict], None]):
        self.cfg = cfg
        self.store = store
        self.enricher = enricher
        self.mailer = mailer
        self.publish = publish
        self.renderer = Renderer(cfg)
        self.pending: dict[str, dict[str, float]] = {}
        self.inflight: set[str] = set()
        self.digest: list[dict[str, Any]] = []
        self._last_prune = 0.0
        self._last_digest_try = 0.0

    # ----------------------------------------------------------------- intake
    def is_ignored(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        if not self.cfg.alert_private_ips and not addr.is_global:
            return True
        return any(addr in net for net in self.cfg.ignore_networks)

    def on_event(self, ev: HoneypotEvent) -> str:
        """Decide what happens with an event. Returns: ignored|pending|cooldown|scheduled."""
        ip = ev.source_ip
        if self.is_ignored(ip):
            return "ignored"
        if ip in self.pending or ip in self.inflight:
            return "pending"
        now = time.time()
        state = self.store.ip_state(ip) or {}
        last = state.get("last_alert_at")
        if last and now - last < self.cfg.cooldown_minutes * 60:
            self.store.bump_suppressed(ip)
            return "cooldown"
        self.pending[ip] = {
            "window_start": min(ev.ts.timestamp(), now) - 1,
            "deadline": now + max(0, self.cfg.alert_delay_seconds),
        }
        return "scheduled"

    # ------------------------------------------------------------------- loop
    async def run(self) -> None:
        while True:
            try:
                now = time.time()
                for ip in [i for i, p in self.pending.items() if p["deadline"] <= now]:
                    pend = self.pending.pop(ip)
                    self.inflight.add(ip)
                    asyncio.create_task(self._fire(ip, pend))
                if self.digest and now - self._last_digest_try >= 30:
                    self._last_digest_try = now
                    await self._flush_digest()
                if now - self._last_prune > 3600:
                    self._last_prune = now
                    n = self.store.prune(now - self.cfg.retention_days * 86400)
                    if n:
                        log.info("pruned %d events older than %d days", n, self.cfg.retention_days)
            except Exception:  # noqa: BLE001
                log.exception("alert loop error")
            await asyncio.sleep(1)

    def _cap_reached(self) -> bool:
        if self.cfg.max_emails_per_hour <= 0:
            return False
        return self.store.emails_since(time.time() - 3600) >= self.cfg.max_emails_per_hour

    async def _fire(self, ip: str, pend: dict[str, float]) -> None:
        try:
            ctx = await self.build_context(ip, pend["window_start"])
            if self._cap_reached():
                self.digest.append(ctx)
                self.store.mark_alerted(ip, time.time())
                log.warning("hourly email cap reached - %s queued for digest", ip)
                self.publish("alert", {"ip": ip, "status": "queued-digest"})
                return
            html, text = self.renderer.render("alert", ctx)
            key = f"honeypot-alert/{ip}/{int(pend['window_start'])}"
            res = await self.mailer.send(
                ctx["subject"], html, text, key,
                tags={"category": "honeypot_alert", "sensor": self.cfg.sensor_name},
            )
            self.store.log_email("alert", [ip], ctx["subject"], res.status, res.resend_id, res.error)
            if res.ok:
                self.store.mark_alerted(ip, time.time())
            self.publish("alert", {"ip": ip, "status": res.status, "subject": ctx["subject"],
                                   "error": res.error})
        except Exception:  # noqa: BLE001
            log.exception("failed to alert for %s", ip)
        finally:
            self.inflight.discard(ip)

    async def _flush_digest(self) -> None:
        if not self.digest or self._cap_reached():
            return
        batch, self.digest = self.digest[:100], self.digest[100:]
        ctx = {
            "sensor": self.cfg.sensor_name,
            "items": batch,
            "generated_at": time.time(),
            "subject": f"{self.cfg.subject_prefix} Digest: {len(batch)} new attacker IPs on {self.cfg.sensor_name}",
        }
        html, text = self.renderer.render("digest", ctx)
        res = await self.mailer.send(ctx["subject"], html, text,
                                     f"honeypot-digest/{int(time.time())}",
                                     tags={"category": "honeypot_digest"})
        self.store.log_email("digest", [c["ip"] for c in batch], ctx["subject"], res.status,
                             res.resend_id, res.error)
        if not res.ok:
            self.digest = batch + self.digest  # try again later
        self.publish("alert", {"ip": f"{len(batch)} IPs", "status": f"digest-{res.status}"})

    # ---------------------------------------------------------------- context
    async def build_context(self, ip: str, window_start: float) -> dict[str, Any]:
        state = self.store.ip_state(ip) or {}
        events = self.store.events_for_ip(ip, window_start)
        intel = await self.enricher.lookup(ip)

        creds = []
        if self.cfg.include_credentials:
            creds = _uniq(
                # only real login attempts: session-start and shell events repeat the user without a password
                [e for e in events if e.get("password")],
                key=lambda e: (e.get("user"), e.get("password")), limit=25,
            )
        commands = _uniq([e for e in events if e.get("command")], key=lambda e: e["command"], limit=40)
        http_reqs = _uniq(
            [e for e in events if e.get("http_method") or e.get("request_uri")],
            key=lambda e: (e.get("http_method"), e.get("request_uri")), limit=25,
        )
        protocols = sorted({e.get("protocol") or "?" for e in events}) or ["?"]
        services = sorted({e.get("description") for e in events if e.get("description")})
        user_agents = _uniq([e["user_agent"] for e in events if e.get("user_agent")], limit=5)

        abuse = (intel.get("abuse") or {}).get("score", 0) or 0
        if commands or abuse >= 75:
            level = "HIGH"
        elif creds or http_reqs or abuse >= 25:
            level = "MEDIUM"
        else:
            level = "LOW"

        where = ", ".join(x for x in [intel.get("city"), intel.get("region"), intel.get("country")] if x) \
            or ("Private network" if not intel.get("public") else "Unknown location")
        n = len(events)
        subject = (f"{self.cfg.subject_prefix} {level}: {ip} ({intel.get('cc', '??')}) | {'/'.join(protocols)} | "
                   f"{n} event{'s' if n != 1 else ''} | {self.cfg.sensor_name}")

        return {
            "ip": ip,
            "subject": " ".join(subject.split()),
            "sensor": self.cfg.sensor_name,
            "intel": intel,
            "level": level,
            "where": where,
            "events": events[-60:],
            "event_count": len(events),
            "first_event_ts": events[0]["ts"] if events else None,
            "last_event_ts": events[-1]["ts"] if events else None,
            "protocols": protocols,
            "services": services,
            "creds": creds,
            "commands": commands,
            "http_reqs": http_reqs,
            "user_agents": user_agents,
            "first_seen": state.get("first_seen"),
            "total_events": state.get("total_events", len(events)),
            "previous_alert": state.get("last_alert_at"),
            "alerts_sent": state.get("alerts_sent", 0),
            "suppressed": state.get("suppressed_since_alert", 0),
            "cooldown_minutes": self.cfg.cooldown_minutes,
            "links": intel_links(ip),
            "include_credentials": self.cfg.include_credentials,
            "generated_at": time.time(),
        }
