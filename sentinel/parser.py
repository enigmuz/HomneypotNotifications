"""Parse Beelzebub log lines into HoneypotEvent objects.

Beelzebub writes one JSON object per line, e.g.

    {"event":{"DateTime":"...","RemoteAddr":"1.2.3.4:51234","Protocol":"SSH",
              "Status":"Start","Msg":"New SSH attempt","ID":"...",
              "SourceIp":"1.2.3.4","SourcePort":"51234","User":"root",
              "Password":"123456","Description":"SSH interactive", ...},
     "level":"info","msg":"New Event","status":"Start","time":"..."}

When read through `docker compose logs` the line is prefixed with
"beelzebub-1  | " - we tolerate any prefix before the first "{".
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


@dataclass
class HoneypotEvent:
    source_ip: str
    source_port: str = ""
    protocol: str = ""
    status: str = ""
    msg: str = ""
    description: str = ""
    event_id: str = ""
    user: str = ""
    password: str = ""
    command: str = ""
    command_output: str = ""
    http_method: str = ""
    request_uri: str = ""
    user_agent: str = ""
    host_header: str = ""
    body: str = ""
    client: str = ""
    ts: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    raw: dict = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("raw", None)
        d["ts"] = self.ts.isoformat()
        return d

    @property
    def summary(self) -> str:
        """One-line human summary of what the attacker did."""
        if self.command:
            return f"$ {self.command}"
        if self.http_method or self.request_uri:
            return f"{self.http_method} {self.request_uri}".strip()
        if self.password:
            return f"login {self.user or '(empty)'} / {self.password}"
        if self.user:
            return f"session opened as {self.user}"
        return self.msg or self.status or ""


def _s(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return str(v)


def _parse_time(*candidates: Any) -> datetime:
    for c in candidates:
        if not c or not isinstance(c, str):
            continue
        txt = c.strip().replace("Z", "+00:00")
        # Go may emit nanoseconds; Python handles up to microseconds.
        if "." in txt:
            head, _, tail = txt.partition(".")
            frac = "".join(ch for ch in tail if ch.isdigit())
            rest = tail[len(frac):]
            txt = f"{head}.{frac[:6]}{rest}"
        try:
            dt = datetime.fromisoformat(txt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return datetime.now(timezone.utc)


def _valid_ip(value: str) -> Optional[str]:
    value = (value or "").strip().strip("[]")
    if not value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _ip_from_remote_addr(remote: str) -> Optional[str]:
    remote = (remote or "").strip()
    if not remote:
        return None
    if remote.startswith("["):              # [ipv6]:port
        return _valid_ip(remote[1:remote.find("]")])
    if remote.count(":") == 1:              # ipv4:port
        return _valid_ip(remote.split(":")[0])
    return _valid_ip(remote)


def parse_line(line: str) -> Optional[HoneypotEvent]:
    """Return a HoneypotEvent, or None if the line isn't an attacker event."""
    if not line:
        return None
    start = line.find("{")
    if start == -1:
        return None
    try:
        obj = json.loads(line[start:])
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None

    ev = obj.get("event")
    if not isinstance(ev, dict):
        return None

    ip = _valid_ip(_s(ev.get("SourceIp"))) or _ip_from_remote_addr(_s(ev.get("RemoteAddr")))
    if not ip:
        return None

    headers = ev.get("Headers") or ev.get("HeadersMap") or {}
    ua = _s(ev.get("UserAgent"))
    if not ua and isinstance(headers, dict):
        val = headers.get("User-Agent") or headers.get("user-agent")
        ua = _s(val[0] if isinstance(val, list) and val else val)

    return HoneypotEvent(
        source_ip=ip,
        source_port=_s(ev.get("SourcePort")),
        protocol=_s(ev.get("Protocol")).upper(),
        status=_s(ev.get("Status") or obj.get("status")),
        msg=_s(ev.get("Msg") or obj.get("msg")),
        description=_s(ev.get("Description")),
        event_id=_s(ev.get("ID")),
        user=_s(ev.get("User")),
        password=_s(ev.get("Password")),
        command=_s(ev.get("Command")),
        command_output=_s(ev.get("CommandOutput")),
        http_method=_s(ev.get("HTTPMethod")),
        request_uri=_s(ev.get("RequestURI")),
        user_agent=ua,
        host_header=_s(ev.get("HostHTTPRequest")),
        body=_s(ev.get("Body")),
        client=_s(ev.get("Client")),
        ts=_parse_time(ev.get("DateTime"), obj.get("time")),
        raw=obj,
    )
