import asyncio
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sentinel.alerts import AlertManager  # noqa: E402
from sentinel.app import sample_lines  # noqa: E402
from sentinel.config import Config  # noqa: E402
from sentinel.enrich import Enricher, cc_label  # noqa: E402
from sentinel.mailer import Mailer  # noqa: E402
from sentinel.parser import parse_line  # noqa: E402
from sentinel.store import Store  # noqa: E402

SSH = ('{"event":{"DateTime":"2026-12-18T10:00:00.123456789Z","RemoteAddr":"45.95.147.236:5555",'
       '"Protocol":"SSH","Status":"Start","Msg":"New SSH attempt","SourceIp":"45.95.147.236",'
       '"SourcePort":"5555","User":"root","Password":"toor"},"level":"info","msg":"New Event",'
       '"status":"Start","time":"2026-12-18T10:00:00Z"}')


def cfg(tmp_path, **kw):
    c = Config(db_path=str(tmp_path / "s.db"), outbox_dir=str(tmp_path / "outbox"),
               dry_run=True, enrich=False, mail_to=["delivered@resend.dev"], **kw)
    return c


# ----------------------------------------------------------------- parser
def test_parse_plain_json():
    ev = parse_line(SSH)
    assert ev.source_ip == "45.95.147.236"
    assert ev.protocol == "SSH" and ev.user == "root" and ev.password == "toor"
    assert ev.ts.year == 2026 and ev.ts.microsecond == 123456


def test_parse_compose_prefix():
    ev = parse_line("beelzebub-1  | " + SSH)
    assert ev and ev.source_ip == "45.95.147.236"


def test_parse_remoteaddr_fallback_ipv6():
    line = '{"event":{"RemoteAddr":"[2001:db8::1]:443","Protocol":"HTTP","HTTPMethod":"GET","RequestURI":"/"},"msg":"New Event"}'
    ev = parse_line(line)
    assert ev.source_ip == "2001:db8::1" and ev.summary == "GET /"


def test_non_event_lines_ignored():
    assert parse_line('{"level":"info","msg":"Init service SSH","port":":22"}') is None
    assert parse_line("plain text banner") is None
    assert parse_line('{"event":{"SourceIp":"not-an-ip"}}') is None


def test_cc_label():
    assert cc_label("lk") == "LK" and cc_label("", public=False) == "LAN" and cc_label("") == "??"


# --------------------------------------------------------------- cooldown
def _mgr(tmp_path, **kw):
    c = cfg(tmp_path, **kw)
    store = Store(c.db_path)
    return AlertManager(c, store, Enricher(c, store), Mailer(c), lambda *_: None), store


def test_cooldown_flow(tmp_path):
    mgr, store = _mgr(tmp_path, cooldown_minutes=120)
    ev = parse_line(SSH)
    store.add_event(ev)
    assert mgr.on_event(ev) == "scheduled"
    assert mgr.on_event(ev) == "pending"           # same session, still collecting
    mgr.pending.clear()
    store.mark_alerted(ev.source_ip, time.time())  # email went out
    assert mgr.on_event(ev) == "cooldown"
    assert store.ip_state(ev.source_ip)["suppressed_since_alert"] == 1
    store.mark_alerted(ev.source_ip, time.time() - 121 * 60)  # 2h+ later
    assert mgr.on_event(ev) == "scheduled"


def test_ignore_list(tmp_path):
    import ipaddress
    mgr, _ = _mgr(tmp_path, ignore_networks=[ipaddress.ip_network("45.95.0.0/16")])
    assert mgr.on_event(parse_line(SSH)) == "ignored"


def test_private_ips_toggle(tmp_path):
    mgr, _ = _mgr(tmp_path, alert_private_ips=False)
    ev = parse_line(SSH.replace("45.95.147.236", "192.168.1.20"))
    assert mgr.on_event(ev) == "ignored"


# ---------------------------------------------------- end-to-end dry-run
def test_fire_renders_and_writes_outbox(tmp_path):
    mgr, store = _mgr(tmp_path, alert_delay_seconds=0)
    ip = "45.95.147.236"
    for line in sample_lines(ip):
        ev = parse_line(line)
        store.add_event(ev)
        mgr.on_event(ev)

    async def go():
        pend = mgr.pending.pop(ip)
        mgr.inflight.add(ip)
        await mgr._fire(ip, pend)
    asyncio.run(go())

    st = store.ip_state(ip)
    assert st["alerts_sent"] == 1 and st["last_alert_at"]
    files = os.listdir(tmp_path / "outbox")
    html = next(f for f in files if f.endswith(".html"))
    body = (tmp_path / "outbox" / html).read_text()
    assert ip in body and "wget" in body and "P@ssw0rd123" in body and "/.env" in body


def test_hourly_cap_goes_to_digest(tmp_path):
    mgr, store = _mgr(tmp_path, max_emails_per_hour=1, alert_delay_seconds=0)
    store.log_email("alert", ["1.1.1.1"], "x", "sent")
    ip = "45.95.147.236"
    ev = parse_line(SSH)
    store.add_event(ev)
    mgr.on_event(ev)

    async def go():
        await mgr._fire(ip, mgr.pending.pop(ip))
    asyncio.run(go())
    assert len(mgr.digest) == 1
    assert store.ip_state(ip)["last_alert_at"]  # cooldown still applies
