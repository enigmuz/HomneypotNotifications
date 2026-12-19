# Beelzebub Sentinel

Real-time monitoring and **email alerting** for the [Beelzebub](https://github.com/beelzebub-labs/beelzebub) honeypot.

Sentinel follows Beelzebub's logs (the same stream you see with `docker compose logs -f beelzebub`), pulls out the **source IP** of every attacker event, enriches it (geo, ISP, ASN, rDNS, AbuseIPDB score) and sends a clean HTML alert through **[Resend](https://resend.com)**. Each IP is emailed **once per 2-hour cooldown**, however many times it hits you. A live web dashboard shows the attack feed as it happens.

```
┌────────────┐  stdout   ┌──────────────────┐ read-only ┌────────────────────────────── Sentinel ─────────────────────────────┐
│ Beelzebub  │ ────────> │  Docker engine   │ ────────> │ parser → SQLite → cooldown/batching → enrich → Jinja2 → Resend API │──> email
│ (honeypot) │  or file  │ (socket-proxy)   │  log API  │                    └──────────────> SSE live dashboard :8088      │
└────────────┘ (watchdog)└──────────────────┘           └─────────────────────────────────────────────────────────────────────┘
```

| Email alert | Live dashboard |
|---|---|
| <img src="docs/email-preview.png" width="360"> | <img src="docs/dashboard.png" width="520"> |

## Features

- **Two log sources**
  - `docker` (default): streams the Beelzebub container's logs through the Docker API, finds the container by name **or** compose service name and reconnects when the honeypot restarts. You don't need to change the Beelzebub config.
  - `file`: tails a log file with **watchdog** (inotify), handling truncation and rotation.
- **Per-IP cooldown**: the first hit from an IP sends an email. Further traffic within `ALERT_COOLDOWN_MINUTES` (default **120**) is counted but not mailed. Once the cooldown has passed, the next hit sends a new email, which reports how many events were suppressed in between. State is kept in SQLite, so restarts don't trigger duplicate emails.
- **Session batching**: Sentinel waits `ALERT_DELAY_SECONDS` after the first hit, so one email holds the whole session (credentials tried, shell commands, HTTP paths) rather than just "connection started".
- **Burst protection**: when the hourly email cap is reached, new IPs are rolled into a single **digest email**. This protects your Resend quota when a botnet sweeps the box.
- **Enrichment**: country/flag, city, ISP, ASN, reverse DNS, hosting/proxy/mobile flags (ip-api.com, or ipinfo.io if you add a token), and an optional **AbuseIPDB** confidence score. Results are cached for 24h.
- **Email template**: a light, table-based HTML email in black, white and red, with a severity badge (LOW / MEDIUM / HIGH), credential table, terminal-style command block, HTTP requests, timeline and one-click pivots (AbuseIPDB, VirusTotal, Shodan, GreyNoise, Censys, ipinfo). A plain-text part is included.
- **Live dashboard**: an SSE live feed with the action taken per event, an attacker table with a per-IP **cooldown countdown**, daily stats, protocol and country breakdowns, a filter, and a light/dark theme (`?theme=dark`). A notice appears when an email is sent or fails.
- **Hardened container**: non-root, read-only root fs, `cap_drop: ALL`, `no-new-privileges`. Docker access goes through a **read-only socket proxy**, so the container cannot start, stop or exec anything.

## Quick start

On the honeypot machine, with Beelzebub already running:

```bash
git clone <this repo> beelzebub-sentinel && cd beelzebub-sentinel
cp .env.example .env
nano .env                 # set RESEND_API_KEY, MAIL_FROM, MAIL_TO (see below)
docker compose up -d --build
docker compose logs -f sentinel     # live attacker feed in your terminal
```

Send yourself a sample alert to check the Resend setup:

```bash
docker compose run --rm sentinel test-email
```

Then interact with the honeypot (for example `ssh root@<honeypot-ip>`). About 20 seconds later you should get an email.

### Resend setup (enigmuz.online)

1. In Resend, open **Domains → Add domain** and enter `enigmuz.online`. A subdomain such as `mail.enigmuz.online` is also fine.
2. Add the DNS records Resend shows you (SPF/DKIM, plus the MX for the bounce domain) at your DNS provider, then click **Verify**.
3. Create an API key with **Sending access** at **API Keys**, and put it in `.env` as `RESEND_API_KEY`.
4. Set `MAIL_FROM` to any address on the verified domain. The mailbox does not have to exist:
   ```
   MAIL_FROM=Honeypot Sentinel <honeypot@enigmuz.online>
   MAIL_TO=you@yourmail.com,soc@yourmail.com
   ```

> The `from` domain must exactly match the verified domain. If you verified `mail.enigmuz.online`, send from `something@mail.enigmuz.online`.

### Dashboard

The dashboard is bound to **127.0.0.1** on the host on purpose, because this machine is internet-facing. Open it through an SSH tunnel:

```bash
ssh -L 8088:127.0.0.1:8088 user@honeypot-host
# then browse http://localhost:8088
```

Set `DASHBOARD_USER` / `DASHBOARD_PASSWORD` to add HTTP basic auth as well.

## Configuration

All settings live in `.env`. See [`.env.example`](.env.example) for the full annotated list.

| Variable | Default | What it does |
|---|---|---|
| `RESEND_API_KEY` | (none) | **Required.** Resend API key |
| `MAIL_FROM` | `Beelzebub Sentinel <alerts@enigmuz.online>` | Sender, on a verified domain |
| `MAIL_TO` | (none) | **Required.** Comma-separated recipients |
| `ALERT_COOLDOWN_MINUTES` | `120` | Minimum gap between emails for the same IP |
| `ALERT_DELAY_SECONDS` | `20` | Collect the session for this long before emailing |
| `MAX_EMAILS_PER_HOUR` | `30` | Above this, new IPs go into a digest email (`0` = no cap) |
| `IGNORE_IPS` | (none) | IPs/CIDRs that never alert, e.g. your own |
| `ALERT_PRIVATE_IPS` | `true` | Alert on LAN/private sources (set `false` in production) |
| `INCLUDE_CREDENTIALS` | `true` | Show attacker usernames/passwords in emails and the dashboard |
| `LOG_SOURCE` | `docker` | `docker` or `file` |
| `BEELZEBUB_CONTAINER` | `beelzebub` | Container name **or** compose service name |
| `BEELZEBUB_LOG_FILE` | `/logs/beelzebub.log` | Path inside the container when `LOG_SOURCE=file` |
| `IPINFO_TOKEN` | (none) | Use ipinfo.io (HTTPS) rather than ip-api.com |
| `ABUSEIPDB_API_KEY` | (none) | Adds abuse score and report count |
| `DRY_RUN` | `false` | Write emails to `/data/outbox/` instead of sending |
| `SENSOR_NAME` | `beelzebub-01` | Shown in emails and the dashboard |
| `TZ` | `UTC` | Timezone used in emails, e.g. `Asia/Colombo` |
| `RETENTION_DAYS` | `30` | Events older than this are pruned |

### How the cooldown works

```
10:00  45.95.x.x  SSH login root / 123456   ALERT     (collects the session for 20 s)
10:00  45.95.x.x  $ uname -a                BATCHED   (goes into the same email)
10:00             --- email sent ---
10:45  45.95.x.x  SSH login admin / admin   COOLDOWN  (counted, no email)
11:30  45.95.x.x  GET /.env                 COOLDOWN
12:05  45.95.x.x  SSH login root / root     ALERT     ("2 events suppressed since last email")
```

The cooldown is measured from the **last email sent for that IP**. If a Resend call fails, the IP is not marked as alerted, so its next event tries again.

### Using a log file instead of Docker (watchdog mode)

If Beelzebub writes its log to a file on the host:

1. Mount that directory into Sentinel in `docker-compose.yml`:
   ```yaml
   volumes:
     - /opt/beelzebub/logs:/logs:ro
   ```
2. In `.env`, set `LOG_SOURCE=file` and point `BEELZEBUB_LOG_FILE` at the file, e.g. `/logs/beelzebub.log`.
3. For NFS or other mounts where inotify doesn't fire, also set `WATCHDOG_POLLING=true`.

In this mode the `socket-proxy` service isn't needed and can be removed.

## CLI

```bash
docker compose run --rm sentinel test-email          # sample alert through Resend
docker compose run --rm sentinel test-email --ip 1.2.3.4
make parse                                           # check how current beelzebub logs parse
docker logs <beelzebub-container> | docker compose run --rm -T sentinel parse
```

The `make` targets are `up`, `down`, `restart`, `logs`, `ps`, `test-email`, `parse` and `test`.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt pytest
python -m pytest -q
# run locally against a file, without sending email:
LOG_SOURCE=file BEELZEBUB_LOG_FILE=./beelzebub.log DRY_RUN=true MAIL_TO=x@y.z DB_PATH=./data/s.db python -m sentinel run
```

## Project layout

```
sentinel/
  __main__.py        CLI (run | test-email | parse)
  app.py             wiring: source → parser → store → alerts → dashboard
  config.py          .env → Config
  parser.py          Beelzebub JSON line → HoneypotEvent
  sources.py         DockerLogSource (Docker API) / FileLogSource (watchdog)
  store.py           SQLite: events, per-IP state, enrichment cache, email log
  alerts.py          cooldown, session batching, hourly cap + digest, template context
  enrich.py          ip-api / ipinfo / AbuseIPDB
  mailer.py          Resend REST client (retries + idempotency keys)
  web.py             FastAPI dashboard + SSE
  templates/         alert + digest emails (HTML + text)
  static/            dashboard.html
tests/               pytest suite
```

## Security notes

- The honeypot host is hostile territory. Sentinel never executes anything from attacker input. Commands and credentials are HTML-escaped in emails and in the dashboard.
- Docker access goes through `tecnativa/docker-socket-proxy` with `CONTAINERS=1, POST=0`, which allows read-only container listing and logs only. Mounting the raw socket would give root-equivalent access.
- Keep `.env` out of git. It is already in `.gitignore`.
- The free tier of ip-api.com is HTTP-only and for non-commercial use. For production or company use, set `IPINFO_TOKEN`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `waiting for container 'beelzebub'` | Set `BEELZEBUB_CONTAINER` to the name shown by `docker ps`, or to its compose service name |
| Dashboard dot is red | The log source isn't connected. Check `docker compose logs sentinel` |
| `HTTP 403` from Resend | The `MAIL_FROM` domain isn't verified, or doesn't exactly match the verified domain |
| `HTTP 401` from Resend | Wrong or revoked `RESEND_API_KEY` |
| Too many emails | Lower `MAX_EMAILS_PER_HOUR`, raise `ALERT_COOLDOWN_MINUTES`, add `IGNORE_IPS` |
| No email after testing from home | Your IP may be in cooldown. Check the dashboard countdown, or delete the `sentinel-data` volume |

## License

MIT
