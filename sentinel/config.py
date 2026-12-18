"""Runtime configuration, loaded from environment variables (.env)."""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from zoneinfo import ZoneInfo


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on", "y"}


def _int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    return int(raw) if raw else default


def _str(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def _list(name: str) -> list[str]:
    return [p.strip() for p in os.getenv(name, "").split(",") if p.strip()]


@dataclass
class Config:
    # --- Log source ---------------------------------------------------------
    log_source: str = "docker"                 # docker | file
    container: str = "beelzebub"               # container name OR compose service name
    log_file: str = "/logs/beelzebub.log"      # used when log_source=file
    watchdog_polling: bool = False             # use polling observer (NFS / odd mounts)
    replay_history: bool = False               # docker: also process logs from before start

    # --- Alerting -----------------------------------------------------------
    cooldown_minutes: int = 120                # same IP is re-alerted only after this
    alert_delay_seconds: int = 20              # collect a session's events before mailing
    max_emails_per_hour: int = 30              # beyond this, IPs go into a digest email
    ignore_networks: list = field(default_factory=list)
    alert_private_ips: bool = True
    include_credentials: bool = True

    # --- Resend -------------------------------------------------------------
    resend_api_key: str = ""
    mail_from: str = "Beelzebub Sentinel <alerts@enigmuz.online>"
    mail_to: list = field(default_factory=list)
    mail_reply_to: str = ""
    subject_prefix: str = "[Honeypot]"
    dry_run: bool = False                      # write emails to /data/outbox instead of sending

    # --- Enrichment ---------------------------------------------------------
    enrich: bool = True
    ipinfo_token: str = ""
    abuseipdb_api_key: str = ""

    # --- Dashboard ----------------------------------------------------------
    dashboard_enabled: bool = True
    dashboard_host: str = "0.0.0.0"
    dashboard_port: int = 8088
    dashboard_user: str = ""
    dashboard_password: str = ""

    # --- Misc ---------------------------------------------------------------
    sensor_name: str = "beelzebub-01"
    tz: ZoneInfo = field(default_factory=lambda: ZoneInfo("UTC"))
    db_path: str = "/data/sentinel.db"
    outbox_dir: str = "/data/outbox"
    retention_days: int = 30
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> "Config":
        nets = []
        for item in _list("IGNORE_IPS"):
            nets.append(ipaddress.ip_network(item, strict=False))
        try:
            tz = ZoneInfo(_str("TZ", "UTC") or "UTC")
        except Exception:  # noqa: BLE001
            tz = ZoneInfo("UTC")
        data_dir = os.path.dirname(_str("DB_PATH", "/data/sentinel.db")) or "."
        return cls(
            log_source=_str("LOG_SOURCE", "docker").lower(),
            container=_str("BEELZEBUB_CONTAINER", "beelzebub"),
            log_file=_str("BEELZEBUB_LOG_FILE", "/logs/beelzebub.log"),
            watchdog_polling=_bool("WATCHDOG_POLLING", False),
            replay_history=_bool("REPLAY_HISTORY", False),
            cooldown_minutes=_int("ALERT_COOLDOWN_MINUTES", 120),
            alert_delay_seconds=_int("ALERT_DELAY_SECONDS", 20),
            max_emails_per_hour=_int("MAX_EMAILS_PER_HOUR", 30),
            ignore_networks=nets,
            alert_private_ips=_bool("ALERT_PRIVATE_IPS", True),
            include_credentials=_bool("INCLUDE_CREDENTIALS", True),
            resend_api_key=_str("RESEND_API_KEY"),
            mail_from=_str("MAIL_FROM", "Beelzebub Sentinel <alerts@enigmuz.online>"),
            mail_to=_list("MAIL_TO"),
            mail_reply_to=_str("MAIL_REPLY_TO"),
            subject_prefix=_str("MAIL_SUBJECT_PREFIX", "[Honeypot]"),
            dry_run=_bool("DRY_RUN", False),
            enrich=_bool("ENRICH_IPS", True),
            ipinfo_token=_str("IPINFO_TOKEN"),
            abuseipdb_api_key=_str("ABUSEIPDB_API_KEY"),
            dashboard_enabled=_bool("DASHBOARD_ENABLED", True),
            dashboard_host=_str("DASHBOARD_HOST", "0.0.0.0"),
            dashboard_port=_int("DASHBOARD_PORT", 8088),
            dashboard_user=_str("DASHBOARD_USER"),
            dashboard_password=_str("DASHBOARD_PASSWORD"),
            sensor_name=_str("SENSOR_NAME", "beelzebub-01"),
            tz=tz,
            db_path=_str("DB_PATH", "/data/sentinel.db"),
            outbox_dir=_str("OUTBOX_DIR", os.path.join(data_dir, "outbox")),
            retention_days=_int("RETENTION_DAYS", 30),
            log_level=_str("LOG_LEVEL", "INFO").upper(),
        )

    def validate(self) -> list[str]:
        """Return a list of human-readable problems (empty = OK)."""
        problems = []
        if self.log_source not in {"docker", "file"}:
            problems.append("LOG_SOURCE must be 'docker' or 'file'")
        if not self.dry_run:
            if not self.resend_api_key:
                problems.append("RESEND_API_KEY is not set (or set DRY_RUN=true)")
            if not self.mail_to:
                problems.append("MAIL_TO is not set")
        if self.cooldown_minutes < 0:
            problems.append("ALERT_COOLDOWN_MINUTES must be >= 0")
        return problems
