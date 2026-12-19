"""IP enrichment: geo / ASN (ipinfo.io or ip-api.com) + optional AbuseIPDB reputation."""
from __future__ import annotations

import ipaddress
import logging
from typing import Any

import httpx

from .config import Config
from .store import Store

log = logging.getLogger("sentinel.enrich")

CACHE_SECONDS = 24 * 3600


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def cc_label(cc: str, public: bool = True) -> str:
    """Short plain-text location tag: ISO country code, LAN, or ??."""
    cc = (cc or "").upper()
    if not public:
        return "LAN"
    return cc if len(cc) == 2 and cc.isalpha() else "??"


class Enricher:
    def __init__(self, cfg: Config, store: Store):
        self.cfg = cfg
        self.store = store
        self.http = httpx.AsyncClient(timeout=8.0, headers={"User-Agent": "beelzebub-sentinel/1.0"})

    async def close(self) -> None:
        await self.http.aclose()

    async def lookup(self, ip: str) -> dict[str, Any]:
        base = {"ip": ip, "public": is_public(ip)}
        if not base["public"]:
            base.update(country="Private network", country_code="", cc="LAN")
            if not self.store.get_enrichment(ip, CACHE_SECONDS):
                self.store.put_enrichment(ip, base)
            return base
        if not self.cfg.enrich:
            base["cc"] = "??"
            return base

        cached = self.store.get_enrichment(ip, CACHE_SECONDS)
        if cached:
            cached.pop("flag", None)  # entries cached by v1.0 carried an emoji flag
            cached.setdefault("cc", cc_label(cached.get("country_code", ""), cached.get("public", True)))
            return cached

        data = dict(base)
        try:
            data.update(await (self._ipinfo(ip) if self.cfg.ipinfo_token else self._ipapi(ip)))
        except Exception as exc:  # noqa: BLE001
            log.warning("geo lookup failed for %s: %s", ip, exc)
        if self.cfg.abuseipdb_api_key:
            try:
                data["abuse"] = await self._abuseipdb(ip)
            except Exception as exc:  # noqa: BLE001
                log.warning("AbuseIPDB lookup failed for %s: %s", ip, exc)
        data["cc"] = cc_label(data.get("country_code", ""))
        self.store.put_enrichment(ip, data)
        return data

    async def _ipapi(self, ip: str) -> dict[str, Any]:
        # Free tier: HTTP only, 45 req/min, non-commercial use.
        fields = "status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting"
        r = await self.http.get(f"http://ip-api.com/json/{ip}", params={"fields": fields})
        r.raise_for_status()
        j = r.json()
        if j.get("status") != "success":
            raise RuntimeError(j.get("message", "ip-api error"))
        return {
            "country": j.get("country", ""),
            "country_code": j.get("countryCode", ""),
            "region": j.get("regionName", ""),
            "city": j.get("city", ""),
            "lat": j.get("lat"),
            "lon": j.get("lon"),
            "timezone": j.get("timezone", ""),
            "isp": j.get("isp", ""),
            "org": j.get("org", ""),
            "asn": j.get("as", ""),
            "as_name": j.get("asname", ""),
            "rdns": j.get("reverse", ""),
            "is_proxy": bool(j.get("proxy")),
            "is_hosting": bool(j.get("hosting")),
            "is_mobile": bool(j.get("mobile")),
            "geo_source": "ip-api.com",
        }

    async def _ipinfo(self, ip: str) -> dict[str, Any]:
        r = await self.http.get(f"https://ipinfo.io/{ip}/json", params={"token": self.cfg.ipinfo_token})
        r.raise_for_status()
        j = r.json()
        lat, lon = (j.get("loc", ",").split(",") + [None, None])[:2]
        org = j.get("org", "")
        asn, _, as_name = org.partition(" ")
        return {
            "country": j.get("country", ""),
            "country_code": j.get("country", ""),
            "region": j.get("region", ""),
            "city": j.get("city", ""),
            "lat": float(lat) if lat else None,
            "lon": float(lon) if lon else None,
            "timezone": j.get("timezone", ""),
            "isp": as_name,
            "org": org,
            "asn": asn,
            "as_name": as_name,
            "rdns": j.get("hostname", ""),
            "geo_source": "ipinfo.io",
        }

    async def _abuseipdb(self, ip: str) -> dict[str, Any]:
        r = await self.http.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": self.cfg.abuseipdb_api_key, "Accept": "application/json"},
        )
        r.raise_for_status()
        d = r.json().get("data", {})
        return {
            "score": d.get("abuseConfidenceScore", 0),
            "reports": d.get("totalReports", 0),
            "usage_type": d.get("usageType", ""),
            "domain": d.get("domain", ""),
            "is_tor": bool(d.get("isTor")),
            "last_reported": d.get("lastReportedAt", ""),
        }
