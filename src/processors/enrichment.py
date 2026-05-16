"""
processors/enrichment.py — IP enrichment via IPInfo + AbuseIPDB.

Results are cached in a local SQLite DB so we don't burn API quota on
re-runs or repeated IPs. Private/reserved IPs are short-circuited.
"""
from __future__ import annotations

import asyncio
import aiosqlite
import ipaddress
import json
import logging
from datetime import datetime, timezone, timedelta
from pathlib import Path

import httpx

from config import settings

logger = logging.getLogger(__name__)

CACHE_DB = Path(".enrichment_cache.db")

# RFC-1918 + loopback + link-local — never enrich these
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]


def is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        return False


class EnrichmentResult:
    __slots__ = (
        "ip", "country", "country_name", "city", "asn", "org",
        "abuse_score", "abuse_reports", "is_private", "error",
    )

    def __init__(self, ip: str):
        self.ip = ip
        self.country: str = "??"
        self.country_name: str = "Unknown"
        self.city: str = ""
        self.asn: str = ""
        self.org: str = ""
        self.abuse_score: int = 0
        self.abuse_reports: int = 0
        self.is_private: bool = False
        self.error: str | None = None

    def to_text(self) -> str:
        """Human-readable text that Graphiti will include in the episode."""
        if self.is_private:
            return f"IP {self.ip} is a private/internal network address."
        parts = [f"IP {self.ip} geolocation: {self.city}, {self.country_name} ({self.country})."]
        if self.asn:
            parts.append(f"Autonomous System: {self.asn} ({self.org}).")
        if self.abuse_score > 0:
            parts.append(
                f"AbuseIPDB confidence score: {self.abuse_score}/100. "
                f"Previously reported {self.abuse_reports} times."
            )
        return " ".join(parts)

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in self.__slots__}


class Enricher:
    """Async IP enricher with in-memory + SQLite cache."""

    def __init__(self):
        self._mem_cache: dict[str, EnrichmentResult] = {}
        self._db: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()
        self._ttl = timedelta(hours=settings.enrichment_cache_ttl_hours)
        self._http: httpx.AsyncClient | None = None

    async def connect(self) -> None:
        self._db = await aiosqlite.connect(CACHE_DB)
        await self._db.execute(
            """
            CREATE TABLE IF NOT EXISTS enrichment_cache (
                ip          TEXT PRIMARY KEY,
                data        TEXT NOT NULL,
                cached_at   TEXT NOT NULL
            )
            """
        )
        await self._db.commit()
        self._http = httpx.AsyncClient(timeout=10.0)

    async def close(self) -> None:
        if self._http:
            await self._http.aclose()
        if self._db:
            await self._db.close()

    async def enrich(self, ip: str) -> EnrichmentResult:
        result = EnrichmentResult(ip)

        if is_private_ip(ip):
            result.is_private = True
            return result

        # 1. In-memory cache
        if ip in self._mem_cache:
            return self._mem_cache[ip]

        # 2. SQLite cache
        cached = await self._load_from_db(ip)
        if cached:
            self._mem_cache[ip] = cached
            return cached

        # 3. Fetch from APIs
        await asyncio.gather(
            self._fetch_ipinfo(ip, result),
            self._fetch_abuseipdb(ip, result),
            return_exceptions=True,
        )

        # Store in both caches
        await self._save_to_db(ip, result)
        self._mem_cache[ip] = result
        return result

    async def _fetch_ipinfo(self, ip: str, result: EnrichmentResult) -> None:
        if not settings.ipinfo_token:
            return
        try:
            url = f"https://ipinfo.io/{ip}/json?token={settings.ipinfo_token}"
            resp = await self._http.get(url)
            if resp.status_code == 200:
                data = resp.json()
                result.country = data.get("country", "??")
                result.country_name = data.get("country", "??")  # ipinfo country code
                result.city = data.get("city", "")
                org = data.get("org", "")       # "AS12345 SomeOrg"
                if org:
                    parts = org.split(" ", 1)
                    result.asn = parts[0] if parts else ""
                    result.org = parts[1] if len(parts) > 1 else ""
        except Exception as exc:
            logger.debug("IPInfo failed for %s: %s", ip, exc)

    async def _fetch_abuseipdb(self, ip: str, result: EnrichmentResult) -> None:
        if not settings.abuseipdb_key:
            return
        try:
            resp = await self._http.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": settings.abuseipdb_key, "Accept": "application/json"},
            )
            if resp.status_code == 200:
                data = resp.json().get("data", {})
                result.abuse_score = data.get("abuseConfidenceScore", 0)
                result.abuse_reports = data.get("totalReports", 0)
                # Fill country from AbuseIPDB if IPInfo wasn't available
                if result.country == "??":
                    result.country = data.get("countryCode", "??")
        except Exception as exc:
            logger.debug("AbuseIPDB failed for %s: %s", ip, exc)

    async def _load_from_db(self, ip: str) -> EnrichmentResult | None:
        async with self._lock:
            async with self._db.execute(
                "SELECT data, cached_at FROM enrichment_cache WHERE ip=?", (ip,)
            ) as cursor:
                row = await cursor.fetchone()
        if not row:
            return None
        cached_at = datetime.fromisoformat(row[1])
        if datetime.now(timezone.utc) - cached_at > self._ttl:
            return None  # expired
        result = EnrichmentResult(ip)
        for k, v in json.loads(row[0]).items():
            if hasattr(result, k):
                setattr(result, k, v)
        return result

    async def _save_to_db(self, ip: str, result: EnrichmentResult) -> None:
        async with self._lock:
            await self._db.execute(
                "INSERT OR REPLACE INTO enrichment_cache (ip, data, cached_at) VALUES (?, ?, ?)",
                (ip, json.dumps(result.to_dict()), datetime.now(timezone.utc).isoformat()),
            )
            await self._db.commit()