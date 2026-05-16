"""
ingestors/crowdsec.py — Paginated CrowdSec LAPI alert fetcher.

Handles JWT auth (with auto-refresh), time-window based pagination,
and yields alert dicts one at a time so the main pipeline can stream
them into the queue.

NOTE: The CrowdSec LAPI /alerts endpoint does NOT support an `offset`
parameter. Pagination is achieved by splitting the lookback period into
time chunks using the `since` and `until` query params (Go duration
strings, e.g. "720h").
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import AsyncIterator

import httpx
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
    retry_if_exception_type,
)

from config import settings

logger = logging.getLogger(__name__)

_RETRY_EXCEPTIONS = (httpx.TransportError, httpx.TimeoutException)

# Minimum chunk size (in hours) before we stop subdividing
_MIN_CHUNK_HOURS = 1


class CrowdSecIngestor:
    """
    Fetches historical alerts from the CrowdSec LAPI.
    Handles auth token refresh, time-window pagination, and graceful
    degradation.
    """

    def __init__(self):
        self._client = httpx.AsyncClient(
            base_url=settings.crowdsec_url,
            timeout=30.0,
        )
        self._token: str | None = None
        self._token_expires: float = 0.0

    async def close(self) -> None:
        await self._client.aclose()

    async def _get_token(self) -> str:
        if self._token and time.time() < self._token_expires:
            return self._token

        logger.debug("CrowdSec: refreshing JWT token")
        resp = await self._client.post(
            "/watchers/login",
            json={
                "machine_id": settings.machine_id,
                "password": settings.machine_password,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        self._token = data["token"]
        self._token_expires = time.time() + 3500  # tokens valid ~1 hr
        return self._token

    @retry(
        stop=stop_after_attempt(4),
        wait=wait_exponential(multiplier=1, min=2, max=30),
        retry=retry_if_exception_type(_RETRY_EXCEPTIONS),
        reraise=True,
    )
    async def _fetch_chunk(
        self,
        limit: int,
        since_hours: int | None = None,
        until_hours: int | None = None,
    ) -> list[dict]:
        """
        Fetch alerts within a time window.

        Args:
            limit: Max number of alerts to return.
            since_hours: If set, only alerts newer than this many hours ago.
                         Translates to the CrowdSec `since` param (e.g. "720h").
            until_hours: If set, only alerts older than this many hours ago.
                         Translates to the CrowdSec `until` param (e.g. "360h").
        """
        token = await self._get_token()
        params: dict[str, str] = {"limit": str(limit)}

        if since_hours is not None:
            params["since"] = f"{since_hours}h"
        if until_hours is not None:
            params["until"] = f"{until_hours}h"

        resp = await self._client.get(
            "/alerts",
            headers={"Authorization": f"Bearer {token}"},
            params=params,
        )
        if resp.status_code == 401:
            # Force token refresh on next call
            self._token = None
            raise httpx.TransportError("Token expired, will refresh")
        resp.raise_for_status()
        data = resp.json()

        # CrowdSec returns either a list or null (no alerts)
        if data is None:
            return []
        if isinstance(data, list):
            return data
        return data.get("items", [])

    async def count_alerts(self) -> int:
        """
        Get an approximate total count for progress bar initialisation.
        Fetches a single alert with limit=1 to check the response shape.
        Many LAPI versions return a total in the envelope; otherwise we
        return -1 (show indeterminate bar).
        """
        token = await self._get_token()
        lookback_hours = settings.crowdsec_lookback_days * 24

        try:
            resp = await self._client.get(
                "/alerts",
                headers={"Authorization": f"Bearer {token}"},
                params={
                    "limit": "1",
                    "since": f"{lookback_hours}h",
                },
            )
            resp.raise_for_status()
            data = resp.json()
            if isinstance(data, dict):
                return data.get("total", data.get("count", 0))
            # If it returned a bare list we must paginate to find total
            return -1  # unknown — show indeterminate bar
        except Exception:
            return -1

    async def stream_alerts(
        self, already_ingested: set[str] | None = None
    ) -> AsyncIterator[tuple[dict, str, bool]]:
        """
        Async generator: yields (alert_dict, source_id, skipped) tuples.
        Skips alerts whose source_id is in already_ingested.

        Pagination strategy:
        Since the CrowdSec LAPI has no `offset` param, we split the
        lookback period into day-sized time chunks using `since` / `until`
        (Go duration strings). We walk from OLDEST to NEWEST so that
        alerts are yielded in roughly chronological order.

        If a single chunk returns exactly `limit` results (meaning there
        could be more alerts in that window), we subdivide the chunk into
        halves and retry — down to a minimum of 1-hour granularity.
        """
        limit = settings.crowdsec_fetch_limit
        already_ingested = already_ingested or set()
        lookback_hours = settings.crowdsec_lookback_days * 24
        chunk_hours = 24  # start with 1-day chunks

        # Track seen alert IDs to deduplicate across chunk boundaries
        seen_ids: set[int] = set()

        # Build a list of (since_h, until_h) windows, oldest first.
        # since=720h means "newer than 720h ago", until=696h means "older
        # than 696h ago". Together they define a 24h window ending 696h ago.
        chunks = self._build_time_chunks(lookback_hours, chunk_hours)
        total_chunks = len(chunks)

        logger.info(
            "CrowdSec: streaming alerts from last %d days (%d chunks of %dh)",
            settings.crowdsec_lookback_days,
            total_chunks,
            chunk_hours,
        )

        for chunk_idx, (since_h, until_h) in enumerate(chunks):
            async for alert, source_id, skipped in self._process_chunk(
                since_h, until_h, limit, already_ingested, seen_ids
            ):
                yield alert, source_id, skipped

            if (chunk_idx + 1) % 10 == 0:
                logger.debug(
                    "CrowdSec: processed %d/%d time chunks, %d unique alerts so far",
                    chunk_idx + 1, total_chunks, len(seen_ids),
                )

            # Small pause between chunks to be respectful to the LAPI
            await asyncio.sleep(0.1)

        logger.info(
            "CrowdSec: finished streaming — %d unique alerts yielded", len(seen_ids)
        )

    async def _process_chunk(
        self,
        since_h: int,
        until_h: int | None,
        limit: int,
        already_ingested: set[str],
        seen_ids: set[int],
    ) -> AsyncIterator[tuple[dict, str, bool]]:
        """
        Fetch alerts for a single time chunk. If the result set hits the
        limit ceiling, recursively subdivide into smaller sub-chunks.
        """
        try:
            page = await self._fetch_chunk(limit, since_hours=since_h, until_hours=until_h)
        except Exception as exc:
            logger.error(
                "CrowdSec: failed to fetch chunk since=%dh until=%sh: %s",
                since_h, until_h, exc,
            )
            return

        if not page:
            return

        # Check if we might be missing alerts (hit the limit)
        if len(page) >= limit:
            chunk_span = since_h - (until_h or 0)
            half = chunk_span // 2

            if half >= _MIN_CHUNK_HOURS:
                # Subdivide: split this chunk into two halves
                mid_h = (until_h or 0) + half
                logger.debug(
                    "CrowdSec: chunk since=%dh until=%sh hit limit (%d), "
                    "subdividing at %dh",
                    since_h, until_h, limit, mid_h,
                )

                # Older half first (walking oldest → newest)
                async for item in self._process_chunk(
                    since_h, mid_h, limit, already_ingested, seen_ids
                ):
                    yield item

                # Newer half
                async for item in self._process_chunk(
                    mid_h, until_h, limit, already_ingested, seen_ids
                ):
                    yield item
                return
            else:
                logger.warning(
                    "CrowdSec: chunk since=%dh until=%sh has %d alerts "
                    "(at minimum granularity) — some alerts may be missed",
                    since_h, until_h, len(page),
                )

        # Yield alerts, deduplicating by ID
        for alert in page:
            alert_id = alert.get("id")
            if alert_id is not None and alert_id in seen_ids:
                continue
            if alert_id is not None:
                seen_ids.add(alert_id)

            source_id = f"crowdsec:{alert_id}"
            if source_id in already_ingested:
                yield alert, source_id, True  # (alert, source_id, skipped)
            else:
                yield alert, source_id, False

    @staticmethod
    def _build_time_chunks(
        lookback_hours: int, chunk_hours: int
    ) -> list[tuple[int, int | None]]:
        """
        Build a list of (since_h, until_h) pairs covering the full lookback,
        ordered from OLDEST to NEWEST.

        Example with lookback=72h, chunk=24h:
          [(72, 48), (48, 24), (24, None)]
                                     ^^^^ None = no upper bound (up to now)
        """
        chunks: list[tuple[int, int | None]] = []
        cursor = lookback_hours

        while cursor > 0:
            window_end = cursor - chunk_hours
            if window_end <= 0:
                # Last chunk: from cursor hours ago up to now
                chunks.append((cursor, None))
            else:
                chunks.append((cursor, window_end))
            cursor = window_end

        return chunks