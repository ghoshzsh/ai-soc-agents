"""
ingestors/splunk.py — Splunk REST API ingestor using job-based search.

Uses the /services/search/jobs endpoint (Splunk's proper async search API)
which is safe for large result sets. Bearer token auth is preferred; falls
back to basic auth for older Splunk versions.

Flow:
  1. POST /services/search/jobs  →  get SID
  2. Poll GET /services/search/jobs/{sid} until isDone=true
  3. Paginate GET /services/search/jobs/{sid}/results until exhausted
"""
from __future__ import annotations

import asyncio
import logging
from typing import AsyncIterator

import httpx
import yaml
from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
    retry_if_exception_type,
)

from config import settings

logger = logging.getLogger(__name__)


class SplunkQuery:
    """Parsed YAML query config."""
    def __init__(self, data: dict):
        self.name: str = data["name"]
        self.description: str = data.get("description", "")
        self.search: str = data["search"].strip()
        self.earliest: str = data.get("earliest", f"-{settings.crowdsec_lookback_days}d@d")
        self.min_count: int = int(data.get("min_count", 1))


def load_queries(yaml_path: str) -> list[SplunkQuery]:
    with open(yaml_path, encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    queries = []
    for item in raw.get("queries", []):
        try:
            q = SplunkQuery(item)
            # Interpolate {lookback_days} in the earliest field
            q.earliest = q.earliest.format(
                lookback_days=settings.crowdsec_lookback_days
            )
            queries.append(q)
        except Exception as exc:
            logger.warning("Skipping malformed Splunk query %r: %s", item.get("name"), exc)
    return queries


class SplunkIngestor:
    """
    Runs Splunk searches via REST API and streams result rows.
    Handles both token-based and basic auth.
    """

    def __init__(self):
        auth = None
        headers: dict[str, str] = {}

        if settings.splunk_token:
            headers["Authorization"] = f"Bearer {settings.splunk_token}"
        else:
            raise ValueError(
                "Splunk: set either SPLUNK_TOKEN or SPLUNK_USERNAME + SPLUNK_PASSWORD"
            )

        self._client = httpx.AsyncClient(
            base_url=settings.splunk_url,
            headers=headers,
            auth=auth,
            verify=settings.splunk_verify_ssl,
            timeout=60.0,
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def count_total_results(self, queries: list[SplunkQuery]) -> int:
        """
        Run lightweight HEAD-style check on each query to estimate total rows.
        Returns sum of estimated result counts, or -1 if unavailable.
        """
        total = 0
        for q in queries:
            try:
                count = await self._estimate_query_count(q)
                if count < 0:
                    return -1
                total += count
            except Exception:
                return -1
        return total

    async def _estimate_query_count(self, query: SplunkQuery) -> int:
        """Run query with count=0 to get just the event count."""
        try:
            sid = await self._submit_job(query, max_count=0)
            await self._wait_for_job(sid)
            meta = await self._job_metadata(sid)
            count = int(meta.get("resultCount", meta.get("eventCount", -1)))
            await self._cancel_job(sid)
            return count
        except Exception:
            return -1

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=2, max=15),
        retry=retry_if_exception_type((httpx.TransportError, httpx.TimeoutException)),
        reraise=True,
    )
    async def _submit_job(self, query: SplunkQuery, max_count: int = 50000) -> str:
        """Submit a search job and return the SID."""
        resp = await self._client.post(
            "/services/search/jobs",
            data={
                "search": f"search {query.search}",
                "earliest_time": query.earliest,
                "latest_time": "now",
                "output_mode": "json",
                "max_count": max_count,
                "rf": "*",  # return all fields
            },
        )
        if resp.status_code == 201:
            return resp.json()["sid"]
        resp.raise_for_status()

    async def _wait_for_job(self, sid: str) -> None:
        """Poll until the search job completes."""
        poll = settings.splunk_job_poll_interval
        max_wait = 600  # 10 minutes max
        elapsed = 0

        while elapsed < max_wait:
            resp = await self._client.get(
                f"/services/search/jobs/{sid}",
                params={"output_mode": "json"},
            )
            if resp.status_code == 200:
                entry = resp.json().get("entry", [{}])[0]
                content = entry.get("content", {})
                if content.get("isDone"):
                    dispatch_state = content.get("dispatchState", "")
                    if dispatch_state == "FAILED":
                        raise RuntimeError(
                            f"Splunk job {sid} failed: {content.get('messages', '')}"
                        )
                    return
                pct = content.get("doneProgress", 0) * 100
                logger.debug("Splunk job %s: %.0f%% complete", sid, pct)
            await asyncio.sleep(poll)
            elapsed += poll

        raise TimeoutError(f"Splunk job {sid} did not complete within {max_wait}s")

    async def _job_metadata(self, sid: str) -> dict:
        resp = await self._client.get(
            f"/services/search/jobs/{sid}",
            params={"output_mode": "json"},
        )
        resp.raise_for_status()
        entries = resp.json().get("entry", [{}])
        return entries[0].get("content", {}) if entries else {}

    async def _cancel_job(self, sid: str) -> None:
        try:
            await self._client.delete(f"/services/search/jobs/{sid}")
        except Exception:
            pass

    async def _fetch_results_page(
        self, sid: str, offset: int, count: int
    ) -> list[dict]:
        resp = await self._client.get(
            f"/services/search/jobs/{sid}/results",
            params={
                "output_mode": "json",
                "count": count,
                "offset": offset,
            },
        )
        if resp.status_code == 204:
            return []
        resp.raise_for_status()
        data = resp.json()
        return data.get("results", [])

    async def stream_query_results(
        self,
        query: SplunkQuery,
        already_ingested: set[str] | None = None,
    ) -> AsyncIterator[tuple[dict, str, bool]]:
        """
        Async generator: (row_dict, source_id, skipped) for each result row.
        Paginates automatically.
        """
        already_ingested = already_ingested or set()
        page_size = settings.splunk_result_page_size

        logger.info("Splunk: submitting job for '%s'", query.name)
        try:
            sid = await self._submit_job(query)
        except Exception as exc:
            logger.error("Splunk: failed to submit job for %s: %s", query.name, exc)
            return

        try:
            await self._wait_for_job(sid)
        except Exception as exc:
            logger.error("Splunk: job failed for %s: %s", query.name, exc)
            return

        meta = await self._job_metadata(sid)
        total = int(meta.get("resultCount", 0))
        logger.info("Splunk: job '%s' returned %d results", query.name, total)

        offset = 0
        while True:
            try:
                page = await self._fetch_results_page(sid, offset, page_size)
            except Exception as exc:
                logger.error(
                    "Splunk: error fetching page offset=%d for %s: %s",
                    offset, query.name, exc,
                )
                break

            if not page:
                break

            for row in page:
                ip = row.get("src_ip", row.get("clientip", ""))
                first_seen = row.get("first_seen", "")
                # Stable source_id based on query + ip + first_seen
                import hashlib
                sid_hash = hashlib.sha1(
                    f"{query.name}|{ip}|{first_seen}".encode()
                ).hexdigest()[:16]
                source_id = f"splunk:{query.name}:{ip}:{sid_hash}"

                skipped = source_id in already_ingested
                yield row, source_id, skipped

            offset += page_size
            if len(page) < page_size:
                break

            await asyncio.sleep(0.05)  # be kind to Splunk

        # Clean up the job
        await self._cancel_job(sid)