"""
utils/checkpoint.py — SQLite-backed progress tracker for resume support.

On large ingestion runs, if the process is interrupted (network blip, rate
limit, Ctrl+C), you can re-run bootstrap.py and already-ingested episodes
will be skipped based on their unique source_id.
"""
from __future__ import annotations

import asyncio
import aiosqlite
from pathlib import Path
from datetime import datetime, timezone


DB_PATH = Path(".cybergraph_checkpoint.db")


class Checkpoint:
    """
    Tracks which source records have already been ingested into the graph.
    Thread-safe via asyncio lock; all methods are async.
    """

    def __init__(self, db_path: Path = DB_PATH):
        self._db_path = db_path
        self._lock = asyncio.Lock()
        self._conn: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        self._conn = await aiosqlite.connect(self._db_path)
        await self._conn.execute("PRAGMA journal_mode=WAL")  # concurrent reads
        await self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ingested (
                source      TEXT NOT NULL,   -- e.g. "crowdsec", "nginx_403_flood"
                source_id   TEXT NOT NULL,   -- unique ID within that source
                episode_id  TEXT,            -- graphiti episode uuid (if known)
                ingested_at TEXT NOT NULL,
                PRIMARY KEY (source, source_id)
            )
            """
        )
        await self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS run_metadata (
                key   TEXT PRIMARY KEY,
                value TEXT
            )
            """
        )
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn:
            await self._conn.close()

    async def is_ingested(self, source: str, source_id: str) -> bool:
        async with self._lock:
            async with self._conn.execute(
                "SELECT 1 FROM ingested WHERE source=? AND source_id=?",
                (source, source_id),
            ) as cursor:
                return await cursor.fetchone() is not None

    async def mark_ingested(
        self,
        source: str,
        source_id: str,
        episode_id: str | None = None,
    ) -> None:
        async with self._lock:
            await self._conn.execute(
                """
                INSERT OR REPLACE INTO ingested (source, source_id, episode_id, ingested_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    source,
                    source_id,
                    episode_id,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            await self._conn.commit()

    async def count_ingested(self, source: str | None = None) -> int:
        if source:
            async with self._conn.execute(
                "SELECT COUNT(*) FROM ingested WHERE source=?", (source,)
            ) as cursor:
                row = await cursor.fetchone()
        else:
            async with self._conn.execute(
                "SELECT COUNT(*) FROM ingested"
            ) as cursor:
                row = await cursor.fetchone()
        return row[0] if row else 0

    async def set_run_meta(self, key: str, value: str) -> None:
        async with self._lock:
            await self._conn.execute(
                "INSERT OR REPLACE INTO run_metadata (key, value) VALUES (?, ?)",
                (key, value),
            )
            await self._conn.commit()

    async def get_run_meta(self, key: str) -> str | None:
        async with self._conn.execute(
            "SELECT value FROM run_metadata WHERE key=?", (key,)
        ) as cursor:
            row = await cursor.fetchone()
            return row[0] if row else None

    async def get_all_source_ids(self, source: str) -> set[str]:
        """Load all ingested IDs for a source into memory (fast bulk skip)."""
        async with self._conn.execute(
            "SELECT source_id FROM ingested WHERE source=?", (source,)
        ) as cursor:
            rows = await cursor.fetchall()
        return {r[0] for r in rows}

    async def summary(self) -> dict[str, int]:
        """Return per-source counts for the final report."""
        async with self._conn.execute(
            "SELECT source, COUNT(*) FROM ingested GROUP BY source"
        ) as cursor:
            rows = await cursor.fetchall()
        return {r[0]: r[1] for r in rows}