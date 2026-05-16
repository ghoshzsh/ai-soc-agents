#!/usr/bin/env python3
"""
bootstrap.py — CyberGraph SOC Phase 1: Graph Bootstrap
═══════════════════════════════════════════════════════
Pull historical security data from CrowdSec and Splunk, enrich each
IP address, build rich episode text, and ingest into a Graphiti/FalkorDB
temporal knowledge graph.

Features:
  • Async producer-consumer pipeline with configurable worker concurrency
  • Resume support — already-ingested episodes are skipped automatically
  • IP enrichment (AbuseIPDB + IPInfo) with SQLite cache
  • Rich live terminal dashboard with per-source progress bars
  • Structured logging to file for debugging

Usage:
  python bootstrap.py                      # full run
  python bootstrap.py --crowdsec-only      # only CrowdSec alerts
  python bootstrap.py --splunk-only        # only Splunk queries
  python bootstrap.py --dry-run            # fetch + build episodes, skip Graphiti
  python bootstrap.py --reset-checkpoint  # clear resume state and start fresh
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
from pathlib import Path

from config import settings
from graph.client import GraphClient
from ingestors.crowdsec import CrowdSecIngestor
from ingestors.splunk import SplunkIngestor, load_queries
from processors.enrichment import Enricher
from processors.episode_builder import (
    Episode,
    build_crowdsec_episode,
    build_splunk_episode,
)
from utils.checkpoint import Checkpoint
from utils.display import Dashboard, Stats, print_final_report

# ── Logging setup ─────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
    handlers=[
        logging.FileHandler("cybergraph_bootstrap.log", encoding="utf-8"),
        # Don't log to stderr — Rich owns the terminal
    ],
)
# Silence noisy third-party loggers
for noisy in ("httpx", "httpcore", "graphiti", "neo4j", "falkordb"):
    logging.getLogger(noisy).setLevel(logging.WARNING)

logger = logging.getLogger("bootstrap")


# ── Queue item types ──────────────────────────────────────────────────────────

class _QueueDone:
    """Sentinel to tell workers the queue is exhausted."""
    pass


QUEUE_DONE = _QueueDone()


# ══════════════════════════════════════════════════════════════════════════════
#  PRODUCERS
# ══════════════════════════════════════════════════════════════════════════════

async def produce_crowdsec(
    queue: asyncio.Queue,
    stats: Stats,
    checkpoint: Checkpoint,
    dry_run: bool,
) -> None:
    """
    Fetch CrowdSec alerts and push (Episode, source_id) tuples to the queue.
    """
    source_name = "crowdsec"
    ingestor = CrowdSecIngestor()
    enricher: Enricher = queue._enricher   # attached by main()

    try:
        # Pre-load already-ingested IDs for fast skip check
        already = await checkpoint.get_all_source_ids(source_name)
        logger.info("CrowdSec: %d already ingested, resuming", len(already))

        # Try to get a total count for the progress bar
        total = await ingestor.count_alerts()
        stats.sources[source_name].total = max(total, len(already))

        async for alert, source_id, skipped in ingestor.stream_alerts(already):
            if skipped:
                stats.record_skipped(source_name)
                continue

            # Enrich
            ip = alert.get("source", {}).get("ip", "")
            enrichment = await enricher.enrich(ip)

            # Build episode
            try:
                episode = build_crowdsec_episode(alert, enrichment)
            except Exception as exc:
                logger.warning("CrowdSec: episode build failed for %s: %s", ip, exc)
                stats.record_error(source_name, ip, str(exc))
                continue

            if not dry_run:
                await queue.put((episode, source_name, ip))
            else:
                # Dry-run: just count without ingesting
                stats.record_processed(source_name, ip, episode.body[:60] + "…")

    except Exception as exc:
        logger.error("CrowdSec producer error: %s", exc, exc_info=True)
    finally:
        await ingestor.close()
        stats.mark_done(source_name)
        logger.info("CrowdSec producer finished")


async def produce_splunk(
    queue: asyncio.Queue,
    stats: Stats,
    checkpoint: Checkpoint,
    dry_run: bool,
) -> None:
    """
    Run each Splunk query and push episodes to the queue.
    """
    enricher: Enricher = queue._enricher

    queries = load_queries(settings.splunk_queries_file)
    if not queries:
        logger.warning("No Splunk queries loaded from %s", settings.splunk_queries_file)
        return

    ingestor = SplunkIngestor()

    try:
        for query in queries:
            source_name = f"splunk_{query.name}"

            # Add source to stats if not already there (we add dynamically per query)
            if source_name not in stats.sources:
                # Re-register with progress bar
                stats.add_source(
                    source_name,
                    label=f"Splunk: {query.name[:18]}",
                    total=0,
                )

            already = await checkpoint.get_all_source_ids(source_name)
            logger.info("Splunk [%s]: %d already ingested", query.name, len(already))

            async for row, source_id, skipped in ingestor.stream_query_results(
                query, already
            ):
                if skipped:
                    stats.record_skipped(source_name)
                    continue

                ip = row.get("src_ip", row.get("clientip", ""))
                enrichment = await enricher.enrich(ip)

                try:
                    episode = build_splunk_episode(
                        query.name, query.description, row, enrichment
                    )
                except Exception as exc:
                    logger.warning(
                        "Splunk [%s]: episode build failed for %s: %s",
                        query.name, ip, exc,
                    )
                    stats.record_error(source_name, ip, str(exc))
                    continue

                if not dry_run:
                    await queue.put((episode, source_name, ip))
                else:
                    stats.record_processed(source_name, ip, episode.body[:60] + "…")

            stats.mark_done(source_name)
            logger.info("Splunk [%s]: producer finished", query.name)

    except Exception as exc:
        logger.error("Splunk producer error: %s", exc, exc_info=True)
    finally:
        await ingestor.close()


# ══════════════════════════════════════════════════════════════════════════════
#  WORKERS (consumers)
# ══════════════════════════════════════════════════════════════════════════════

async def worker(
    worker_id: int,
    queue: asyncio.Queue,
    graph: GraphClient,
    checkpoint: Checkpoint,
    stats: Stats,
    semaphore: asyncio.Semaphore,
) -> None:
    """
    Pull episodes from the queue and ingest them into Graphiti.
    Multiple workers run concurrently; semaphore caps total concurrency.
    """
    logger.debug("Worker %d started", worker_id)

    while True:
        item = await queue.get()

        if isinstance(item, _QueueDone):
            # Put the sentinel back so other workers also see it
            await queue.put(QUEUE_DONE)
            queue.task_done()
            break

        episode: Episode
        source_name: str
        ip: str
        episode, source_name, ip = item

        async with semaphore:
            try:
                ep_uuid = await graph.add_episode(
                    name=episode.name,
                    body=episode.body,
                    source_description=episode.source_description,
                    reference_time=episode.reference_time,
                )
                await checkpoint.mark_ingested(source_name, episode.source_id, ep_uuid)
                stats.record_processed(
                    source_name,
                    ip,
                    episode.body.split(".")[0][:55] + "…",
                )
                logger.debug(
                    "Worker %d: ingested %s → %s", worker_id, episode.source_id, ep_uuid
                )
            except Exception as exc:
                logger.error(
                    "Worker %d: failed to ingest %s: %s",
                    worker_id, episode.source_id, exc,
                )
                stats.record_error(source_name, ip, str(exc))

        queue.task_done()

    logger.debug("Worker %d exiting", worker_id)


# ══════════════════════════════════════════════════════════════════════════════
#  GRAPH SNAPSHOT (periodic background task)
# ══════════════════════════════════════════════════════════════════════════════

async def graph_snapshot_loop(
    graph: GraphClient,
    stats: Stats,
    stop_event: asyncio.Event,
) -> None:
    """
    Every 30 seconds query FalkorDB for current node/edge counts and
    update the stats object so the dashboard shows live graph growth.
    """
    while not stop_event.is_set():
        try:
            await _update_graph_stats(graph, stats)
        except Exception as exc:
            logger.debug("Graph snapshot failed: %s", exc)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=30)
        except asyncio.TimeoutError:
            pass

    # Final update after everything is done
    try:
        await _update_graph_stats(graph, stats)
    except Exception:
        pass


async def _update_graph_stats(graph: GraphClient, stats: Stats) -> None:
    """Query FalkorDB for entity counts via Graphiti's driver."""
    try:
        g = graph._graphiti
        driver = g.driver

        # These Cypher queries work on both Neo4j and FalkorDB
        queries = {
            "ips": "MATCH (n) WHERE any(l IN labels(n) WHERE l CONTAINS 'IP' OR l CONTAINS 'Address') RETURN count(n) as c",
            "episodes": "MATCH (n:Episodic) RETURN count(n) as c",
            "edges": "MATCH ()-[r]->() RETURN count(r) as c",
            # Generic entity counts using Graphiti's entity nodes
            "entities": "MATCH (n:Entity) RETURN count(n) as c",
        }

        for key, cypher in queries.items():
            try:
                result = await driver.execute_query(cypher)
                count = result[0]["c"] if result else 0
                if key == "ips":
                    stats.graph_ips = count
                elif key == "episodes":
                    stats.graph_episodes = count
                elif key == "edges":
                    stats.graph_edges = count
            except Exception:
                pass  # non-fatal; labels may vary

    except Exception as exc:
        logger.debug("_update_graph_stats error: %s", exc)


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════

async def main(args: argparse.Namespace) -> None:

    # ── 1. Reset checkpoint if requested ─────────────────────────────────────
    if args.reset_checkpoint:
        from utils.checkpoint import DB_PATH
        if DB_PATH.exists():
            DB_PATH.unlink()
            print(f"[reset] Removed checkpoint file: {DB_PATH}")

    # ── 2. Initialise infrastructure ─────────────────────────────────────────
    checkpoint = Checkpoint()
    await checkpoint.connect()

    enricher = Enricher()
    await enricher.connect()

    graph = GraphClient()
    if not args.dry_run:
        await graph.connect()

    # ── 3. Pre-register sources in stats (CrowdSec always; Splunk dynamic) ───
    stats = Stats()
    stats.add_source("crowdsec", label="CrowdSec Alerts", total=0)
    # Splunk sources are added dynamically per query in the producer

    # ── 4. Start dashboard ────────────────────────────────────────────────────
    dashboard = Dashboard(stats)
    dashboard.start()

    # ── 5. Build pipeline ─────────────────────────────────────────────────────
    # Bounded queue prevents producers from running too far ahead of workers
    queue: asyncio.Queue = asyncio.Queue(maxsize=settings.worker_concurrency * 4)
    queue._enricher = enricher  # type: ignore[attr-defined]  attach enricher

    semaphore = asyncio.Semaphore(settings.worker_concurrency)
    stop_snapshot = asyncio.Event()

    # ── 6. Launch tasks ───────────────────────────────────────────────────────
    producers = []
    if not args.splunk_only:
        producers.append(
            asyncio.create_task(
                produce_crowdsec(queue, stats, checkpoint, args.dry_run),
                name="producer-crowdsec",
            )
        )
    if not args.crowdsec_only:
        producers.append(
            asyncio.create_task(
                produce_splunk(queue, stats, checkpoint, args.dry_run),
                name="producer-splunk",
            )
        )

    workers = []
    if not args.dry_run:
        for i in range(settings.worker_concurrency):
            workers.append(
                asyncio.create_task(
                    worker(i, queue, graph, checkpoint, stats, semaphore),
                    name=f"worker-{i}",
                )
            )

    snapshot_task = asyncio.create_task(
        graph_snapshot_loop(graph, stats, stop_snapshot),
        name="graph-snapshot",
    )

    # Dashboard refresh loop (runs in main coroutine)
    async def _refresh_loop():
        while not all(t.done() for t in producers):
            dashboard.tick()
            await asyncio.sleep(0.25)

    refresh_task = asyncio.create_task(_refresh_loop(), name="dashboard-refresh")

    # ── 7. Wait for producers, then drain workers ─────────────────────────────
    try:
        await asyncio.gather(*producers)
        logger.info("All producers finished; waiting for worker queue to drain")

        if not args.dry_run:
            # Signal workers to stop
            await queue.put(QUEUE_DONE)
            await asyncio.gather(*workers)

    except (KeyboardInterrupt, asyncio.CancelledError):
        logger.info("Bootstrap interrupted — partial progress saved to checkpoint")
        for t in producers + workers:
            t.cancel()

    finally:
        refresh_task.cancel()
        stop_snapshot.set()
        await snapshot_task

        # Final dashboard tick
        dashboard.tick()
        dashboard.stop()

        # Cleanup
        await enricher.close()
        if not args.dry_run:
            await graph.close()
        cp_summary = await checkpoint.summary()
        await checkpoint.close()

    # ── 8. Final report ───────────────────────────────────────────────────────
    print_final_report(stats, cp_summary)

    if args.dry_run:
        print("\n  [DRY RUN] No episodes were written to the graph.")
        print("  Remove --dry-run to run for real.\n")


# ── Entry point ───────────────────────────────────────────────────────────────

def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="CyberGraph SOC — Phase 1: Graph Bootstrap",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "--crowdsec-only",
        action="store_true",
        help="Only ingest CrowdSec alerts (skip Splunk)",
    )
    p.add_argument(
        "--splunk-only",
        action="store_true",
        help="Only run Splunk queries (skip CrowdSec)",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch and build episodes but do NOT write to the graph",
    )
    p.add_argument(
        "--reset-checkpoint",
        action="store_true",
        help="Clear resume state and re-ingest everything from scratch",
    )
    p.add_argument(
        "--workers",
        type=int,
        default=None,
        help=f"Override WORKER_CONCURRENCY (default: {settings.worker_concurrency})",
    )
    return p.parse_args()


if __name__ == "__main__":
    args = parse_args()

    if args.workers:
        settings.worker_concurrency = args.workers

    try:
        asyncio.run(main(args))
    except KeyboardInterrupt:
        print("\n  Interrupted. Progress saved — re-run to resume.\n")
        sys.exit(0)