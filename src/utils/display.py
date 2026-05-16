"""
utils/display.py — Rich live terminal dashboard for the bootstrap run.

Shows per-source progress bars, live ingestion metrics, graph snapshot,
and a scrolling activity feed — all updating in real-time.
"""
from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import timedelta
from threading import Lock
from typing import Optional

from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.table import Table
from rich.text import Text


# ── Shared stats model (written by workers, read by renderer) ────────────────

@dataclass
class SourceStats:
    name: str
    label: str           # display name
    total: int = 0       # estimated total (0 = unknown)
    processed: int = 0
    skipped: int = 0
    errors: int = 0
    done: bool = False


@dataclass
class Stats:
    """Single mutable stats object shared across the whole run."""
    sources: dict[str, SourceStats] = field(default_factory=dict)

    # Graph snapshot (updated periodically, not per-episode)
    graph_ips: int = 0
    graph_asns: int = 0
    graph_countries: int = 0
    graph_scenarios: int = 0
    graph_episodes: int = 0
    graph_edges: int = 0

    # Activity feed (last N events)
    activity: deque = field(default_factory=lambda: deque(maxlen=12))

    start_time: float = field(default_factory=time.monotonic)
    _lock: Lock = field(default_factory=Lock, repr=False)

    # ── Helpers ──────────────────────────────────────────────────────────────

    def add_source(self, name: str, label: str, total: int = 0) -> None:
        with self._lock:
            self.sources[name] = SourceStats(name=name, label=label, total=total)

    def record_processed(self, source: str, ip: str = "", extra: str = "") -> None:
        with self._lock:
            if source in self.sources:
                self.sources[source].processed += 1
            ts = time.strftime("%H:%M:%S")
            icon = "✓"
            msg = f"[{ts}] {icon} [cyan]{source:<22}[/cyan]  {ip:<18}  {extra}"
            self.activity.appendleft(msg)

    def record_skipped(self, source: str) -> None:
        with self._lock:
            if source in self.sources:
                self.sources[source].skipped += 1

    def record_error(self, source: str, ip: str = "", error: str = "") -> None:
        with self._lock:
            if source in self.sources:
                self.sources[source].errors += 1
            ts = time.strftime("%H:%M:%S")
            msg = f"[{ts}] [red]✗[/red] [cyan]{source:<22}[/cyan]  {ip:<18}  [red]{error[:50]}[/red]"
            self.activity.appendleft(msg)

    def mark_done(self, source: str) -> None:
        with self._lock:
            if source in self.sources:
                self.sources[source].done = True

    @property
    def total_processed(self) -> int:
        return sum(s.processed for s in self.sources.values())

    @property
    def total_skipped(self) -> int:
        return sum(s.skipped for s in self.sources.values())

    @property
    def total_errors(self) -> int:
        return sum(s.errors for s in self.sources.values())

    @property
    def total_estimated(self) -> int:
        return sum(s.total for s in self.sources.values())

    @property
    def elapsed_seconds(self) -> float:
        return time.monotonic() - self.start_time

    @property
    def rate(self) -> float:
        elapsed = self.elapsed_seconds
        return self.total_processed / elapsed if elapsed > 1 else 0.0

    @property
    def eta_seconds(self) -> Optional[float]:
        remaining = self.total_estimated - self.total_processed - self.total_skipped
        r = self.rate
        if r > 0 and remaining > 0:
            return remaining / r
        return None


# ── Renderer ─────────────────────────────────────────────────────────────────

class Dashboard:
    """
    Renders a Rich Live dashboard. Call `start()` before the run and
    `stop()` after. Update stats via the Stats object.
    """

    def __init__(self, stats: Stats):
        self._stats = stats
        self._console = Console()
        self._live: Live | None = None
        self._progress: Progress | None = None
        self._task_ids: dict[str, TaskID] = {}
        self._overall_task: TaskID | None = None
        self._stop_event = asyncio.Event()
        self._refresh_task: asyncio.Task | None = None

    def start(self) -> None:
        self._progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold]{task.description:<24}[/bold]"),
            BarColumn(bar_width=36),
            MofNCompleteColumn(),
            TextColumn("[dim]{task.percentage:>5.1f}%[/dim]"),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            expand=False,
        )
        # Register per-source tasks
        for name, src in self._stats.sources.items():
            tid = self._progress.add_task(
                src.label, total=src.total if src.total > 0 else None
            )
            self._task_ids[name] = tid

        self._overall_task = self._progress.add_task(
            "[bold white]Overall[/bold white]",
            total=self._stats.total_estimated or None,
        )

        self._live = Live(
            self._render(),
            console=self._console,
            refresh_per_second=4,
            screen=False,
        )
        self._live.start()

    def stop(self) -> None:
        if self._live:
            self._live.update(self._render())
            self._live.stop()

    def tick(self) -> None:
        """Call this periodically to push fresh stats into the progress bars."""
        if not self._progress:
            return

        stats = self._stats

        for name, src in stats.sources.items():
            if name not in self._task_ids:
                continue
            tid = self._task_ids[name]
            done = src.processed + src.skipped
            # Update total if it changed (e.g. we now have a real count)
            if src.total > 0:
                self._progress.update(tid, total=src.total, completed=done)
            else:
                self._progress.update(tid, completed=done)
            if src.done:
                self._progress.update(tid, description=f"[green]{src.label}[/green]")

        # Overall
        total_done = stats.total_processed + stats.total_skipped
        total_est = stats.total_estimated
        if self._overall_task is not None:
            self._progress.update(
                self._overall_task,
                total=total_est if total_est > 0 else None,
                completed=total_done,
            )

        if self._live:
            self._live.update(self._render())

    # ── Rendering ─────────────────────────────────────────────────────────────

    def _render(self) -> Panel:
        layout = Layout()
        layout.split_column(
            Layout(self._header(), size=3),
            Layout(self._progress_panel(), name="progress"),
            Layout(name="middle", size=10),
            Layout(self._activity_panel(), name="activity"),
        )
        layout["middle"].split_row(
            Layout(self._metrics_panel(), name="metrics"),
            Layout(self._graph_panel(), name="graph"),
        )
        return Panel(layout, title="", border_style="bright_blue", expand=True)

    def _header(self) -> Align:
        title = Text("🛡  CyberGraph SOC — Phase 1: Graph Bootstrap", style="bold bright_white")
        sub = Text("  Proxmox Homelab Threat Intelligence Ingestion", style="dim white")
        return Align(Group(Align.center(title), Align.center(sub)), vertical="middle")

    def _progress_panel(self) -> Panel:
        return Panel(
            self._progress or Text(""),
            title="[bold]INGESTION PROGRESS[/bold]",
            border_style="blue",
            padding=(0, 1),
        )

    def _metrics_panel(self) -> Panel:
        s = self._stats
        elapsed = timedelta(seconds=int(s.elapsed_seconds))
        eta = s.eta_seconds
        eta_str = str(timedelta(seconds=int(eta))) if eta is not None else "–"

        t = Table.grid(padding=(0, 2))
        t.add_column(style="dim white", justify="right")
        t.add_column(style="bold bright_white")

        t.add_row("Processed", f"[green]{s.total_processed:,}[/green]")
        t.add_row("Skipped", f"[yellow]{s.total_skipped:,}[/yellow]")
        t.add_row("Errors", f"[red]{s.total_errors:,}[/red]")
        t.add_row("Rate", f"[cyan]{s.rate:.1f}[/cyan] [dim]eps/sec[/dim]")
        t.add_row("Elapsed", f"[white]{elapsed}[/white]")
        t.add_row("ETA", f"[white]{eta_str}[/white]")

        return Panel(t, title="[bold]INGESTION METRICS[/bold]", border_style="green")

    def _graph_panel(self) -> Panel:
        g = self._stats

        t = Table.grid(padding=(0, 2))
        t.add_column(style="dim white", justify="right")
        t.add_column(style="bold bright_white")

        t.add_row("IP Nodes", f"[cyan]{g.graph_ips:,}[/cyan]")
        t.add_row("ASN Nodes", f"[cyan]{g.graph_asns:,}[/cyan]")
        t.add_row("Countries", f"[cyan]{g.graph_countries:,}[/cyan]")
        t.add_row("Scenarios", f"[cyan]{g.graph_scenarios:,}[/cyan]")
        t.add_row("Relationships", f"[cyan]{g.graph_edges:,}[/cyan]")
        t.add_row("Episodes", f"[green]{g.graph_episodes:,}[/green]")

        return Panel(t, title="[bold]GRAPH SNAPSHOT[/bold]", border_style="magenta")

    def _activity_panel(self) -> Panel:
        lines = list(self._stats.activity)[:8]
        if not lines:
            lines = ["[dim]Waiting for first episode...[/dim]"]
        content = "\n".join(lines)
        return Panel(
            Text.from_markup(content),
            title="[bold]RECENT ACTIVITY[/bold]",
            border_style="yellow",
        )


def print_final_report(stats: Stats, checkpoint_summary: dict[str, int]) -> None:
    """Print a rich summary table after the run completes."""
    console = Console()
    console.print()

    # ── Summary table ─────────────────────────────────────────────────────────
    t = Table(
        title="📊  CyberGraph Bootstrap — Final Report",
        box=box.DOUBLE_EDGE,
        title_style="bold bright_white",
        header_style="bold cyan",
        show_lines=True,
        expand=False,
    )
    t.add_column("Source", style="white")
    t.add_column("Fetched", justify="right", style="bright_white")
    t.add_column("Ingested", justify="right", style="green")
    t.add_column("Skipped", justify="right", style="yellow")
    t.add_column("Errors", justify="right", style="red")

    total_f = total_i = total_s = total_e = 0
    for name, src in stats.sources.items():
        fetched = src.processed + src.skipped + src.errors
        t.add_row(
            src.label,
            f"{fetched:,}",
            f"{src.processed:,}",
            f"{src.skipped:,}",
            f"{src.errors:,}",
        )
        total_f += fetched
        total_i += src.processed
        total_s += src.skipped
        total_e += src.errors

    t.add_section()
    t.add_row("[bold]TOTAL[/bold]",
              f"[bold]{total_f:,}[/bold]",
              f"[bold green]{total_i:,}[/bold green]",
              f"[bold yellow]{total_s:,}[/bold yellow]",
              f"[bold red]{total_e:,}[/bold red]")

    console.print(Align.center(t))

    # ── Graph stats ────────────────────────────────────────────────────────────
    g = Table(
        title="🕸  Knowledge Graph Statistics",
        box=box.SIMPLE_HEAVY,
        title_style="bold magenta",
        header_style="bold white",
        expand=False,
    )
    g.add_column("Entity Type", style="white")
    g.add_column("Count", justify="right", style="cyan")
    g.add_row("IP Addresses", f"{stats.graph_ips:,}")
    g.add_row("ASN Nodes", f"{stats.graph_asns:,}")
    g.add_row("Countries", f"{stats.graph_countries:,}")
    g.add_row("Scenarios", f"{stats.graph_scenarios:,}")
    g.add_row("Relationships (edges)", f"{stats.graph_edges:,}")
    g.add_row("[bold]Total Episodes[/bold]", f"[bold green]{stats.graph_episodes:,}[/bold green]")
    console.print(Align.center(g))

    elapsed = timedelta(seconds=int(stats.elapsed_seconds))
    console.print(
        f"\n  [dim]Run time: {elapsed} | "
        f"Average rate: {stats.rate:.1f} episodes/sec[/dim]\n"
    )

    if total_e > 0:
        console.print(
            f"  [yellow]⚠  {total_e} errors occurred. Check the log file for details.[/yellow]\n"
        )

    console.print(
        "  [bold green]✓ Bootstrap complete![/bold green]  "
        "Re-run at any time — already-ingested episodes will be skipped automatically.\n"
    )