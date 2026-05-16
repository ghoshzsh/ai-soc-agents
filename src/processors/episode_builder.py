"""
processors/episode_builder.py — Convert raw alert/log data into rich text
episodes that Graphiti can extract entities and relationships from.

The richer the episode text, the better the knowledge graph. Each episode
is designed to answer: Who attacked? What service? When? From where? How?
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from processors.enrichment import EnrichmentResult


@dataclass
class Episode:
    """A single unit of information to be added to the knowledge graph."""
    name: str             # short unique name
    body: str             # rich text for Graphiti to extract entities from
    source_description: str
    reference_time: datetime
    source_id: str        # used for checkpoint deduplication


def _fmt_time(ts: Any) -> str:
    """Format a timestamp (epoch int, float, or ISO string) for episode text."""
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
    if isinstance(ts, str):
        try:
            return datetime.fromisoformat(ts.replace("Z", "+00:00")).strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )
        except ValueError:
            return ts
    if isinstance(ts, datetime):
        return ts.strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(ts)


def _stable_id(*parts: str) -> str:
    """Generate a short stable ID from multiple string parts."""
    combined = "|".join(str(p) for p in parts)
    return hashlib.sha1(combined.encode()).hexdigest()[:16]


# ── CrowdSec Episodes ─────────────────────────────────────────────────────────

def build_crowdsec_episode(alert: dict, enrichment: EnrichmentResult) -> Episode:
    """
    Convert a CrowdSec LAPI alert JSON object into a rich episode.
    CrowdSec alerts look like:
        {id, scenario, source: {ip, ...}, decisions: [...], start_at, stop_at, ...}
    """
    alert_id = str(alert.get("id", "unknown"))
    scenario = alert.get("scenario", "unknown-scenario")
    source = alert.get("source", {})
    ip = source.get("ip", source.get("value", "unknown"))
    start_at = alert.get("start_at", "")
    stop_at = alert.get("stop_at", "")
    machine_id = alert.get("machine_id", "")
    events_count = alert.get("events_count", 1)
    message = alert.get("message", "")

    # Parse decisions
    decisions = alert.get("decisions", [])
    ban_info = ""
    if decisions:
        d = decisions[0]
        ban_info = (
            f"A decision was made: {d.get('type', 'ban')} for {d.get('duration', 'unknown')} "
            f"(origin: {d.get('origin', 'crowdsec')}, scope: {d.get('scope', 'Ip')})."
        )

    # Map well-known scenarios to human-readable descriptions
    scenario_desc = _scenario_description(scenario)

    lines = [
        f"CrowdSec Security Alert #{alert_id}: IP address {ip} triggered the security "
        f"scenario '{scenario}' ({scenario_desc}).",
        f"This alert was detected by machine '{machine_id}' starting at {_fmt_time(start_at)} "
        f"and ending at {_fmt_time(stop_at)}, with {events_count} triggering event(s).",
    ]
    if message:
        lines.append(f"Alert message: {message}.")
    if ban_info:
        lines.append(ban_info)
    lines.append(enrichment.to_text())

    body = "\n".join(lines)

    ref_time = _parse_dt(start_at) or datetime.now(timezone.utc)

    return Episode(
        name=f"crowdsec-alert-{alert_id}",
        body=body,
        source_description="CrowdSec LAPI Security Alert",
        reference_time=ref_time,
        source_id=f"crowdsec:{alert_id}",
    )


# ── Splunk Episodes ───────────────────────────────────────────────────────────

def build_splunk_episode(
    query_name: str,
    query_description: str,
    row: dict,
    enrichment: EnrichmentResult,
) -> Episode:
    """
    Convert a Splunk search result row into an episode.
    Rows are expected to have at minimum: src_ip, count.
    Extra fields are included as additional context.
    """
    ip = row.get("src_ip", row.get("clientip", "unknown"))
    count = int(row.get("count", 0))
    first_seen = row.get("first_seen", "")
    last_seen = row.get("last_seen", first_seen)
    unique_paths = row.get("unique_paths", "")
    paths = row.get("paths", row.get("tried_users", ""))
    statuses = row.get("statuses", "")

    # Build a rich description based on the query type
    service_name = _service_from_query(query_name)

    lines = [
        f"Splunk Log Analysis — {query_description}.",
        f"Source IP {ip} generated {count} suspicious events targeting {service_name}.",
    ]

    if first_seen and last_seen and first_seen != last_seen:
        lines.append(
            f"Activity window: {_fmt_time(first_seen)} to {_fmt_time(last_seen)}."
        )
    elif first_seen:
        lines.append(f"First seen: {_fmt_time(first_seen)}.")

    if unique_paths:
        lines.append(f"Number of unique paths/targets probed: {unique_paths}.")

    if paths:
        # Truncate to avoid extremely long episodes
        path_list = paths if isinstance(paths, list) else [paths]
        path_sample = path_list[:10]
        lines.append(f"Sample paths/usernames targeted: {', '.join(str(p) for p in path_sample)}.")

    if statuses:
        status_list = statuses if isinstance(statuses, list) else [statuses]
        lines.append(f"HTTP status codes observed: {', '.join(str(s) for s in status_list)}.")

    lines.append(enrichment.to_text())

    body = "\n".join(lines)

    # Stable ID: query_name + ip + first_seen so re-runs skip duplicates
    source_id = f"splunk:{query_name}:{ip}:{_stable_id(query_name, ip, str(first_seen))}"

    ref_time = _parse_dt(first_seen) or datetime.now(timezone.utc)

    return Episode(
        name=f"splunk-{query_name}-{ip.replace('.', '-')}",
        body=body,
        source_description=f"Splunk — {query_description}",
        reference_time=ref_time,
        source_id=source_id,
    )


# ── Helpers ───────────────────────────────────────────────────────────────────

def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        s = str(value).replace("Z", "+00:00")
        return datetime.fromisoformat(s)
    except (ValueError, OSError):
        return None


def _service_from_query(query_name: str) -> str:
    mapping = {
        "nginx_403_flood": "the Nginx reverse proxy (403 Forbidden errors)",
        "nginx_404_scanning": "the Nginx reverse proxy (404 path scanning)",
        "nginx_5xx_errors": "the Nginx reverse proxy (server errors)",
        "ssh_brute_force": "the SSH daemon (brute force)",
        "ssh_invalid_user": "the SSH daemon (invalid usernames)",
        "vaultwarden_auth_fails": "Vaultwarden password manager",
        "nextcloud_auth_fails": "Nextcloud file storage",
        "guacamole_auth_fails": "Guacamole remote desktop gateway",
        "homeassistant_auth_fails": "Home Assistant home automation",
        "paperless_auth_fails": "Paperless-ngx document management",
        "n8n_auth_fails": "n8n workflow automation",
    }
    return mapping.get(query_name, f"service ({query_name})")


def _scenario_description(scenario: str) -> str:
    desc = {
        "crowdsecurity/ssh-bf": "SSH brute force attack",
        "crowdsecurity/ssh-slow-bf": "slow SSH brute force attack",
        "crowdsecurity/http-bad-user-agent": "malicious HTTP user agent",
        "crowdsecurity/http-crawl-non_statics": "aggressive web crawling",
        "crowdsecurity/http-sensitive-files": "probing for sensitive files",
        "crowdsecurity/http-probing": "HTTP path probing/scanning",
        "crowdsecurity/http-bf-wordpress_bf": "WordPress brute force",
        "crowdsecurity/http-bf-wordpress_bf_user_enum": "WordPress user enumeration",
        "crowdsecurity/nginx-req-limit-exceeded": "Nginx rate limit exceeded",
        "crowdsecurity/CVE-2021-41773": "CVE-2021-41773 Apache exploit attempt",
        "crowdsecurity/fortinet-cve-2018-13379": "Fortinet CVE-2018-13379 exploit attempt",
    }
    return desc.get(scenario, "security policy violation")