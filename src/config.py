"""
config.py — Centralised, type-safe configuration using pydantic-settings.
All values come from environment variables (or .env file).
"""
from __future__ import annotations
from dotenv import load_dotenv
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field
import os

load_dotenv()

class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ── FalkorDB ─────────────────────────────────────────────────────────────
    falkordb_host: str = os.getenv("FALKORDB_HOST")
    falkordb_port: int = os.getenv("FALKORDB_PORT")
    falkordb_user: str = os.getenv("FALKORDB_USER")
    falkordb_password: str = os.getenv("FALKORDB_PASSWORD")
    falkordb_database: str = "cybergraph"

    # ── NVIDIA NIM / LLM ─────────────────────────────────────────────────────
    nvidia_api_key: str = os.getenv("NVIDIA_API_KEY")
    nvidia_endpoint: str = os.getenv("NVIDIA_ENDPOINT")
    nvidia_model: str = "meta/llama-3.1-70b-instruct"
    nvidia_small_model: str = "meta/llama-3.1-8b-instruct"

    # ── Embedder ─────────────────────────────────────────────────────────────
    embedder_model: str = "qwen3-embedding:4b"
    reranker_model: str = "dengcao/Qwen3-Reranker-0.6B:Q8_0"
    embedder_endpoint: str = os.getenv("EMBEDDER_ENDPOINT")
    

    # ── CrowdSec ─────────────────────────────────────────────────────────────
    crowdsec_url: str = os.getenv("CROWDSEC_URL")
    machine_id: str = os.getenv("MACHINE_ID")
    machine_password: str = os.getenv("MACHINE_PASSWORD")
    crowdsec_fetch_limit: int = 500
    crowdsec_lookback_days: int = 90

    # ── Splunk ───────────────────────────────────────────────────────────────
    splunk_url: str = os.getenv("SPLUNK_ENDPOINT")
    splunk_token: str = os.getenv("SPLUNK_TOKEN")
    splunk_verify_ssl: bool = False
    splunk_job_poll_interval: int = 3
    splunk_result_page_size: int = 1000
    splunk_queries_file: str = "splunk_queries.yaml"

    # ── IP Enrichment ────────────────────────────────────────────────────────
    ipinfo_token: str = ""
    abuseipdb_key: str = ""
    enrichment_cache_ttl_hours: int = 72

    # ── Graphiti ─────────────────────────────────────────────────────────────
    graphiti_group_id: str = "cybergraph-soc"

    # ── Performance ──────────────────────────────────────────────────────────
    worker_concurrency: int = Field(default=3, ge=1, le=20)


# Singleton — import this everywhere
settings = Settings()