"""
graph/client.py — Graphiti + FalkorDB client wrapper.

Handles initialisation with NVIDIA NIM (via OpenAIGenericClient — required
for OpenAI-compatible APIs that don't support the /v1/responses endpoint),
retry logic, and a thin async interface over add_episode.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from tenacity import (
    retry,
    stop_after_attempt,
    wait_exponential,
    before_sleep_log,
)

from graphiti_core import Graphiti
from graphiti_core.nodes import EpisodeType

# For NVIDIA NIM and other OpenAI-compatible providers we MUST use
# OpenAIGenericClient, which uses /v1/chat/completions + response_format
# instead of the OpenAI-specific /v1/responses endpoint.
from graphiti_core.llm_client.openai_generic_client import (
    OpenAIGenericClient,
)
from graphiti_core.llm_client.config import LLMConfig

from config import settings

logger = logging.getLogger(__name__)


def _build_graphiti() -> Graphiti:
    """
    Construct a Graphiti instance wired to FalkorDB and NVIDIA NIM.
    """
    # ── LLM: NVIDIA NIM (or any OpenAI-compatible endpoint) ────────────────
    llm_config = LLMConfig(
        api_key=settings.nvidia_api_key,
        model=settings.nvidia_model,
        small_model=settings.nvidia_small_model,   # cheaper model for simple calls
        base_url=settings.nvidia_endpoint,
    )
    llm_client = OpenAIGenericClient(config=llm_config)

    # ── Embedder ─────────────────────────────────────────────────────────────
    embedder = _build_embedder()
    reranker = _build_reranker()

    # ── Graph: FalkorDB ───────────────────────────────────────────────────────
    # FalkorDB uses Redis wire protocol. The URI format for graphiti-core is:
    #   redis://host:port  or  falkor://host:port
    # Password is passed separately.
    kwargs: dict = {
        "llm_client": llm_client,
        "embedder": embedder,
        "cross_encoder": reranker,
    }

    # graphiti-core ≥0.17 accepts graph_driver for custom config.
    # For earlier versions or when using falkordb extra, we pass URI directly.
    try:
        from graphiti_core.driver.falkordb_driver import FalkorDriver

        driver_kwargs: dict = {"host": settings.falkordb_host, "port": settings.falkordb_port}
        if settings.falkordb_password:
            driver_kwargs["password"] = settings.falkordb_password
        if settings.falkordb_database:
            driver_kwargs["database"] = settings.falkordb_database
        if settings.falkordb_user:
            driver_kwargs["username"] = settings.falkordb_user

        graph_driver = FalkorDriver(**driver_kwargs)
        kwargs["graph_driver"] = graph_driver
        logger.info("Graphiti: using FalkorDriver with database '%s'", settings.falkordb_database)

        # Instantiate without positional neo4j args
        graphiti = Graphiti(**kwargs)

    except ImportError:
        # Older graphiti-core without FalkorDriver — fall back to positional args
        logger.warning(
            "FalkorDriver not found; falling back to positional URI init. "
            "Consider upgrading to graphiti-core>=0.17 with [falkordb] extra."
        )
        graphiti = Graphiti(
            settings.falkordb_host,
            "",   # no neo4j user
            settings.falkordb_password,
            **kwargs,
        )

    return graphiti


def _build_embedder():

    try:
        from graphiti_core.embedder import (
            OpenAIEmbedder,
            OpenAIEmbedderConfig,
        )
        logger.info("Graphiti: using OpenAI embedder (%s)", settings.embedder_model)
        return OpenAIEmbedder(
            config=OpenAIEmbedderConfig(base_url=settings.embedder_endpoint, api_key="ollama_local", model=settings.embedder_model)
        )

    except:
        raise ValueError(
            "Error loading SentenceTransformerEmbedder. "
            "Please ensure 'sentence_transformers' is installed with "
            "`pip install graphiti-core[sentence_transformers]`."
        )

def _build_reranker():

    try:
        from graphiti_core.cross_encoder.openai_reranker_client import OpenAIRerankerClient
        logger.info("Graphiti: using OpenAI reranker (%s)", settings.reranker_model)
        return OpenAIRerankerClient(
            config=LLMConfig(base_url=settings.embedder_endpoint, api_key="ollama_local", model=settings.reranker_model)
        )

    except:
        raise ValueError(
            "Error loading SentenceTransformerEmbedder. "
            "Please ensure 'sentence_transformers' is installed with "
            "`pip install graphiti-core[sentence_transformers]`."
        )


class GraphClient:
    """
    Thin async wrapper around Graphiti that adds:
    - retry logic on transient failures
    - graceful close
    - episode count helper
    """

    def __init__(self):
        self._graphiti: Graphiti | None = None

    async def connect(self) -> None:
        logger.info("Graphiti: connecting to FalkorDB at %s:%s", settings.falkordb_host, settings.falkordb_port)
        self._graphiti = _build_graphiti()
        await self._graphiti.build_indices_and_constraints()
        logger.info("Graphiti: connected and indices built")

    async def close(self) -> None:
        if self._graphiti:
            await self._graphiti.close()

    @retry(
        stop=stop_after_attempt(4),
        wait=wait_exponential(multiplier=2, min=3, max=60),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )
    async def add_episode(
        self,
        name: str,
        body: str,
        source_description: str,
        reference_time: datetime,
        episode_uuid: str | None = None,
    ) -> str:
        """
        Add one episode to the knowledge graph.
        Returns the episode UUID on success.
        """
        ep_uuid = episode_uuid or str(uuid.uuid4())
        await self._graphiti.add_episode(
            name=name,
            episode_body=body,
            source_description=source_description,
            reference_time=reference_time,
            source=EpisodeType.text,
            group_id=settings.graphiti_group_id,
            uuid=ep_uuid,
        )
        return ep_uuid