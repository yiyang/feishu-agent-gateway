"""Pluggable text embedding providers for Knowledge Base retrieval.

Two production-usable implementations out of the box:
  * ``LocalHashEmbeddingProvider``: zero-dependency, deterministic L2-normalized
    feature-hashing vectors (CJK bigrams + Latin subwords) — works offline with
    no API key and never sends private documents to third parties.
  * ``HTTPEmbeddingProvider``: OpenAI-compatible ``POST {base_url}/embeddings``
    batching client with timeout, dimension checks and L2 normalization, with
    injectable ``httpx`` transport for deterministic tests.
"""

from __future__ import annotations

import json
import math
from typing import Any, Protocol

import httpx

from im_gateway.agent.tokenizer import hash_embedding


class EmbeddingProvider(Protocol):
    dims: int

    def embed(self, texts: list[str]) -> list[list[float]]:
        ...


def normalize_vector(vec: list[float]) -> list[float]:
    norm = math.sqrt(sum(x * x for x in vec))
    if norm <= 1e-12:
        return vec
    return [x / norm for x in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = 0.0
    na = 0.0
    nb = 0.0
    for x, y in zip(a, b):
        dot += x * y
        na += x * x
        nb += y * y
    if na <= 1e-15 or nb <= 1e-15:
        return 0.0
    return dot / math.sqrt(na * nb)


def pack_embedding(vec: list[float]) -> str:
    return json.dumps([round(float(v), 5) for v in vec], separators=(",", ":"))


def unpack_embedding(raw: str | None) -> list[float]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, list):
        return []
    try:
        return [float(v) for v in data]
    except (ValueError, TypeError):
        return []


class LocalHashEmbeddingProvider:
    """Deterministic offline embeddings via feature hashing."""

    def __init__(self, dims: int = 256) -> None:
        if dims < 32 or dims > 4096:
            raise ValueError("embedding dims must be between 32 and 4096")
        self.dims = dims
        self.name = f"local-hash-{dims}"

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [hash_embedding(t, dims=self.dims) for t in texts]


class HTTPEmbeddingProvider:
    """OpenAI-compatible /embeddings client with batching and transport injection."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str = "",
        model: str = "text-embedding-3-small",
        dims: int = 256,
        timeout_seconds: float = 20.0,
        batch_size: int = 32,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not base_url.strip():
            raise ValueError("embedding base_url is required")
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.dims = dims
        self.timeout_seconds = max(1.0, float(timeout_seconds))
        self.batch_size = max(1, int(batch_size))
        self.transport = transport
        self.name = f"http:{model}"

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        out: list[list[float]] = []
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        with httpx.Client(
            timeout=self.timeout_seconds, headers=headers, transport=self.transport
        ) as client:
            for i in range(0, len(texts), self.batch_size):
                batch = texts[i : i + self.batch_size]
                resp = client.post(
                    f"{self.base_url}/embeddings",
                    json={"model": self.model, "input": batch},
                )
                resp.raise_for_status()
                payload = resp.json()
                items = payload.get("data")
                if not isinstance(items, list) or len(items) != len(batch):
                    raise RuntimeError(
                        f"embedding response count mismatch: expected {len(batch)}, got "
                        f"{len(items) if isinstance(items, list) else type(items).__name__}"
                    )
                # OpenAI data items may arrive unordered with an `index` field
                ordered: list[list[float] | None] = [None] * len(batch)
                for pos, item in enumerate(items):
                    idx = int(item.get("index", pos)) if isinstance(item, dict) else pos
                    if idx < 0 or idx >= len(batch) or not isinstance(item.get("embedding"), list):
                        raise RuntimeError("invalid embedding item from provider")
                    vec = [float(v) for v in item["embedding"]]
                    if len(vec) != self.dims:
                        raise RuntimeError(f"embedding dims mismatch: got {len(vec)}, expected {self.dims}")
                    ordered[idx] = normalize_vector(vec)
                if any(v is None for v in ordered):
                    raise RuntimeError("missing embedding vector in response")
                out.extend(v for v in ordered if v is not None)
        return out


def make_embedding_provider_from_settings(settings: Any) -> EmbeddingProvider:
    """Select HTTP embedding provider when configured, else local hash fallback."""
    base_url = getattr(settings, "kb_embedding_base_url", "") or ""
    if base_url.strip():
        dims = int(getattr(settings, "kb_embedding_dims", 256) or 256)
        model = getattr(settings, "kb_embedding_model", "") or "text-embedding-3-small"
        key = getattr(settings, "kb_embedding_api_key", None)
        api_key = key.get_secret_value() if hasattr(key, "get_secret_value") else str(key or "")
        return HTTPEmbeddingProvider(base_url=base_url, api_key=api_key, model=model, dims=dims)
    return LocalHashEmbeddingProvider(dims=256)
