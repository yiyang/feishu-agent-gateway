"""Knowledge Base & hybrid RAG subsystem."""

from im_gateway.kb.chunking import ChunkConfig, TextChunk, chunk_document
from im_gateway.kb.embeddings import (
    EmbeddingProvider,
    HTTPEmbeddingProvider,
    LocalHashEmbeddingProvider,
)
from im_gateway.kb.repository import KnowledgeRepository
from im_gateway.kb.retrieval import HybridRanker, format_knowledge_context, verify_and_strip_invalid_citations
from im_gateway.kb.service import KnowledgeBaseError, KnowledgeBaseService

__all__ = [
    "ChunkConfig",
    "TextChunk",
    "chunk_document",
    "EmbeddingProvider",
    "HTTPEmbeddingProvider",
    "LocalHashEmbeddingProvider",
    "KnowledgeRepository",
    "HybridRanker",
    "format_knowledge_context",
    "verify_and_strip_invalid_citations",
    "KnowledgeBaseError",
    "KnowledgeBaseService",
]
