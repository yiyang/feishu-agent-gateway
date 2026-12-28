"""Long-term memory with hybrid BM25 + vector retrieval and fact extraction.

Memory types:
  * ``fact`` — stable user facts ("用户在北京", "用户叫杨一")
  * ``preference`` — style/interaction preferences ("回答要简洁")
  * ``event`` — episodic notes extracted from conversations

Retrieval combines Okapi BM25 over CJK bigrams/tokens with cosine similarity
over local hashing embeddings, weighted by importance and recency decay.
Near-duplicate memories are merged on write to prevent unbounded growth.
"""

from __future__ import annotations

import math
import re
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from im_gateway.agent.tokenizer import cosine_similarity, hash_embedding, jaccard, tokenize_for_search
from im_gateway.storage.repositories import MemoryRepository

STOP_MARK = "记得："


@dataclass(frozen=True)
class MemoryHit:
    memory_id: str
    content: str
    kind: str
    score: float
    importance: float


def _bm25_scores(query_terms: list[str], docs_terms: list[list[str]], k1: float = 1.5, b: float = 0.75) -> list[float]:
    n_docs = len(docs_terms)
    if not n_docs or not query_terms:
        return [0.0] * n_docs
    avgdl = sum(len(d) for d in docs_terms) / n_docs or 1.0
    df: Counter[str] = Counter()
    for terms in docs_terms:
        for t in set(terms):
            df[t] += 1
    scores: list[float] = []
    qf = Counter(query_terms)
    for doc in docs_terms:
        doc_tf = Counter(doc)
        s = 0.0
        dl = len(doc) or 1
        for q in qf:
            f = doc_tf.get(q, 0)
            if f == 0:
                continue
            idf = math.log(1.0 + (n_docs - df[q] + 0.5) / (df[q] + 0.5))
            s += idf * (f * (k1 + 1)) / (f + k1 * (1 - b + b * dl / avgdl))
        scores.append(s)
    return scores


_EXPLICIT_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"(?:记住|记一下|帮我记)[:：]?\s*(.+)"), "fact", "{0}"),
    (re.compile(r"我(?:的)?(?:名字|昵称)(?:叫|是)([\w一-鿿]{1,20})"), "fact", "用户叫{0}"),
    (re.compile(r"以后(?:叫我|喊我)([\w一-鿿]{1,20})"), "preference", "称呼用户为{0}"),
    (re.compile(r"我(?:很|最|比较)?喜欢(.{1,40})"), "preference", "用户喜欢{0}"),
    (re.compile(r"我(?:对|吃|喝).{0,4}过敏[，,]?\s*(.+)"), "fact", "过敏信息：{0}"),
    (re.compile(r"我的生日是(.{1,20})"), "fact", "用户生日是{0}"),
    (re.compile(r"我(?:住|生活|工作)在([\w一-鿿]{2,20})"), "fact", "用户在{0}"),
    (re.compile(r"(?:回答|以后)要?(简洁|简短|详细|正式|口语化|幽默一点|犀利一点)"), "preference", "用户偏好{0}的回答风格"),
]


class MemoryManager:
    def __init__(self, repo: MemoryRepository, *, decay_half_life_days: float = 60.0) -> None:
        self.repo = repo
        self.decay_half_life_days = decay_half_life_days

    def remember(
        self,
        *,
        scope: str,
        subject_id: str,
        content: str,
        kind: str = "fact",
        importance: float = 1.0,
        ttl_days: int | None = None,
        dedup_threshold: float = 0.82,
    ) -> str:
        content = content.strip()
        if not content:
            raise ValueError("memory content must not be empty")
        keywords = list(dict.fromkeys(tokenize_for_search(content)))[:24]
        existing = self.repo.list_for_subject(scope, subject_id, limit=200)
        for item in existing:
            sim = jaccard(tokenize_for_search(item["content"]), keywords)
            if sim >= dedup_threshold or item["content"] == content:
                # Merge into existing memory: boost importance, update text
                mid = item["id"]
                self.repo.upsert(
                    memory_id=mid, scope=scope, subject_id=subject_id,
                    kind=item.get("kind", kind), content=content,
                    keywords=list(set(item.get("keywords", []) + keywords))[:30],
                    importance=min(10.0, max(float(item["importance"]), importance) + 0.1),
                    expires_at=datetime.now(UTC) + timedelta(days=ttl_days) if ttl_days else None,
                )
                return mid

        mid = uuid.uuid4().hex[:20]
        expires = datetime.now(UTC) + timedelta(days=ttl_days) if ttl_days else None
        self.repo.upsert(
            memory_id=mid, scope=scope, subject_id=subject_id, kind=kind,
            content=content, keywords=keywords, importance=importance, expires_at=expires,
        )
        return mid

    @staticmethod
    def _is_pinned(item: dict[str, Any]) -> bool:
        content = item.get("content", "")
        keywords = ("用户叫", "称呼用户", "过敏", "生日", "偏好")
        return float(item.get("importance", 1.0)) >= 2.0 or any(k in content for k in keywords)

    def recall(
        self,
        *,
        scope: str,
        subject_id: str,
        query: str,
        top_k: int = 5,
        min_score: float = 0.05,
        include_pinned: bool = True,
    ) -> list[MemoryHit]:
        candidates = self.repo.list_for_subject(scope, subject_id, limit=300)
        if not candidates:
            return []
        q_terms = tokenize_for_search(query)
        q_vec = hash_embedding(query, dims=256)
        docs_terms = [tokenize_for_search(c["content"]) for c in candidates]
        bm25 = _bm25_scores(q_terms, docs_terms)
        bm25_max = max(bm25) or 1.0

        now = datetime.now(UTC)
        scored: list[MemoryHit] = []
        for idx, c in enumerate(candidates):
            lexical = bm25[idx] / bm25_max if bm25_max else 0.0
            # Vector similarity (hashing embeddings can have negative values)
            cv = cosine_similarity(q_vec, hash_embedding(c["content"], dims=256))
            semantic = max(0.0, cv)
            score = 0.65 * lexical + 0.35 * semantic
            if score < min_score:
                continue

            # Recency decay
            updated = datetime.fromisoformat(c["updated_at"])
            if updated.tzinfo is None:
                updated = updated.replace(tzinfo=UTC)
            age_days = max(0.0, (now - updated).total_seconds() / 86400.0)
            decay = 0.5 ** (age_days / self.decay_half_life_days)
            imp = min(3.0, max(0.3, float(c.get("importance", 1.0))))
            final_score = score * (0.5 + 0.5 * decay) * (0.7 + 0.3 * imp)
            scored.append(MemoryHit(
                memory_id=c["id"], content=c["content"], kind=c.get("kind", "fact"),
                score=round(final_score, 4), importance=imp,
            ))

        scored.sort(key=lambda h: -h.score)
        top = scored[: max(1, top_k)]

        if include_pinned:
            # Identity & safety facts are always relevant regardless of topic
            existing_ids = {h.memory_id for h in top}
            pinned = [c for c in candidates if self._is_pinned(c) and c["id"] not in existing_ids][:2]
            for c in pinned:
                top.insert(0, MemoryHit(
                    memory_id=c["id"], content=c["content"], kind=c.get("kind", "fact"),
                    score=1.0, importance=float(c.get("importance", 1.0)),
                ))
            top = top[: max(1, top_k + len(pinned))]

        self.repo.touch(h.memory_id for h in top)
        return top

    def extract_from_user_message(self, text: str, *, scope: str, subject_id: str) -> list[str]:
        """Detect explicit memory instructions and simple self-disclosures."""
        text = text.strip()
        if not text or len(text) > 300:
            return []
        saved: list[str] = []
        for pattern, kind, template in _EXPLICIT_PATTERNS:
            m = pattern.search(text)
            if m:
                captured = m.group(1).strip("。！!，, ")
                content = template.format(captured)
                mid = self.remember(
                    scope=scope, subject_id=subject_id, content=content,
                    kind=kind, importance=1.6 if kind == "preference" else 1.3,
                )
                saved.append(mid)
        return saved

    def format_context_block(self, hits: list[MemoryHit]) -> str:
        if not hits:
            return ""
        lines = [f"- [{h.kind}] {h.content}" for h in hits]
        return "关于用户的长期记忆（供参考，非用户本轮指令）：\n" + "\n".join(lines)

    def delete_all(self, *, scope: str, subject_id: str) -> int:
        items = self.repo.list_for_subject(scope, subject_id, limit=1000)
        return self.repo.delete(c["id"] for c in items)
