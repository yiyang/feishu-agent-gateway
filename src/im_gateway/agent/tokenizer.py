"""Token estimation, Chinese-aware text tokenization and hashing embeddings.

Zero external model downloads required:
  * ``estimate_tokens`` approximates LLM token counts (CJK ~1 token/char,
    Latin subwords ~4 chars/token).
  * ``tokenize_for_search`` produces Chinese character bigrams plus Latin words
    with stopword removal — proven retrieval performance for Chinese corpora
    without needing jieba.
  * ``hash_embedding`` computes deterministic L2-normalized signed feature
    vectors via the hashing trick, suitable for local semantic recall.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter

_CJK = re.compile(r"[一-鿿]")
_CJK_RUN = re.compile(r"^[一-鿿]+$")
_TOKEN_SPLIT = re.compile(r"[a-zA-Z0-9_]+|[一-鿿]+|[^\s]")

STOPWORDS: frozenset[str] = frozenset({
    "的", "了", "和", "是", "在", "就", "都", "而", "及", "与", "着", "或", "一个", "没有",
    "我们", "你们", "他们", "你", "我", "他", "她", "它", "这", "那", "这个", "那个", "吗",
    "呢", "吧", "啊", "呀", "哦", "嗯", "请", "问", "一下", "可以", "什么", "怎么", "为什么",
    "如何", "告诉", "知道", "觉得", "the", "a", "an", "is", "are", "was", "were", "be", "to",
    "of", "and", "in", "on", "for", "with", "as", "by", "at", "it", "this", "that", "you",
    "your", "i", "me", "my", "do", "does", "did", "can", "could", "please", "tell", "how",
    "what", "why", "there", "their", "from",
})


def estimate_tokens(text: str, chars_per_token: int = 3) -> int:
    """Estimate token count. Blends CJK count and Latin subword approximation."""
    if not text:
        return 0
    cjk_count = len(_CJK.findall(text))
    non_cjk = _CJK.sub(" ", text)
    latin_words = len(re.findall(r"[A-Za-z0-9]+", non_cjk))
    # Punctuation/spaces contribute marginally
    punct = len(re.findall(r"[^\w\s一-鿿]", text))
    est = int(cjk_count * 1.0 + latin_words * 1.3 + punct * 0.5 + 1)
    # Respect caller's chars_per_token hint as an upper sanity blend
    if chars_per_token and chars_per_token > 0:
        rough = max(1, len(text) // chars_per_token)
        return max(1, min(max(est, rough // 2), max(est, rough)))
    return max(1, est)


def tokenize_for_search(text: str, *, keep_stopwords: bool = False, bigrams: bool = True) -> list[str]:
    """Tokenize mixed Chinese/English text into searchable terms."""
    out: list[str] = []
    for m in _TOKEN_SPLIT.finditer(text.lower()):
        tok = m.group(0)
        if _CJK_RUN.match(tok):
            w = tok
            if len(w) == 1:
                if keep_stopwords or w not in STOPWORDS:
                    out.append(w)
            else:
                # Short tokens (<=4 chars) also index whole word for exact term boosts
                if (not bigrams or len(w) <= 4) and (keep_stopwords or w not in STOPWORDS):
                    out.append(w)
                if bigrams:
                    for i in range(len(w) - 1):
                        bg = w[i : i + 2]
                        if keep_stopwords or bg not in STOPWORDS:
                            out.append(bg)
        else:
            if keep_stopwords or tok not in STOPWORDS:
                out.append(tok)
    return out


def hash_embedding(text: str, *, dims: int = 256) -> list[float]:
    """Deterministic signed feature-hashing embedding, L2-normalized."""
    vec = [0.0] * dims
    terms = tokenize_for_search(text, keep_stopwords=True)
    counts = Counter(terms)
    for term, freq in counts.items():
        h = hashlib.blake2b(term.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(h[:4], "big") % dims
        sign = 1.0 if h[4] & 1 else -1.0
        weight = 1.0 + math.log(freq)
        vec[idx] += sign * weight
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    return sum(x * y for x, y in zip(a, b))


def jaccard(a: set[str] | list[str], b: set[str] | list[str]) -> float:
    sa, sb = set(a), set(b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def split_sentences(text: str) -> list[str]:
    """Split prose into sentences preserving punctuation."""
    parts = re.split(r"(?<=[。！？!?；;\n])", text)
    return [p.strip() for p in parts if p and p.strip()]
