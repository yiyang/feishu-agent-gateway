"""Space-efficient Bloom filter for pre-DB duplicate event filtering.

Bloom filter is used ONLY as a fast negative pre-filter in front of exact
SQLite deduplication: a negative answer is definitive (definitely not seen);
a positive answer is verified against SQLite (so false positives never cause
real events to be dropped). This is mathematically sound for idempotency.
"""

from __future__ import annotations

import hashlib
import math
import threading


class BloomFilter:
    def __init__(self, capacity: int = 100_000, false_positive_rate: float = 0.001) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        if not (0 < false_positive_rate < 1):
            raise ValueError("false_positive_rate must be in (0, 1)")
        m = math.ceil(-capacity * math.log(false_positive_rate) / (math.log(2) ** 2))
        k = max(1, round((m / capacity) * math.log(2)))
        self.bit_count = m
        self.hash_count = k
        self.capacity = capacity
        self.false_positive_rate = false_positive_rate
        self._bits = bytearray((m + 7) // 8)
        self._count = 0
        self._lock = threading.Lock()

    def _hashes(self, item: object) -> list[int]:
        digest = hashlib.blake2b(str(item).encode("utf-8"), digest_size=16).digest()
        h1 = int.from_bytes(digest[:8], "big")
        h2 = int.from_bytes(digest[8:], "big") or 1
        return [((h1 + i * h2) % self.bit_count) for i in range(self.hash_count)]

    def add(self, item: str) -> bool:
        """Add item; return True if it was possibly already present."""
        present = self.__contains__(item)
        positions = self._hashes(item)
        with self._lock:
            for pos in positions:
                self._bits[pos >> 3] |= (1 << (pos & 7))
            if not present:
                self._count += 1
        return present

    def __contains__(self, item: str) -> bool:
        positions = self._hashes(item)
        return all(self._bits[p >> 3] & (1 << (p & 7)) for p in positions)

    @property
    def item_count(self) -> int:
        return self._count

    def estimated_false_positive_rate(self) -> float:
        fill_ratio = self._count / self.bit_count * self.hash_count
        return min(1.0, fill_ratio ** self.hash_count)

    def clear(self) -> None:
        with self._lock:
            self._bits = bytearray(len(self._bits))
            self._count = 0


class SlidingBloomDedup:
    """Double-buffered Bloom pre-filter with periodic epoch rotation."""

    def __init__(self, capacity: int = 100_000, false_positive_rate: float = 0.001) -> None:
        self.capacity = capacity
        self.fpr = false_positive_rate
        self.current = BloomFilter(capacity, false_positive_rate)
        self.previous = BloomFilter(capacity, false_positive_rate)

    def check_and_record(self, key: str) -> bool:
        """Return True if definitely NEW; False if possibly seen (verify in DB)."""
        seen = (key in self.current) or (key in self.previous)
        self.current.add(key)
        return not seen

    def rotate(self) -> None:
        self.previous = self.current
        self.current = BloomFilter(self.capacity, self.fpr)
