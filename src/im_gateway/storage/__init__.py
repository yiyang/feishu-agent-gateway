"""Storage abstraction and backends."""

from im_gateway.storage.base import Repository
from im_gateway.storage.sqlite import SQLiteRepository

__all__ = ["Repository", "SQLiteRepository"]
