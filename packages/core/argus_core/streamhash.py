"""Streaming multi-hash. Never holds more than one chunk in memory."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import BinaryIO

CHUNK = 1024 * 1024


@dataclass(frozen=True)
class Digests:
    sha256: str
    sha1: str
    md5: str
    size: int


class StreamHasher:
    """Incremental hasher for chunked uploads: feed chunks in order, then finalize."""

    def __init__(self) -> None:
        self._sha256 = hashlib.sha256()
        self._sha1 = hashlib.sha1()
        self._md5 = hashlib.md5()
        self._size = 0

    def update(self, data: bytes) -> None:
        self._sha256.update(data)
        self._sha1.update(data)
        self._md5.update(data)
        self._size += len(data)

    @property
    def size(self) -> int:
        return self._size

    def digests(self) -> Digests:
        return Digests(self._sha256.hexdigest(), self._sha1.hexdigest(), self._md5.hexdigest(), self._size)


def hash_stream(f: BinaryIO, chunk_size: int = CHUNK) -> Digests:
    h = StreamHasher()
    while True:
        block = f.read(chunk_size)
        if not block:
            break
        h.update(block)
    return h.digests()


def hash_file(path: str, chunk_size: int = CHUNK) -> Digests:
    with open(path, "rb") as f:
        return hash_stream(f, chunk_size)


def verify_file(path: str, expected_sha256: str) -> bool:
    return hash_file(path).sha256 == expected_sha256.lower()
