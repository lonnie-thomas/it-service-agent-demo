"""Small shared helpers: canonical JSON, hashing, and an injectable clock.

Hashing uses SHA-384 (CNSA 2.0 / post-quantum-ready symmetric primitive). SHA-256 remains
quantum-vulnerable only via Grover (roughly halved classical strength); CNSA 2.0 selects
SHA-384/SHA-512 for federal systems. Digests are 96 hex characters.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

ISO_FMT = "%Y-%m-%dT%H:%M:%SZ"

# CNSA 2.0 approved hash for integrity / HMAC. Hex length = 384/4 = 96.
DIGEST_ALG = "sha384"
DIGEST_HEX_LEN = 96


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used for every hash and signature."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def digest_hex(data: bytes | str) -> str:
    """SHA-384 hex digest used for plan digests, audit chains, and runbook pinning."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha384(data).hexdigest()


# Backward-compatible alias name used in older call sites / docs references.
sha256_hex = digest_hex


class Clock:
    """Wall clock with an optional fixed start and manual advance (for tests)."""

    def __init__(self, fixed: datetime | None = None, offset_seconds: float = 0.0):
        self._fixed = fixed
        self._offset = offset_seconds

    def now(self) -> datetime:
        base = self._fixed or datetime.now(timezone.utc)
        return (base + timedelta(seconds=self._offset)).replace(microsecond=0)

    def advance(self, seconds: float) -> None:
        self._offset += seconds

    def iso(self) -> str:
        return self.now().strftime(ISO_FMT)


def parse_iso(value: str) -> datetime:
    return datetime.strptime(value, ISO_FMT).replace(tzinfo=timezone.utc)


def fmt_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(ISO_FMT)
