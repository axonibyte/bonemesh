"""Operational knobs (protocol.md §0).

Local behaviour, never part of the wire contract, read once from the environment
at node start. Two nodes with different values still interoperate, which is why
tests can set short values to make a slow behaviour fire quickly.
"""

from __future__ import annotations

import re

import os
from dataclasses import dataclass


# An optional minus sign, then one or more ASCII digits, and nothing else
# (protocol.md section 0, spec/corpus/tunables.json). [0-9] rather than \d, which
# matches any Unicode digit; fullmatch rather than match with "$", which also
# matches just before a trailing newline, so "12\n" passed and int() read it as 12.
_INT = re.compile(r"-?[0-9]+")
_I64_MIN, _I64_MAX = -(1 << 63), (1 << 63) - 1


def parse_int(raw: str | None) -> int | None:
    """Read one tunable value strictly, or None if it is not one.

    The value must also fit a signed 64-bit integer: Python's int is unbounded, so
    without the range check this port read values every other port refused.
    """
    if raw is None or not _INT.fullmatch(raw):
        return None
    # int() accepts digit separators and surrounding whitespace -- int("1_000") is
    # 1000 and int(" 12 ") is 12 -- so the pattern above decides, not int().
    v = int(raw, 10)
    if v < _I64_MIN or v > _I64_MAX:
        return None
    return v


def _env_int(name: str, fallback: int) -> int:
    v = parse_int(os.environ.get(name))
    return fallback if v is None else v


@dataclass(frozen=True)
class Tunables:
    probe_timeout_ms: int = 15000
    idle_ms: int = 0
    retry_base_ms: int = 500
    retry_cap_ms: int = 30000
    retry_max_ms: int = 60000
    rekey_ms: int = 3600000
    rekey_frames: int = 65536
    rekey_timeout_ms: int = 10000
    keylog_path: str = ""
    # D27 (protocol.md §7): an app send is refused, whole, while its next hop's
    # link holds this many unwritten bytes; 0 = no mark.
    send_hwm_bytes: int = 1048576


def load_tunables() -> Tunables:
    return Tunables(
        probe_timeout_ms=_env_int("BONEMESH_PROBE_TIMEOUT_MS", 15000),
        idle_ms=_env_int("BONEMESH_IDLE_MS", 0),
        retry_base_ms=_env_int("BONEMESH_RETRY_BASE_MS", 500),
        retry_cap_ms=_env_int("BONEMESH_RETRY_CAP_MS", 30000),
        retry_max_ms=_env_int("BONEMESH_RETRY_MAX_MS", 60000),
        rekey_ms=_env_int("BONEMESH_REKEY_MS", 3600000),
        rekey_frames=_env_int("BONEMESH_REKEY_FRAMES", 65536),
        rekey_timeout_ms=_env_int("BONEMESH_REKEY_TIMEOUT_MS", 10000),
        keylog_path=os.environ.get("BONEMESH_KEYLOG", ""),
        send_hwm_bytes=_env_int("BONEMESH_SEND_HWM_BYTES", 1048576),
    )
