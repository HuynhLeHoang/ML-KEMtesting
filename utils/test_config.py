"""Load editable test configuration from JSON."""

from __future__ import annotations

import json
import os
from typing import Any

from utils.mlkem_helpers import PROJECT_ROOT, SUPPORTED_ALGS

CONFIG_PATH = PROJECT_ROOT / "test_data" / "test_config.json"


def load_test_config() -> dict[str, Any]:
    payload = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    algorithms = payload.get("algorithms", SUPPORTED_ALGS)
    invalid = [alg for alg in algorithms if alg not in SUPPORTED_ALGS]
    if invalid:
        raise ValueError(f"Unsupported algorithms in {CONFIG_PATH}: {invalid}")
    return payload


TEST_CONFIG = load_test_config()
CONFIGURED_ALGS = list(TEST_CONFIG.get("algorithms", SUPPORTED_ALGS))


def get_test_config() -> dict[str, Any]:
    """Load the latest config from disk."""
    return load_test_config()


def get_configured_algs() -> list[str]:
    """Return the currently configured algorithm list."""
    return list(get_test_config().get("algorithms", SUPPORTED_ALGS))


def resolve_positions(length: int, specs: list[str | int]) -> list[int]:
    positions: list[int] = []
    for spec in specs:
        if isinstance(spec, int):
            index = spec
        elif spec == "first":
            index = 0
        elif spec == "middle":
            index = length // 2
        elif spec == "last":
            index = length - 1
        else:
            raise ValueError(f"Unknown position spec: {spec}")
        if index < 0 or index >= length:
            raise ValueError(f"Resolved position out of range: {index}")
        positions.append(index)
    return positions


def resolve_lengths(original_length: int, specs: list[str | int]) -> list[int]:
    lengths: list[int] = []
    for spec in specs:
        if isinstance(spec, int):
            new_len = spec
        elif isinstance(spec, str) and spec.endswith("%"):
            ratio = int(spec[:-1]) / 100.0
            new_len = int(original_length * ratio)
        else:
            new_len = int(spec)
        if new_len < 0 or new_len > original_length:
            raise ValueError(f"Resolved length out of range: {new_len}")
        lengths.append(new_len)
    return lengths


def resolve_garbage_cases(specs: list[dict[str, Any]]) -> list[bytes]:
    cases: list[bytes] = []
    for spec in specs:
        case_type = spec["type"]
        if case_type == "hex":
            cases.append(bytes.fromhex(spec["value"]))
        elif case_type == "repeat_byte":
            cases.append(bytes.fromhex(spec["byte"]) * int(spec["count"]))
        elif case_type == "random_bytes":
            cases.append(os.urandom(int(spec["count"])))
        elif case_type == "text":
            cases.append(str(spec["value"]).encode("utf-8"))
        else:
            raise ValueError(f"Unknown garbage case type: {case_type}")
    return cases
