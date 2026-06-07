"""Helpers for saving per-test input artifacts to JSON files."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from utils.mlkem_helpers import RESULTS_DIR

RAW_INPUTS_DIR = RESULTS_DIR / "raw_inputs"


def _safe_name(nodeid: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", nodeid).strip("_")


def encode_bytes(data: bytes, *, include_hex: bool = True) -> dict[str, Any]:
    payload = {
        "length": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    if include_hex:
        payload["hex"] = data.hex()
    return payload


def encode_optional_bytes(data: bytes | None, *, include_hex: bool = True) -> dict[str, Any] | None:
    if data is None:
        return None
    return encode_bytes(data, include_hex=include_hex)


def write_test_input(nodeid: str, payload: dict[str, Any]) -> Path:
    RAW_INPUTS_DIR.mkdir(parents=True, exist_ok=True)
    output_path = RAW_INPUTS_DIR / f"{_safe_name(nodeid)}.json"
    output_path.write_text(
        json.dumps({"nodeid": nodeid, "input_data": payload}, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return output_path
