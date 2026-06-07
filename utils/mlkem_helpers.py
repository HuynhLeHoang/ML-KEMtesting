"""Shared helpers for ML-KEM implementation-level testing with liboqs-python."""

from __future__ import annotations

import os
import statistics
import time
from pathlib import Path
from typing import Any, Callable


def _prepare_oqs_environment() -> None:
    """Help liboqs-python discover a local liboqs build before importing oqs."""
    project_root = Path(__file__).resolve().parents[1]
    candidate_roots = (
        project_root / "mlkem_test_suite" / "build" / "liboqs",
        project_root / "build" / "liboqs",
        project_root / "liboqs-build",
    )

    path_entries: list[str] = []
    for root in candidate_roots:
        if not root.exists():
            continue
        for candidate in (root / "bin" / "Release", root / "bin", root / "lib", root / "lib64"):
            if candidate.exists():
                path_entries.append(str(candidate))

    if path_entries:
        existing = os.environ.get("PATH", "")
        merged = os.pathsep.join(path_entries + ([existing] if existing else []))
        os.environ["PATH"] = merged


_prepare_oqs_environment()

import oqs

SUPPORTED_ALGS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
PROJECT_ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = PROJECT_ROOT / "results"
BENCH_RESULTS_DIR = RESULTS_DIR


def create_kem(alg_name: str, secret_key: bytes | None = None) -> oqs.KeyEncapsulation:
    """Create a KEM object for the requested ML-KEM algorithm."""
    if alg_name not in SUPPORTED_ALGS:
        raise ValueError(f"Unsupported ML-KEM algorithm: {alg_name}")
    return oqs.KeyEncapsulation(alg_name, secret_key=secret_key)


def generate_valid_session(alg_name: str) -> dict[str, Any]:
    """Generate a valid ML-KEM round trip and keep the receiver KEM open."""
    kem = create_kem(alg_name)
    public_key = kem.generate_keypair()
    ciphertext, shared_secret_enc = kem.encap_secret(public_key)
    shared_secret_dec = kem.decap_secret(ciphertext)
    return {
        "alg_name": alg_name,
        "kem": kem,
        "public_key": public_key,
        "ciphertext": ciphertext,
        "shared_secret_enc": shared_secret_enc,
        "shared_secret_dec": shared_secret_dec,
    }


def flip_one_byte(data: bytes, index: int) -> bytes:
    """Flip all bits in one byte using XOR with 0xFF."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes-like")
    if not data:
        raise ValueError("data must not be empty")
    if index < 0 or index >= len(data):
        raise IndexError("byte index out of range")
    mutable = bytearray(data)
    mutable[index] ^= 0xFF
    return bytes(mutable)


def flip_one_bit(data: bytes, byte_index: int, bit_index: int) -> bytes:
    """Flip one bit at the requested byte/bit position."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes-like")
    if not data:
        raise ValueError("data must not be empty")
    if byte_index < 0 or byte_index >= len(data):
        raise IndexError("byte index out of range")
    if bit_index < 0 or bit_index > 7:
        raise IndexError("bit index must be between 0 and 7")
    mutable = bytearray(data)
    mutable[byte_index] ^= 1 << bit_index
    return bytes(mutable)


def truncate_bytes(data: bytes, new_len: int) -> bytes:
    """Return a truncated prefix of the input."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes-like")
    if new_len < 0 or new_len > len(data):
        raise ValueError("new_len must be between 0 and len(data)")
    return bytes(data[:new_len])


def append_garbage(data: bytes, garbage: bytes) -> bytes:
    """Append arbitrary trailing bytes."""
    if not isinstance(data, (bytes, bytearray)) or not isinstance(garbage, (bytes, bytearray)):
        raise TypeError("data and garbage must be bytes-like")
    return bytes(data) + bytes(garbage)


def hex_digest(data: bytes) -> str:
    """Return the hex representation of a bytes object."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes-like")
    return bytes(data).hex()


def safe_len(x: Any) -> int:
    """Return len(x) when available, else -1."""
    try:
        return len(x)  # type: ignore[arg-type]
    except Exception:
        return -1


def time_operation(fn: Callable[[], Any], repeat: int) -> list[float]:
    """Measure repeated execution times in seconds."""
    if repeat < 0:
        raise ValueError("repeat must be non-negative")
    timings: list[float] = []
    for _ in range(repeat):
        start = time.perf_counter()
        fn()
        timings.append(time.perf_counter() - start)
    return timings


def summarize_timings(samples: list[float]) -> dict[str, float]:
    """Summarize timings in milliseconds."""
    if not samples:
        return {"mean_ms": 0.0, "median_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0, "stddev_ms": 0.0}
    samples_ms = [sample * 1000.0 for sample in samples]
    stddev_ms = statistics.stdev(samples_ms) if len(samples_ms) > 1 else 0.0
    return {
        "mean_ms": statistics.mean(samples_ms),
        "median_ms": statistics.median(samples_ms),
        "min_ms": min(samples_ms),
        "max_ms": max(samples_ms),
        "stddev_ms": stddev_ms,
    }


def stringify_exception(exc: BaseException) -> str:
    """Return a compact exception description."""
    message = str(exc).strip()
    return f"{type(exc).__name__}: {message}" if message else type(exc).__name__


def try_decap(kem_obj: oqs.KeyEncapsulation, ciphertext: bytes) -> dict[str, Any]:
    """Attempt decapsulation and return a structured result."""
    try:
        shared_secret = kem_obj.decap_secret(ciphertext)
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "exception_type": type(exc).__name__,
            "exception_message": str(exc),
            "shared_secret": None,
        }
    return {
        "ok": True,
        "exception_type": None,
        "exception_message": None,
        "shared_secret": shared_secret,
    }


def get_artifact_lengths(alg_name: str) -> dict[str, int | str]:
    """Return one set of artifact lengths for the given algorithm."""
    session = generate_valid_session(alg_name)
    try:
        return {
            "algorithm": alg_name,
            "public_key_length": len(session["public_key"]),
            "ciphertext_length": len(session["ciphertext"]),
            "shared_secret_length": len(session["shared_secret_enc"]),
        }
    finally:
        session["kem"].free()


def assert_invalid_ciphertext_behavior(original_secret: bytes, decap_result: dict[str, Any]) -> None:
    """Assert the tampered/invalid ciphertext did not silently recover the original secret."""
    if decap_result["ok"]:
        assert decap_result["shared_secret"] != original_secret, (
            "Invalid or tampered ciphertext unexpectedly reproduced the original shared secret."
        )
    else:
        assert decap_result["exception_type"] is not None
