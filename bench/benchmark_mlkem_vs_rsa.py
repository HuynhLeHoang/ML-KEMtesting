"""Benchmark ML-KEM-512 against RSA-2048 key transport style operations."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from utils.mlkem_helpers import BENCH_RESULTS_DIR, create_kem, summarize_timings, time_operation
from utils.result_writer import write_csv, write_json
from utils.test_config import get_test_config

ALGORITHM_NAME = "ML-KEM-512"
RSA_LABEL = "RSA-2048"


def _benchmark_config() -> tuple[int, int]:
    config = get_test_config()
    bench = config["benchmark"]
    return int(bench["warmup_iterations"]), int(bench["measured_iterations"])


def _keygen_counts(warmup: int, measured: int) -> tuple[int, int]:
    return min(warmup, 10), min(measured, 100)


def warm_up(fn, repeat: int) -> None:
    for _ in range(repeat):
        fn()


def benchmark_mlkem_keygen(warmup: int, measured: int) -> dict[str, float | str]:
    keygen_warmup, keygen_measured = _keygen_counts(warmup, measured)
    with create_kem(ALGORITHM_NAME) as kem:
        warm_up(kem.generate_keypair, keygen_warmup)
        timings = time_operation(kem.generate_keypair, keygen_measured)
    return {"scheme": ALGORITHM_NAME, "operation": "keygen", "iterations": keygen_measured, **summarize_timings(timings)}


def benchmark_mlkem_encapsulation(warmup: int, measured: int) -> dict[str, float | str]:
    with create_kem(ALGORITHM_NAME) as receiver:
        public_key = receiver.generate_keypair()
        with create_kem(ALGORITHM_NAME) as sender:
            fn = lambda: sender.encap_secret(public_key)
            warm_up(fn, warmup)
            timings = time_operation(fn, measured)
    return {"scheme": ALGORITHM_NAME, "operation": "encapsulation", "iterations": measured, **summarize_timings(timings)}


def benchmark_mlkem_decapsulation(warmup: int, measured: int) -> dict[str, float | str]:
    with create_kem(ALGORITHM_NAME) as receiver:
        public_key = receiver.generate_keypair()
        with create_kem(ALGORITHM_NAME) as sender:
            ciphertext, shared_secret = sender.encap_secret(public_key)
            assert receiver.decap_secret(ciphertext) == shared_secret
            fn = lambda: receiver.decap_secret(ciphertext)
            warm_up(fn, warmup)
            timings = time_operation(fn, measured)
    return {"scheme": ALGORITHM_NAME, "operation": "decapsulation", "iterations": measured, **summarize_timings(timings)}


def benchmark_rsa_keygen(warmup: int, measured: int) -> dict[str, float | str]:
    keygen_warmup, keygen_measured = _keygen_counts(warmup, measured)
    fn = lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048)
    warm_up(fn, keygen_warmup)
    timings = time_operation(fn, keygen_measured)
    return {"scheme": RSA_LABEL, "operation": "keygen", "iterations": keygen_measured, **summarize_timings(timings)}


def benchmark_rsa_encrypt(warmup: int, measured: int) -> dict[str, float | str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    message = os.urandom(32)
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    fn = lambda: public_key.encrypt(message, oaep)
    warm_up(fn, warmup)
    timings = time_operation(fn, measured)
    return {"scheme": RSA_LABEL, "operation": "encrypt_32B_oaep", "iterations": measured, **summarize_timings(timings)}


def benchmark_rsa_decrypt(warmup: int, measured: int) -> dict[str, float | str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    message = os.urandom(32)
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    ciphertext = public_key.encrypt(message, oaep)
    assert private_key.decrypt(ciphertext, oaep) == message
    fn = lambda: private_key.decrypt(ciphertext, oaep)
    warm_up(fn, warmup)
    timings = time_operation(fn, measured)
    return {"scheme": RSA_LABEL, "operation": "decrypt_32B_oaep", "iterations": measured, **summarize_timings(timings)}


def collect_artifact_sizes() -> list[dict[str, int | str]]:
    rows: list[dict[str, int | str]] = []

    with create_kem(ALGORITHM_NAME) as receiver:
        public_key = receiver.generate_keypair()
        with create_kem(ALGORITHM_NAME) as sender:
            ciphertext, shared_secret = sender.encap_secret(public_key)
        rows.append(
            {
                "scheme": ALGORITHM_NAME,
                "public_material_bytes": len(public_key),
                "ciphertext_bytes": len(ciphertext),
                "payload_bytes": len(shared_secret),
            }
        )

    rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_public = rsa_private.public_key()
    rsa_public_der = rsa_public.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    message = os.urandom(32)
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    rsa_ciphertext = rsa_public.encrypt(message, oaep)
    rows.append(
        {
            "scheme": RSA_LABEL,
            "public_material_bytes": len(rsa_public_der),
            "ciphertext_bytes": len(rsa_ciphertext),
            "payload_bytes": len(message),
        }
    )

    return rows


def print_summary(rows: list[dict[str, float | str]]) -> None:
    headers = ("Scheme", "Operation", "Mean ms", "Median ms", "Min ms", "Max ms", "Stddev ms")
    widths = (14, 18, 12, 12, 12, 12, 12)
    line = " ".join(f"{header:<{width}}" for header, width in zip(headers, widths))
    print(line)
    print("-" * len(line))
    for row in rows:
        print(
            f"{row['scheme']:<14} {row['operation']:<18} "
            f"{row['mean_ms']:<12.6f} {row['median_ms']:<12.6f} "
            f"{row['min_ms']:<12.6f} {row['max_ms']:<12.6f} {row['stddev_ms']:<12.6f}"
        )


def main() -> int:
    warmup, measured = _benchmark_config()
    keygen_warmup, keygen_measured = _keygen_counts(warmup, measured)
    rows = [
        benchmark_mlkem_keygen(warmup, measured),
        benchmark_mlkem_encapsulation(warmup, measured),
        benchmark_mlkem_decapsulation(warmup, measured),
        benchmark_rsa_keygen(warmup, measured),
        benchmark_rsa_encrypt(warmup, measured),
        benchmark_rsa_decrypt(warmup, measured),
    ]
    artifact_rows = collect_artifact_sizes()

    csv_headers = ["scheme", "operation", "iterations", "mean_ms", "median_ms", "min_ms", "max_ms", "stddev_ms"]
    write_csv(BENCH_RESULTS_DIR / "benchmark_mlkem_vs_rsa.csv", rows, csv_headers)
    write_json(
        BENCH_RESULTS_DIR / "benchmark_mlkem_vs_rsa.json",
        {
            "title": "ML-KEM-512 vs RSA-2048",
            "comparison_note": (
                "RSA-2048 uses RSA-OAEP over a 32-byte payload as a key-transport style comparison. "
                "This is a practical software benchmark, not a claim that the primitives are identical."
            ),
            "transport_warmup_iterations": warmup,
            "transport_measured_iterations": measured,
            "keygen_warmup_iterations": keygen_warmup,
            "keygen_measured_iterations": keygen_measured,
            "results": rows,
            "artifact_sizes": artifact_rows,
        },
    )
    print_summary(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
