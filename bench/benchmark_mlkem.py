"""Benchmark ML-KEM key generation, encapsulation, and decapsulation."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from utils.mlkem_helpers import BENCH_RESULTS_DIR, create_kem, oqs, summarize_timings, time_operation
from utils.result_writer import write_csv, write_json
from utils.test_config import CONFIGURED_ALGS, TEST_CONFIG

WARMUP_ITERATIONS = int(TEST_CONFIG["benchmark"]["warmup_iterations"])
MEASURED_ITERATIONS = int(TEST_CONFIG["benchmark"]["measured_iterations"])


def warm_up(fn, repeat: int) -> None:
    for _ in range(repeat):
        fn()


def benchmark_keygen(alg_name: str) -> dict[str, float | str]:
    with create_kem(alg_name) as kem:
        warm_up(kem.generate_keypair, WARMUP_ITERATIONS)
        timings = time_operation(kem.generate_keypair, MEASURED_ITERATIONS)
    return {"algorithm": alg_name, "operation": "keygen", **summarize_timings(timings)}


def benchmark_encapsulation(alg_name: str) -> dict[str, float | str]:
    with create_kem(alg_name) as receiver:
        public_key = receiver.generate_keypair()
        with create_kem(alg_name) as sender:
            fn = lambda: sender.encap_secret(public_key)
            warm_up(fn, WARMUP_ITERATIONS)
            timings = time_operation(fn, MEASURED_ITERATIONS)
    return {"algorithm": alg_name, "operation": "encapsulation", **summarize_timings(timings)}


def benchmark_decapsulation(alg_name: str) -> dict[str, float | str]:
    with create_kem(alg_name) as receiver:
        public_key = receiver.generate_keypair()
        with create_kem(alg_name) as sender:
            ciphertext, shared_secret_sender = sender.encap_secret(public_key)
            assert receiver.decap_secret(ciphertext) == shared_secret_sender
            fn = lambda: receiver.decap_secret(ciphertext)
            warm_up(fn, WARMUP_ITERATIONS)
            timings = time_operation(fn, MEASURED_ITERATIONS)
    return {"algorithm": alg_name, "operation": "decapsulation", **summarize_timings(timings)}


def print_summary(rows: list[dict[str, float | str]]) -> None:
    headers = ("Algorithm", "Operation", "Mean ms", "Median ms", "Min ms", "Max ms", "Stddev ms")
    widths = (14, 15, 12, 12, 12, 12, 12)
    line = " ".join(f"{header:<{width}}" for header, width in zip(headers, widths))
    print(line)
    print("-" * len(line))
    for row in rows:
        print(
            f"{row['algorithm']:<14} {row['operation']:<15} "
            f"{row['mean_ms']:<12.6f} {row['median_ms']:<12.6f} "
            f"{row['min_ms']:<12.6f} {row['max_ms']:<12.6f} {row['stddev_ms']:<12.6f}"
        )


def main() -> int:
    rows: list[dict[str, float | str]] = []
    for alg_name in CONFIGURED_ALGS:
        rows.append(benchmark_keygen(alg_name))
        rows.append(benchmark_encapsulation(alg_name))
        rows.append(benchmark_decapsulation(alg_name))

    csv_headers = ["algorithm", "operation", "mean_ms", "median_ms", "min_ms", "max_ms", "stddev_ms"]
    write_csv(BENCH_RESULTS_DIR / "benchmark_mlkem.csv", rows, csv_headers)
    write_json(
        BENCH_RESULTS_DIR / "benchmark_mlkem.json",
        {
            "liboqs_version": oqs.oqs_version(),
            "warmup_iterations": WARMUP_ITERATIONS,
            "measured_iterations": MEASURED_ITERATIONS,
            "results": rows,
        },
    )
    print_summary(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
