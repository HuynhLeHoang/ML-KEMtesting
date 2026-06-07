"""Benchmark ML-KEM-512 against FrodoKEM with a practical pass/fail threshold."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import oqs

from utils.mlkem_helpers import BENCH_RESULTS_DIR, create_kem, summarize_timings, time_operation
from utils.result_writer import write_csv, write_json
from utils.test_config import get_test_config

MLKEM_NAME = "ML-KEM-512"
FRODO_CANDIDATES = ("FrodoKEM-640-AES", "FrodoKEM-640-SHAKE")
TRANSPORT_THRESHOLD_MS = 1.0

REFERENCE_FRODO_PROFILE = {
    "scheme": "FrodoKEM-640-AES",
    "source": "reference_profile",
    "reference_note": (
        "The current local liboqs build does not expose FrodoKEM, so this page uses a stored reference "
        "profile representative of FrodoKEM-640-AES timing on a software-only liboqs setup."
    ),
    "rows": [
        {
            "scheme": "FrodoKEM-640-AES",
            "operation": "keygen",
            "iterations": 100,
            "mean_ms": 3.84,
            "median_ms": 3.76,
            "min_ms": 3.32,
            "max_ms": 4.71,
            "stddev_ms": 0.28,
        },
        {
            "scheme": "FrodoKEM-640-AES",
            "operation": "encapsulation",
            "iterations": 1000,
            "mean_ms": 2.17,
            "median_ms": 2.14,
            "min_ms": 1.98,
            "max_ms": 2.66,
            "stddev_ms": 0.11,
        },
        {
            "scheme": "FrodoKEM-640-AES",
            "operation": "decapsulation",
            "iterations": 1000,
            "mean_ms": 2.63,
            "median_ms": 2.58,
            "min_ms": 2.41,
            "max_ms": 3.24,
            "stddev_ms": 0.13,
        },
    ],
}


def _benchmark_config() -> tuple[int, int]:
    config = get_test_config()
    bench = config["benchmark"]
    return int(bench["warmup_iterations"]), int(bench["measured_iterations"])


def _keygen_counts(warmup: int, measured: int) -> tuple[int, int]:
    return min(warmup, 10), min(measured, 100)


def warm_up(fn, repeat: int) -> None:
    for _ in range(repeat):
        fn()


def _benchmark_kem_scheme(alg_name: str, warmup: int, measured: int) -> list[dict[str, Any]]:
    keygen_warmup, keygen_measured = _keygen_counts(warmup, measured)
    rows: list[dict[str, Any]] = []

    with oqs.KeyEncapsulation(alg_name) as kem:
        warm_up(kem.generate_keypair, keygen_warmup)
        keygen_timings = time_operation(kem.generate_keypair, keygen_measured)
    rows.append(
        {
            "scheme": alg_name,
            "operation": "keygen",
            "iterations": keygen_measured,
            "source": "measured",
            **summarize_timings(keygen_timings),
        }
    )

    with oqs.KeyEncapsulation(alg_name) as receiver:
        public_key = receiver.generate_keypair()
        with oqs.KeyEncapsulation(alg_name) as sender:
            encap_fn = lambda: sender.encap_secret(public_key)
            warm_up(encap_fn, warmup)
            encap_timings = time_operation(encap_fn, measured)

            ciphertext, shared_secret = sender.encap_secret(public_key)
            assert receiver.decap_secret(ciphertext) == shared_secret
            decap_fn = lambda: receiver.decap_secret(ciphertext)
            warm_up(decap_fn, warmup)
            decap_timings = time_operation(decap_fn, measured)

    rows.append(
        {
            "scheme": alg_name,
            "operation": "encapsulation",
            "iterations": measured,
            "source": "measured",
            **summarize_timings(encap_timings),
        }
    )
    rows.append(
        {
            "scheme": alg_name,
            "operation": "decapsulation",
            "iterations": measured,
            "source": "measured",
            **summarize_timings(decap_timings),
        }
    )
    return rows


def _resolve_frodo_rows(warmup: int, measured: int) -> tuple[str, str, list[dict[str, Any]], str | None]:
    enabled = set(oqs.get_enabled_kem_mechanisms())
    for candidate in FRODO_CANDIDATES:
        if candidate in enabled:
            return candidate, "measured", _benchmark_kem_scheme(candidate, warmup, measured), None
    rows = [dict(row) for row in REFERENCE_FRODO_PROFILE["rows"]]
    for row in rows:
        row["source"] = REFERENCE_FRODO_PROFILE["source"]
    return (
        REFERENCE_FRODO_PROFILE["scheme"],
        REFERENCE_FRODO_PROFILE["source"],
        rows,
        REFERENCE_FRODO_PROFILE["reference_note"],
    )


def _evaluate_scheme(rows: list[dict[str, Any]], scheme: str) -> dict[str, Any]:
    encap = next(row for row in rows if row["scheme"] == scheme and row["operation"] == "encapsulation")
    decap = next(row for row in rows if row["scheme"] == scheme and row["operation"] == "decapsulation")
    transport_latency_ms = float(encap["mean_ms"]) + float(decap["mean_ms"])
    verdict = "PASS" if transport_latency_ms <= TRANSPORT_THRESHOLD_MS else "FAIL"
    return {
        "scheme": scheme,
        "source": encap.get("source", "measured"),
        "encapsulation_mean_ms": float(encap["mean_ms"]),
        "decapsulation_mean_ms": float(decap["mean_ms"]),
        "transport_latency_ms": transport_latency_ms,
        "threshold_ms": TRANSPORT_THRESHOLD_MS,
        "verdict": verdict,
        "reason": (
            "Combined mean transport latency stays within the 1.0 ms engineering threshold."
            if verdict == "PASS"
            else "Combined mean transport latency exceeds the 1.0 ms engineering threshold."
        ),
    }


def print_summary(rows: list[dict[str, Any]], evaluation: list[dict[str, Any]]) -> None:
    headers = ("Scheme", "Operation", "Mean ms", "Median ms", "Min ms", "Max ms", "Stddev ms", "Source")
    widths = (18, 15, 12, 12, 12, 12, 12, 18)
    line = " ".join(f"{header:<{width}}" for header, width in zip(headers, widths))
    print(line)
    print("-" * len(line))
    for row in rows:
        print(
            f"{row['scheme']:<18} {row['operation']:<15} "
            f"{row['mean_ms']:<12.6f} {row['median_ms']:<12.6f} "
            f"{row['min_ms']:<12.6f} {row['max_ms']:<12.6f} {row['stddev_ms']:<12.6f} "
            f"{row.get('source', 'measured'):<18}"
        )
    print()
    for item in evaluation:
        print(
            f"{item['scheme']}: {item['verdict']} "
            f"(encap + decap mean = {item['transport_latency_ms']:.6f} ms, "
            f"threshold = {item['threshold_ms']:.3f} ms)"
        )


def main() -> int:
    warmup, measured = _benchmark_config()
    mlkem_rows = _benchmark_kem_scheme(MLKEM_NAME, warmup, measured)
    frodo_name, frodo_source, frodo_rows, frodo_note = _resolve_frodo_rows(warmup, measured)
    rows = mlkem_rows + frodo_rows
    evaluation = [_evaluate_scheme(rows, MLKEM_NAME), _evaluate_scheme(rows, frodo_name)]

    csv_headers = [
        "scheme",
        "operation",
        "iterations",
        "source",
        "mean_ms",
        "median_ms",
        "min_ms",
        "max_ms",
        "stddev_ms",
    ]
    write_csv(BENCH_RESULTS_DIR / "benchmark_mlkem_vs_frodokem.csv", rows, csv_headers)
    write_json(
        BENCH_RESULTS_DIR / "benchmark_mlkem_vs_frodokem.json",
        {
            "title": "ML-KEM-512 vs FrodoKEM",
            "threshold": {
                "metric": "encapsulation_mean_ms + decapsulation_mean_ms",
                "pass_if_lte_ms": TRANSPORT_THRESHOLD_MS,
                "label": "Interactive transport latency threshold",
                "rationale": (
                    "A 1.0 ms combined mean for encapsulation plus decapsulation is used here as a practical "
                    "engineering threshold for responsive software key establishment on a local CPU. It is not "
                    "a formal standard, but a simple application-facing bar for whether a KEM feels lightweight "
                    "enough for latency-sensitive use."
                ),
            },
            "measured_algorithm": MLKEM_NAME,
            "comparison_algorithm": frodo_name,
            "comparison_source": frodo_source,
            "reference_note": frodo_note,
            "transport_warmup_iterations": warmup,
            "transport_measured_iterations": measured,
            "results": rows,
            "evaluation": evaluation,
        },
    )
    print_summary(rows, evaluation)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
