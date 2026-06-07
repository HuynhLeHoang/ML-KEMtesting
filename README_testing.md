# ML-KEM Testing Suite

## Overview

This project provides an implementation-level Python test suite for ML-KEM using the `oqs` package.
It evaluates behavior across four dimensions:

- correctness
- malformed input / tampering robustness
- stability
- performance

The suite is focused on software testing of implementation behavior. It does not prove formal cryptographic security.

## Installation

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Running Tests

```bash
pytest -q
pytest -q tests/test_mlkem_correctness.py
pytest -q tests/test_mlkem_negative.py
pytest -q tests/test_mlkem_stability.py
pytest -q tests/test_mlkem_randomness.py
```

## Editable Test Data

The suite is config-driven through:

```text
test_data/test_config.json
```

If you change values in that file and rerun `pytest -q`, the suite will use the updated
test parameters for:

- enabled algorithms
- iteration counts
- truncation cases
- tampering positions
- invalid input values
- randomness sample sizes
- benchmark warm-up and measured iteration counts

Raw input artifacts generated from each run are written under:

```text
results/raw_inputs/
```

## Running Benchmark

```bash
python bench/benchmark_mlkem.py
```

## Running ML-KEM vs RSA Comparison

```bash
python bench/benchmark_mlkem_vs_rsa.py
```

This comparison benchmarks `ML-KEM-512` against `RSA-2048` using RSA-OAEP over a 32-byte payload
as a practical software reference point. It is useful for implementation-level timing comparison,
not for claiming the primitives are identical.

## Local Dashboard

Run the local web server:

```bash
python dashboard/server.py
```

Then open:

```text
http://127.0.0.1:8000
```

The dashboard shows the latest structured test results, benchmark comparison, artifact sizes,
stability summaries, and randomness sanity summaries. It also includes buttons to rerun tests
and benchmarks locally from the browser.

For the dedicated ML-KEM versus RSA comparison page, open:

```text
http://127.0.0.1:8000/comparison.html
```

## Interpreting Results

- A 100% pass rate in normal round-trip tests is expected for a mature implementation.
- The main value of the suite lies in how the implementation behaves under tampered inputs, malformed inputs, repeated execution, and cross-parameter comparison.
- This suite does not prove formal cryptographic security.

## Output Artifacts

JSON and CSV artifacts are written under the top-level `results/` directory.
