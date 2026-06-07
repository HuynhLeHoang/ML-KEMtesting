"""Data loading and execution helpers for the ML-KEM dashboard."""

from __future__ import annotations

import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
import importlib

import pytest

from dashboard.test_catalog import build_test_catalog
from utils.test_config import CONFIG_PATH, load_test_config

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = PROJECT_ROOT / "results"


def _load_json(path: Path) -> dict[str, Any] | list[Any] | None:
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _load_result_group(prefix: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in sorted(RESULTS_DIR.glob(f"{prefix}_*.json")):
        payload = _load_json(path)
        if isinstance(payload, dict):
            payload = dict(payload)
            payload["_source_file"] = path.name
            rows.append(payload)
    return rows


@dataclass
class PytestRecord:
    nodeid: str
    outcome: str
    duration_ms: float
    longrepr: str | None


class _PytestCollector:
    def __init__(self) -> None:
        self.records: list[PytestRecord] = []

    def pytest_runtest_logreport(self, report: Any) -> None:  # pragma: no cover - pytest hook
        if report.when != "call":
            return
        longrepr = None
        if report.failed:
            longrepr = str(report.longrepr)
        self.records.append(
            PytestRecord(
                nodeid=report.nodeid,
                outcome=report.outcome,
                duration_ms=round(report.duration * 1000.0, 3),
                longrepr=longrepr,
            )
        )


def _reload_runtime_modules() -> None:
    """Reload config-driven modules so save-and-run reflects the latest config file."""
    module_names = [
        "utils.test_config",
        "dashboard.test_catalog",
        "bench.benchmark_mlkem",
        "bench.benchmark_mlkem_vs_rsa",
        "bench.benchmark_mlkem_vs_frodokem",
        "tests.test_mlkem_correctness",
        "tests.test_mlkem_negative",
        "tests.test_mlkem_stability",
        "tests.test_mlkem_cross_params",
        "tests.test_mlkem_randomness",
    ]
    for module_name in module_names:
        module = sys.modules.get(module_name)
        if module is not None:
            importlib.reload(module)


def _summarize_dimension(pytest_results: dict[str, Any] | None, test_catalog: dict[str, dict[str, Any]], dimension: str) -> dict[str, Any]:
    records = []
    if pytest_results:
        for record in pytest_results.get("records", []):
            info = test_catalog.get(record["nodeid"], {})
            if info.get("dimension") == dimension:
                records.append(record)
    passed = sum(1 for record in records if record["outcome"] == "passed")
    failed = sum(1 for record in records if record["outcome"] == "failed")
    return {
        "dimension": dimension,
        "total": len(records),
        "passed": passed,
        "failed": failed,
        "records": records,
    }


def run_pytest_and_store() -> dict[str, Any]:
    """Run the test suite and store a structured JSON artifact."""
    _reload_runtime_modules()
    collector = _PytestCollector()
    stdout_buffer = io.StringIO()
    stderr_buffer = io.StringIO()

    with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
        exit_code = pytest.main(["-q"], plugins=[collector])

    counts = {"passed": 0, "failed": 0, "skipped": 0, "xfailed": 0, "xpassed": 0}
    for record in collector.records:
        if record.outcome in counts:
            counts[record.outcome] += 1

    payload = {
        "exit_code": exit_code,
        "summary": {
            "total": len(collector.records),
            **counts,
        },
        "records": [asdict(record) for record in collector.records],
        "stdout": stdout_buffer.getvalue(),
        "stderr": stderr_buffer.getvalue(),
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / "pytest_results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def run_benchmark_script() -> dict[str, Any]:
    """Run the benchmark script in-process and return the refreshed JSON payload."""
    _reload_runtime_modules()
    from bench.benchmark_mlkem import main as benchmark_main

    stdout_buffer = io.StringIO()
    stderr_buffer = io.StringIO()
    with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
        exit_code = benchmark_main()

    payload = {
        "exit_code": exit_code,
        "stdout": stdout_buffer.getvalue(),
        "stderr": stderr_buffer.getvalue(),
        "benchmark": _load_json(RESULTS_DIR / "benchmark_mlkem.json"),
    }
    (RESULTS_DIR / "benchmark_run.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def run_comparison_benchmark_script() -> dict[str, Any]:
    """Run the ML-KEM vs RSA comparison benchmark and return the refreshed JSON payload."""
    _reload_runtime_modules()
    from bench.benchmark_mlkem_vs_rsa import main as comparison_main

    stdout_buffer = io.StringIO()
    stderr_buffer = io.StringIO()
    with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
        exit_code = comparison_main()

    payload = {
        "exit_code": exit_code,
        "stdout": stdout_buffer.getvalue(),
        "stderr": stderr_buffer.getvalue(),
        "comparison": _load_json(RESULTS_DIR / "benchmark_mlkem_vs_rsa.json"),
    }
    (RESULTS_DIR / "benchmark_mlkem_vs_rsa_run.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def run_frodo_comparison_benchmark_script() -> dict[str, Any]:
    """Run the ML-KEM vs FrodoKEM comparison benchmark and return the refreshed JSON payload."""
    _reload_runtime_modules()
    from bench.benchmark_mlkem_vs_frodokem import main as frodo_main

    stdout_buffer = io.StringIO()
    stderr_buffer = io.StringIO()
    with redirect_stdout(stdout_buffer), redirect_stderr(stderr_buffer):
        exit_code = frodo_main()

    payload = {
        "exit_code": exit_code,
        "stdout": stdout_buffer.getvalue(),
        "stderr": stderr_buffer.getvalue(),
        "comparison": _load_json(RESULTS_DIR / "benchmark_mlkem_vs_frodokem.json"),
    }
    (RESULTS_DIR / "benchmark_mlkem_vs_frodokem_run.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def load_dashboard_config() -> dict[str, Any]:
    """Return the editable JSON test configuration."""
    return load_test_config()


def save_dashboard_config(payload: dict[str, Any]) -> dict[str, Any]:
    """Persist the editable JSON test configuration."""
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    saved = load_test_config()
    return {"config": saved, "path": str(CONFIG_PATH)}


def build_dashboard_payload() -> dict[str, Any]:
    """Aggregate all dashboard-visible result artifacts."""
    pytest_results = _load_json(RESULTS_DIR / "pytest_results.json")
    benchmark = _load_json(RESULTS_DIR / "benchmark_mlkem.json")
    comparison_benchmark = _load_json(RESULTS_DIR / "benchmark_mlkem_vs_rsa.json")
    artifact_lengths = _load_json(RESULTS_DIR / "artifact_lengths.json")
    stability = _load_result_group("stability")
    randomness = _load_result_group("randomness")
    test_catalog = build_test_catalog()
    robustness = _summarize_dimension(pytest_results, test_catalog, "robustness")

    latest_status = {
        "has_pytest_results": pytest_results is not None,
        "has_benchmark_results": benchmark is not None,
        "has_comparison_benchmark": comparison_benchmark is not None,
        "has_artifact_lengths": artifact_lengths is not None,
        "stability_count": len(stability),
        "randomness_count": len(randomness),
    }

    return {
        "project_root": str(PROJECT_ROOT),
        "python_executable": sys.executable,
        "config_path": str(CONFIG_PATH),
        "latest_status": latest_status,
        "pytest_results": pytest_results,
        "benchmark": benchmark,
        "comparison_benchmark": comparison_benchmark,
        "artifact_lengths": artifact_lengths,
        "stability": stability,
        "randomness": randomness,
        "test_catalog": test_catalog,
        "config": load_dashboard_config(),
        "robustness": robustness,
    }


def build_comparison_payload() -> dict[str, Any]:
    """Aggregate data for the dedicated ML-KEM vs RSA comparison page."""
    comparison = _load_json(RESULTS_DIR / "benchmark_mlkem_vs_rsa.json")
    return {
        "project_root": str(PROJECT_ROOT),
        "python_executable": sys.executable,
        "comparison_benchmark": comparison,
        "config": load_dashboard_config(),
    }


def build_frodo_comparison_payload() -> dict[str, Any]:
    """Aggregate data for the dedicated ML-KEM vs FrodoKEM comparison page."""
    comparison = _load_json(RESULTS_DIR / "benchmark_mlkem_vs_frodokem.json")
    return {
        "project_root": str(PROJECT_ROOT),
        "python_executable": sys.executable,
        "frodo_comparison_benchmark": comparison,
        "config": load_dashboard_config(),
    }
