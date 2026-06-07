"""Local web server for visualizing ML-KEM test and benchmark results."""

from __future__ import annotations

import json
import mimetypes
import sys
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.data_service import (
    PROJECT_ROOT,
    build_comparison_payload,
    build_dashboard_payload,
    build_frodo_comparison_payload,
    load_dashboard_config,
    run_benchmark_script,
    run_comparison_benchmark_script,
    run_frodo_comparison_benchmark_script,
    run_pytest_and_store,
    save_dashboard_config,
)

STATIC_DIR = PROJECT_ROOT / "dashboard" / "static"


class DashboardHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def _send_json(self, payload: dict, status: int = HTTPStatus.OK) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict:
        content_length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(content_length) if content_length else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/", "/index.html", "/comparison.html", "/frodokem_comparison.html", "/config.html"):
            return super().do_GET()
        if self.path == "/api/results":
            return self._send_json(build_dashboard_payload())
        if self.path == "/api/comparison-results":
            return self._send_json(build_comparison_payload())
        if self.path == "/api/frodokem-comparison-results":
            return self._send_json(build_frodo_comparison_payload())
        if self.path == "/api/config":
            return self._send_json({"config": load_dashboard_config()})
        return super().do_GET()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(HTTPStatus.NO_CONTENT)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/api/run-tests":
            payload = run_pytest_and_store()
            return self._send_json(payload)
        if self.path == "/api/run-benchmark":
            payload = run_benchmark_script()
            return self._send_json(payload)
        if self.path == "/api/run-comparison-benchmark":
            payload = run_comparison_benchmark_script()
            return self._send_json(payload)
        if self.path == "/api/run-frodokem-comparison-benchmark":
            payload = run_frodo_comparison_benchmark_script()
            return self._send_json(payload)
        if self.path == "/api/save-config":
            payload = self._read_json_body()
            return self._send_json(save_dashboard_config(payload))
        if self.path == "/api/save-and-run-all":
            payload = self._read_json_body()
            config_payload = save_dashboard_config(payload)
            test_payload = run_pytest_and_store()
            benchmark_payload = run_benchmark_script()
            return self._send_json(
                {
                    "config": config_payload,
                    "tests": test_payload,
                    "benchmark": benchmark_payload,
                    "dashboard": build_dashboard_payload(),
                }
            )
        if self.path == "/api/refresh-all":
            test_payload = run_pytest_and_store()
            benchmark_payload = run_benchmark_script()
            return self._send_json(
                {
                    "tests": test_payload,
                    "benchmark": benchmark_payload,
                    "dashboard": build_dashboard_payload(),
                }
            )
        self._send_json({"error": f"Unknown endpoint: {self.path}"}, status=HTTPStatus.NOT_FOUND)

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        super().end_headers()


def main(host: str = "127.0.0.1", port: int = 8000) -> int:
    mimetypes.add_type("application/javascript", ".js")
    server = ThreadingHTTPServer((host, port), DashboardHandler)
    print(f"ML-KEM dashboard available at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
