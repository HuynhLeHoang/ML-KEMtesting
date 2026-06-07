"""Stability and repetition tests for ML-KEM."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

try:
    from tests import _bootstrap  # noqa: F401
except ModuleNotFoundError:
    import _bootstrap  # type: ignore # noqa: F401
from utils.mlkem_helpers import RESULTS_DIR, SUPPORTED_ALGS, create_kem, generate_valid_session, try_decap
from utils.result_writer import write_json
from utils.test_config import CONFIGURED_ALGS, TEST_CONFIG
from utils.test_data_recorder import encode_bytes, write_test_input


def _alg_slug(alg_name: str) -> str:
    return alg_name.lower().replace("-", "_")


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_repeated_round_trip_1000(alg_name: str, request: pytest.FixtureRequest) -> None:
    repeat = int(TEST_CONFIG["stability"]["repeated_round_trip"])
    pass_count = 0
    mismatch_count = 0
    exception_count = 0
    sample_sessions = []

    for _ in range(repeat):
        try:
            session = generate_valid_session(alg_name)
        except Exception:  # noqa: BLE001
            exception_count += 1
            continue
        try:
            if len(sample_sessions) < 3:
                sample_sessions.append(
                    {
                        "public_key": encode_bytes(session["public_key"]),
                        "ciphertext": encode_bytes(session["ciphertext"]),
                        "shared_secret_enc": encode_bytes(session["shared_secret_enc"]),
                    }
                )
            if session["shared_secret_enc"] == session["shared_secret_dec"]:
                pass_count += 1
            else:
                mismatch_count += 1
        finally:
            session["kem"].free()

    payload = {
        "algorithm": alg_name,
        "round_trips": repeat,
        "pass_count": pass_count,
        "mismatch_count": mismatch_count,
        "exception_count": exception_count,
    }
    write_json(RESULTS_DIR / f"stability_{_alg_slug(alg_name)}.json", payload)
    write_test_input(
        request.node.nodeid,
        {"algorithm": alg_name, "round_trips": repeat, "sample_sessions": sample_sessions},
    )

    assert pass_count == repeat
    assert mismatch_count == 0
    assert exception_count == 0


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_repeated_decap_same_ciphertext(alg_name: str, request: pytest.FixtureRequest) -> None:
    session = generate_valid_session(alg_name)
    try:
        observed = []
        repeat = int(TEST_CONFIG["stability"]["repeated_decap"])
        for _ in range(repeat):
            result = try_decap(session["kem"], session["ciphertext"])
            if len(observed) < 5:
                observed.append(
                    {
                        "ok": result["ok"],
                        "shared_secret": encode_bytes(result["shared_secret"]) if result["shared_secret"] else None,
                    }
                )
            assert result["ok"] is True
            assert result["shared_secret"] == session["shared_secret_enc"]
        write_test_input(
            request.node.nodeid,
            {
                "algorithm": alg_name,
                "ciphertext": encode_bytes(session["ciphertext"]),
                "original_shared_secret": encode_bytes(session["shared_secret_enc"]),
                "repeat": repeat,
                "observed_results": observed,
            },
        )
    finally:
        session["kem"].free()


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_repeated_object_creation(alg_name: str, request: pytest.FixtureRequest) -> None:
    samples = []
    repeat = int(TEST_CONFIG["stability"]["repeated_object_creation"])
    for _ in range(repeat):
        with create_kem(alg_name) as kem:
            public_key = kem.generate_keypair()
            ciphertext, shared_secret_enc = kem.encap_secret(public_key)
            shared_secret_dec = kem.decap_secret(ciphertext)
            if len(samples) < 3:
                samples.append(
                    {
                        "public_key": encode_bytes(public_key),
                        "ciphertext": encode_bytes(ciphertext),
                        "shared_secret_enc": encode_bytes(shared_secret_enc),
                    }
                )
            assert shared_secret_enc == shared_secret_dec
    write_test_input(
        request.node.nodeid,
        {"algorithm": alg_name, "object_creations": repeat, "sample_sessions": samples},
    )


def _thread_round_trips(alg_name: str, repeat: int) -> int:
    success_count = 0
    for _ in range(repeat):
        session = generate_valid_session(alg_name)
        try:
            if session["shared_secret_enc"] == session["shared_secret_dec"]:
                success_count += 1
        finally:
            session["kem"].free()
    return success_count


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_threaded_round_trip_stress(alg_name: str, request: pytest.FixtureRequest) -> None:
    workers = int(TEST_CONFIG["stability"]["threaded_workers"])
    per_worker = int(TEST_CONFIG["stability"]["threaded_round_trips_per_worker"])
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(_thread_round_trips, alg_name, per_worker) for _ in range(workers)]
    counts = [future.result() for future in futures]
    write_test_input(
        request.node.nodeid,
        {"algorithm": alg_name, "workers": workers, "round_trips_per_worker": per_worker, "counts": counts},
    )
    assert sum(counts) == workers * per_worker


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
