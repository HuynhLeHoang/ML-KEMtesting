"""Baseline correctness tests for ML-KEM using liboqs-python."""

from __future__ import annotations

import pytest

try:
    from tests import _bootstrap  # noqa: F401
except ModuleNotFoundError:
    import _bootstrap  # type: ignore # noqa: F401
from utils.mlkem_helpers import SUPPORTED_ALGS, create_kem, generate_valid_session
from utils.test_config import CONFIGURED_ALGS, TEST_CONFIG
from utils.test_data_recorder import encode_bytes, write_test_input


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_round_trip_correctness(alg_name: str, request: pytest.FixtureRequest) -> None:
    session = generate_valid_session(alg_name)
    try:
        write_test_input(
            request.node.nodeid,
            {
                "algorithm": alg_name,
                "public_key": encode_bytes(session["public_key"]),
                "ciphertext": encode_bytes(session["ciphertext"]),
                "shared_secret_enc": encode_bytes(session["shared_secret_enc"]),
                "shared_secret_dec": encode_bytes(session["shared_secret_dec"]),
            },
        )
        assert session["shared_secret_enc"] == session["shared_secret_dec"]
        assert isinstance(session["ciphertext"], bytes)
        assert isinstance(session["public_key"], bytes)
        assert isinstance(session["shared_secret_enc"], bytes)
        assert isinstance(session["shared_secret_dec"], bytes)
        assert session["ciphertext"]
        assert session["public_key"]
        assert session["shared_secret_enc"]
        assert session["shared_secret_dec"]
    finally:
        session["kem"].free()


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_multiple_round_trip_correctness(alg_name: str, request: pytest.FixtureRequest) -> None:
    samples = []
    repeat = int(TEST_CONFIG["correctness"]["multiple_round_trip_repeat"])
    for _ in range(repeat):
        session = generate_valid_session(alg_name)
        try:
            if len(samples) < 3:
                samples.append(
                    {
                        "public_key": encode_bytes(session["public_key"]),
                        "ciphertext": encode_bytes(session["ciphertext"]),
                        "shared_secret_enc": encode_bytes(session["shared_secret_enc"]),
                    }
                )
            assert session["shared_secret_enc"] == session["shared_secret_dec"]
        finally:
            session["kem"].free()
    write_test_input(
        request.node.nodeid,
        {"algorithm": alg_name, "repeat": repeat, "sample_sessions": samples},
    )


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_public_key_nonempty_after_keygen(alg_name: str, request: pytest.FixtureRequest) -> None:
    with create_kem(alg_name) as kem:
        public_key = kem.generate_keypair()
        write_test_input(
            request.node.nodeid,
            {"algorithm": alg_name, "public_key": encode_bytes(public_key)},
        )
        assert isinstance(public_key, bytes)
        assert len(public_key) > 0


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_ciphertext_and_secret_nonempty(alg_name: str, request: pytest.FixtureRequest) -> None:
    session = generate_valid_session(alg_name)
    try:
        write_test_input(
            request.node.nodeid,
            {
                "algorithm": alg_name,
                "ciphertext": encode_bytes(session["ciphertext"]),
                "shared_secret_enc": encode_bytes(session["shared_secret_enc"]),
                "shared_secret_dec": encode_bytes(session["shared_secret_dec"]),
            },
        )
        assert len(session["ciphertext"]) > 0
        assert len(session["shared_secret_enc"]) > 0
        assert len(session["shared_secret_dec"]) > 0
    finally:
        session["kem"].free()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
