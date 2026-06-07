"""Cross-parameter ML-KEM comparisons and smoke checks."""

from __future__ import annotations

import pytest

try:
    from tests import _bootstrap  # noqa: F401
except ModuleNotFoundError:
    import _bootstrap  # type: ignore # noqa: F401
from utils.mlkem_helpers import (
    RESULTS_DIR,
    assert_invalid_ciphertext_behavior,
    create_kem,
    flip_one_byte,
    generate_valid_session,
    get_artifact_lengths,
    truncate_bytes,
    try_decap,
)
from utils.result_writer import write_json
from utils.test_config import CONFIGURED_ALGS, TEST_CONFIG
from utils.test_data_recorder import encode_bytes, encode_optional_bytes, write_test_input


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_all_parameter_sets_round_trip(alg_name: str, request: pytest.FixtureRequest) -> None:
    pass_count = 0
    samples = []
    repeat = int(TEST_CONFIG["cross_params"]["round_trip_repeat"])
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
            pass_count += 1
        finally:
            session["kem"].free()
    write_test_input(
        request.node.nodeid,
        {"algorithm": alg_name, "round_trips": repeat, "sample_sessions": samples},
    )
    assert pass_count == repeat


def test_artifact_lengths_are_nonzero(request: pytest.FixtureRequest) -> None:
    rows = [get_artifact_lengths(alg_name) for alg_name in CONFIGURED_ALGS]
    for row in rows:
        assert row["public_key_length"] > 0
        assert row["ciphertext_length"] > 0
        assert row["shared_secret_length"] > 0
    write_json(RESULTS_DIR / "artifact_lengths.json", {"artifacts": rows})
    write_test_input(request.node.nodeid, {"artifacts": rows})


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_negative_behavior_consistency_smoke(alg_name: str, request: pytest.FixtureRequest) -> None:
    session = generate_valid_session(alg_name)
    try:
        flipped_result = try_decap(session["kem"], flip_one_byte(session["ciphertext"], 0))
        assert_invalid_ciphertext_behavior(session["shared_secret_enc"], flipped_result)

        truncated_result = try_decap(
            session["kem"],
            truncate_bytes(session["ciphertext"], len(session["ciphertext"]) // 2),
        )
        assert_invalid_ciphertext_behavior(session["shared_secret_enc"], truncated_result)

        with create_kem(alg_name) as wrong_receiver:
            wrong_receiver_public_key = wrong_receiver.generate_keypair()
            wrong_key_result = try_decap(wrong_receiver, session["ciphertext"])
            assert_invalid_ciphertext_behavior(session["shared_secret_enc"], wrong_key_result)
        write_test_input(
            request.node.nodeid,
            {
                "algorithm": alg_name,
                "base_ciphertext": encode_bytes(session["ciphertext"]),
                "base_shared_secret": encode_bytes(session["shared_secret_enc"]),
                "flipped_result": {
                    "ok": flipped_result["ok"],
                    "exception_type": flipped_result["exception_type"],
                    "shared_secret": encode_optional_bytes(flipped_result["shared_secret"]),
                },
                "truncated_result": {
                    "ok": truncated_result["ok"],
                    "exception_type": truncated_result["exception_type"],
                    "shared_secret": encode_optional_bytes(truncated_result["shared_secret"]),
                },
                "wrong_receiver_public_key": encode_bytes(wrong_receiver_public_key),
                "wrong_key_result": {
                    "ok": wrong_key_result["ok"],
                    "exception_type": wrong_key_result["exception_type"],
                    "shared_secret": encode_optional_bytes(wrong_key_result["shared_secret"]),
                },
            },
        )
    finally:
        session["kem"].free()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
