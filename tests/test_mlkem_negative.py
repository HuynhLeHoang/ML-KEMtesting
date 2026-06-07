"""Negative and tampering-oriented ML-KEM tests."""

from __future__ import annotations

import os
from typing import Any

import pytest

try:
    from tests import _bootstrap  # noqa: F401
except ModuleNotFoundError:
    import _bootstrap  # type: ignore # noqa: F401
from utils.mlkem_helpers import (
    append_garbage,
    assert_invalid_ciphertext_behavior,
    create_kem,
    flip_one_bit,
    flip_one_byte,
    generate_valid_session,
    truncate_bytes,
    try_decap,
)
from utils.test_config import CONFIGURED_ALGS, TEST_CONFIG, resolve_garbage_cases, resolve_lengths, resolve_positions
from utils.test_data_recorder import encode_bytes, encode_optional_bytes, write_test_input

CONTROLLED_EXCEPTIONS = (TypeError, ValueError, RuntimeError, AttributeError)
MISMATCHED_PAIRS = [
    (left, right)
    for left in CONFIGURED_ALGS
    for right in CONFIGURED_ALGS
    if left != right
]


def _assert_controlled_outcome(original_secret: bytes, result: dict[str, Any]) -> None:
    assert_invalid_ciphertext_behavior(original_secret, result)
    if result["ok"]:
        assert result["shared_secret"] != original_secret


def _try_encap(kem_obj: Any, public_key: Any) -> dict[str, Any]:
    try:
        ciphertext, shared_secret = kem_obj.encap_secret(public_key)
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "exception_type": type(exc).__name__,
            "exception_message": str(exc),
            "ciphertext": None,
            "shared_secret": None,
        }
    return {
        "ok": True,
        "exception_type": None,
        "exception_message": None,
        "ciphertext": ciphertext,
        "shared_secret": shared_secret,
    }


def _assert_controlled_exception(exc: BaseException) -> None:
    assert isinstance(exc, CONTROLLED_EXCEPTIONS), f"Unexpected exception type: {type(exc).__name__}: {exc}"


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_flip_single_byte_in_ciphertext(alg_name: str, request: pytest.FixtureRequest) -> None:
    session = generate_valid_session(alg_name)
    try:
        ciphertext = session["ciphertext"]
        indices = resolve_positions(len(ciphertext), TEST_CONFIG["negative"]["flip_single_byte_positions"])
        cases = []
        for index in indices:
            tampered = flip_one_byte(ciphertext, index)
            result = try_decap(session["kem"], tampered)
            cases.append(
                {
                    "index": index,
                    "tampered_ciphertext": encode_bytes(tampered),
                    "decap_result": {
                        "ok": result["ok"],
                        "exception_type": result["exception_type"],
                        "shared_secret": encode_optional_bytes(result["shared_secret"]),
                    },
                }
            )
            _assert_controlled_outcome(session["shared_secret_enc"], result)
        write_test_input(
            request.node.nodeid,
            {
                "algorithm": alg_name,
                "original_ciphertext": encode_bytes(ciphertext),
                "original_shared_secret": encode_bytes(session["shared_secret_enc"]),
                "cases": cases,
            },
        )
    finally:
        session["kem"].free()


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_flip_each_bit_of_first_byte(alg_name: str, request: pytest.FixtureRequest) -> None:
    session = generate_valid_session(alg_name)
    try:
        cases = []
        byte_index = int(TEST_CONFIG["negative"]["flip_each_bit"]["byte_index"])
        for bit_index in TEST_CONFIG["negative"]["flip_each_bit"]["bit_indices"]:
            tampered = flip_one_bit(session["ciphertext"], byte_index, int(bit_index))
            result = try_decap(session["kem"], tampered)
            cases.append(
                {
                    "byte_index": byte_index,
                    "bit_index": bit_index,
                    "tampered_ciphertext": encode_bytes(tampered),
                    "decap_result": {
                        "ok": result["ok"],
                        "exception_type": result["exception_type"],
                        "shared_secret": encode_optional_bytes(result["shared_secret"]),
                    },
                }
            )
            _assert_controlled_outcome(session["shared_secret_enc"], result)
        write_test_input(
            request.node.nodeid,
            {
                "algorithm": alg_name,
                "original_ciphertext": encode_bytes(session["ciphertext"]),
                "cases": cases,
            },
        )
    finally:
        session["kem"].free()


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_truncated_ciphertext(alg_name: str, request: pytest.FixtureRequest) -> None:
    session = generate_valid_session(alg_name)
    try:
        ciphertext = session["ciphertext"]
        lengths = resolve_lengths(len(ciphertext), TEST_CONFIG["negative"]["truncated_ciphertext_lengths"])
        cases = []
        for new_len in lengths:
            truncated = truncate_bytes(ciphertext, new_len)
            result = try_decap(session["kem"], truncated)
            cases.append(
                {
                    "new_length": new_len,
                    "truncated_ciphertext": encode_bytes(truncated),
                    "decap_result": {
                        "ok": result["ok"],
                        "exception_type": result["exception_type"],
                        "shared_secret": encode_optional_bytes(result["shared_secret"]),
                    },
                }
            )
            _assert_controlled_outcome(session["shared_secret_enc"], result)
        write_test_input(
            request.node.nodeid,
            {
                "algorithm": alg_name,
                "original_ciphertext_length": len(ciphertext),
                "cases": cases,
            },
        )
    finally:
        session["kem"].free()


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_appended_garbage_ciphertext(alg_name: str, request: pytest.FixtureRequest) -> None:
    session = generate_valid_session(alg_name)
    try:
        garbage_items = resolve_garbage_cases(TEST_CONFIG["negative"]["appended_garbage_cases"])
        cases = []
        for garbage in garbage_items:
            mutated = append_garbage(session["ciphertext"], garbage)
            result = try_decap(session["kem"], mutated)
            cases.append(
                {
                    "garbage": encode_bytes(garbage),
                    "mutated_ciphertext": encode_bytes(mutated),
                    "decap_result": {
                        "ok": result["ok"],
                        "exception_type": result["exception_type"],
                        "shared_secret": encode_optional_bytes(result["shared_secret"]),
                    },
                }
            )
            _assert_controlled_outcome(session["shared_secret_enc"], result)
        write_test_input(
            request.node.nodeid,
            {
                "algorithm": alg_name,
                "original_ciphertext": encode_bytes(session["ciphertext"]),
                "cases": cases,
            },
        )
    finally:
        session["kem"].free()


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_wrong_secret_key_same_algorithm(alg_name: str, request: pytest.FixtureRequest) -> None:
    session_a = generate_valid_session(alg_name)
    try:
        with create_kem(alg_name) as receiver_b:
            public_key_b = receiver_b.generate_keypair()
            result = try_decap(receiver_b, session_a["ciphertext"])
            write_test_input(
                request.node.nodeid,
                {
                    "algorithm": alg_name,
                    "session_a_ciphertext": encode_bytes(session_a["ciphertext"]),
                    "session_a_shared_secret": encode_bytes(session_a["shared_secret_enc"]),
                    "session_b_public_key": encode_bytes(public_key_b),
                    "decap_result": {
                        "ok": result["ok"],
                        "exception_type": result["exception_type"],
                        "shared_secret": encode_optional_bytes(result["shared_secret"]),
                    },
                },
            )
            _assert_controlled_outcome(session_a["shared_secret_enc"], result)
    finally:
        session_a["kem"].free()


@pytest.mark.parametrize(("source_alg", "target_alg"), MISMATCHED_PAIRS)
def test_cross_parameter_decapsulation_mismatch(
    source_alg: str,
    target_alg: str,
    request: pytest.FixtureRequest,
) -> None:
    source_session = generate_valid_session(source_alg)
    try:
        with create_kem(target_alg) as target_kem:
            target_public_key = target_kem.generate_keypair()
            result = try_decap(target_kem, source_session["ciphertext"])
            write_test_input(
                request.node.nodeid,
                {
                    "source_algorithm": source_alg,
                    "target_algorithm": target_alg,
                    "source_ciphertext": encode_bytes(source_session["ciphertext"]),
                    "source_shared_secret": encode_bytes(source_session["shared_secret_enc"]),
                    "target_public_key": encode_bytes(target_public_key),
                    "decap_result": {
                        "ok": result["ok"],
                        "exception_type": result["exception_type"],
                        "shared_secret": encode_optional_bytes(result["shared_secret"]),
                    },
                },
            )
            _assert_controlled_outcome(source_session["shared_secret_enc"], result)
    finally:
        source_session["kem"].free()


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_tampered_public_key_before_encapsulation(alg_name: str, request: pytest.FixtureRequest) -> None:
    with create_kem(alg_name) as receiver:
        public_key = receiver.generate_keypair()
        with create_kem(alg_name) as sender:
            indices = resolve_positions(len(public_key), TEST_CONFIG["negative"]["tampered_public_key_positions"])
            cases = []
            for index in indices:
                tampered_public_key = flip_one_byte(public_key, index)
                encap_result = _try_encap(sender, tampered_public_key)
                case = {
                    "index": index,
                    "tampered_public_key": encode_bytes(tampered_public_key),
                    "encap_result": {
                        "ok": encap_result["ok"],
                        "exception_type": encap_result["exception_type"],
                        "ciphertext": encode_optional_bytes(encap_result["ciphertext"]),
                        "shared_secret": encode_optional_bytes(encap_result["shared_secret"]),
                    },
                }
                if not encap_result["ok"]:
                    cases.append(case)
                    assert encap_result["exception_type"] is not None
                    continue
                decap_result = try_decap(receiver, encap_result["ciphertext"])
                case["decap_result"] = {
                    "ok": decap_result["ok"],
                    "exception_type": decap_result["exception_type"],
                    "shared_secret": encode_optional_bytes(decap_result["shared_secret"]),
                }
                cases.append(case)
                _assert_controlled_outcome(encap_result["shared_secret"], decap_result)
            write_test_input(
                request.node.nodeid,
                {
                    "algorithm": alg_name,
                    "original_public_key": encode_bytes(public_key),
                    "cases": cases,
                },
            )


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_invalid_input_types(alg_name: str, request: pytest.FixtureRequest) -> None:
    bad_inputs = TEST_CONFIG["negative"]["invalid_inputs"]
    with create_kem(alg_name) as kem:
        kem.generate_keypair()
        outcomes = []
        for bad_value in bad_inputs:
            try:
                kem.encap_secret(bad_value)
            except Exception as exc:  # noqa: BLE001
                outcomes.append({"target": "encap_secret", "input_repr": repr(bad_value), "exception": type(exc).__name__})
                _assert_controlled_exception(exc)
            else:
                pytest.fail(f"encap_secret unexpectedly accepted invalid input {bad_value!r}")

            try:
                kem.decap_secret(bad_value)
            except Exception as exc:  # noqa: BLE001
                outcomes.append({"target": "decap_secret", "input_repr": repr(bad_value), "exception": type(exc).__name__})
                _assert_controlled_exception(exc)
            else:
                pytest.fail(f"decap_secret unexpectedly accepted invalid input {bad_value!r}")
        write_test_input(
            request.node.nodeid,
            {"algorithm": alg_name, "invalid_inputs": [repr(item) for item in bad_inputs], "outcomes": outcomes},
        )


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_bytearray_input_behavior_if_used(alg_name: str, request: pytest.FixtureRequest) -> None:
    with create_kem(alg_name) as receiver:
        public_key = receiver.generate_keypair()
        payload = {
            "algorithm": alg_name,
            "public_key": encode_bytes(public_key),
            "bytearray_public_key_behavior": None,
            "bytearray_ciphertext_behavior": None,
        }

        with create_kem(alg_name) as sender:
            try:
                ciphertext, shared_secret_sender = sender.encap_secret(bytearray(public_key))
            except Exception as exc:  # noqa: BLE001
                payload["bytearray_public_key_behavior"] = {"accepted": False, "exception": type(exc).__name__}
                _assert_controlled_exception(exc)
            else:
                shared_secret_receiver = receiver.decap_secret(ciphertext)
                payload["bytearray_public_key_behavior"] = {
                    "accepted": True,
                    "ciphertext": encode_bytes(ciphertext),
                    "shared_secret_sender": encode_bytes(shared_secret_sender),
                    "shared_secret_receiver": encode_bytes(shared_secret_receiver),
                }
                assert shared_secret_receiver == shared_secret_sender

        with create_kem(alg_name) as sender:
            ciphertext, shared_secret_sender = sender.encap_secret(public_key)
            try:
                shared_secret_receiver = receiver.decap_secret(bytearray(ciphertext))
            except Exception as exc:  # noqa: BLE001
                payload["bytearray_ciphertext_behavior"] = {"accepted": False, "exception": type(exc).__name__}
                _assert_controlled_exception(exc)
            else:
                payload["bytearray_ciphertext_behavior"] = {
                    "accepted": True,
                    "ciphertext": encode_bytes(ciphertext),
                    "shared_secret_sender": encode_bytes(shared_secret_sender),
                    "shared_secret_receiver": encode_bytes(shared_secret_receiver),
                }
                assert shared_secret_receiver == shared_secret_sender
        write_test_input(request.node.nodeid, payload)


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
