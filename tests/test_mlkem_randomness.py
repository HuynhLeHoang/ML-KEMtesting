"""Application-level diversity checks for ML-KEM outputs."""

from __future__ import annotations

import pytest

try:
    from tests import _bootstrap  # noqa: F401
except ModuleNotFoundError:
    import _bootstrap  # type: ignore # noqa: F401
from utils.mlkem_helpers import RESULTS_DIR, SUPPORTED_ALGS, create_kem
from utils.result_writer import write_json
from utils.test_config import CONFIGURED_ALGS, TEST_CONFIG
from utils.test_data_recorder import encode_bytes, write_test_input


def _alg_slug(alg_name: str) -> str:
    return alg_name.lower().replace("-", "_")


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_shared_secret_uniqueness_same_public_key(alg_name: str, request: pytest.FixtureRequest) -> None:
    with create_kem(alg_name) as receiver:
        public_key = receiver.generate_keypair()
        with create_kem(alg_name) as sender:
            secrets: list[bytes] = []
            sample_count = int(TEST_CONFIG["randomness"]["shared_secret_samples"])
            for _ in range(sample_count):
                _, shared_secret = sender.encap_secret(public_key)
                secrets.append(shared_secret)

    unique_count = len(set(secrets))
    uniqueness_ratio = unique_count / len(secrets)
    payload = {
        "algorithm": alg_name,
        "sample_count": len(secrets),
        "unique_shared_secrets": unique_count,
        "uniqueness_ratio": uniqueness_ratio,
    }
    write_json(RESULTS_DIR / f"randomness_{_alg_slug(alg_name)}.json", payload)
    write_test_input(
        request.node.nodeid,
        {
            "algorithm": alg_name,
            "public_key": encode_bytes(public_key),
            "sample_count": len(secrets),
            "unique_shared_secrets": unique_count,
            "sample_shared_secrets": [encode_bytes(secret) for secret in secrets[:10]],
        },
    )

    assert unique_count == len(secrets), (
        f"Expected all shared secrets to be unique in this diversity check, "
        f"but saw {len(secrets) - unique_count} duplicate(s) for {alg_name}."
    )


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_ciphertext_uniqueness_same_public_key(alg_name: str, request: pytest.FixtureRequest) -> None:
    with create_kem(alg_name) as receiver:
        public_key = receiver.generate_keypair()
        with create_kem(alg_name) as sender:
            sample_count = int(TEST_CONFIG["randomness"]["ciphertext_samples"])
            ciphertexts = [sender.encap_secret(public_key)[0] for _ in range(sample_count)]

    unique_count = len(set(ciphertexts))
    write_test_input(
        request.node.nodeid,
        {
            "algorithm": alg_name,
            "public_key": encode_bytes(public_key),
            "sample_count": len(ciphertexts),
            "unique_ciphertexts": unique_count,
            "sample_ciphertexts": [encode_bytes(ciphertext) for ciphertext in ciphertexts[:10]],
        },
    )
    assert unique_count == len(ciphertexts), (
        f"Expected all ciphertexts to be unique in this diversity check, "
        f"but saw {len(ciphertexts) - unique_count} duplicate(s) for {alg_name}."
    )


@pytest.mark.parametrize("alg_name", CONFIGURED_ALGS)
def test_public_key_diversity_across_keygens(alg_name: str, request: pytest.FixtureRequest) -> None:
    with create_kem(alg_name) as kem:
        sample_count = int(TEST_CONFIG["randomness"]["public_key_samples"])
        public_keys = [kem.generate_keypair() for _ in range(sample_count)]

    unique_count = len(set(public_keys))
    write_test_input(
        request.node.nodeid,
        {
            "algorithm": alg_name,
            "keygen_samples": len(public_keys),
            "unique_public_keys": unique_count,
            "sample_public_keys": [encode_bytes(public_key) for public_key in public_keys[:10]],
        },
    )
    assert unique_count == len(public_keys), (
        f"Expected all public keys to be unique in this diversity check, "
        f"but saw {len(public_keys) - unique_count} duplicate(s) for {alg_name}."
    )


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
