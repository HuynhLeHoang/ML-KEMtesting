"""Structured input profiles for each ML-KEM test node."""

from __future__ import annotations

from typing import Any

from utils.test_config import get_configured_algs, get_test_config


def _session_inputs(alg_name: str) -> dict[str, Any]:
    return {
        "algorithm": alg_name,
        "session_source": "generate_valid_session()",
        "generated_artifacts": ["public_key", "ciphertext", "shared_secret_enc", "shared_secret_dec"],
    }


def build_test_catalog() -> dict[str, dict[str, Any]]:
    test_config = get_test_config()
    configured_algs = get_configured_algs()
    catalog: dict[str, dict[str, Any]] = {}
    correctness_repeat = int(test_config["correctness"]["multiple_round_trip_repeat"])
    cross_params_repeat = int(test_config["cross_params"]["round_trip_repeat"])
    stability_repeat = int(test_config["stability"]["repeated_round_trip"])
    repeated_decap = int(test_config["stability"]["repeated_decap"])
    repeated_object_creation = int(test_config["stability"]["repeated_object_creation"])
    threaded_workers = int(test_config["stability"]["threaded_workers"])
    threaded_per_worker = int(test_config["stability"]["threaded_round_trips_per_worker"])
    shared_secret_samples = int(test_config["randomness"]["shared_secret_samples"])
    ciphertext_samples = int(test_config["randomness"]["ciphertext_samples"])
    public_key_samples = int(test_config["randomness"]["public_key_samples"])

    for alg_name in configured_algs:
        catalog[f"tests/test_mlkem_correctness.py::test_round_trip_correctness[{alg_name}]"] = {
            "category": "correctness",
            "dimension": "correctness",
            "inputs": {
                **_session_inputs(alg_name),
                "assertions": [
                    "shared_secret_enc == shared_secret_dec",
                    "ciphertext is non-empty bytes",
                    "public_key is non-empty bytes",
                    "shared secrets are non-empty bytes",
                ],
            },
        }
        catalog[f"tests/test_mlkem_correctness.py::test_multiple_round_trip_correctness[{alg_name}]"] = {
            "category": "correctness",
            "dimension": "correctness",
            "inputs": {
                "algorithm": alg_name,
                "independent_round_trips": correctness_repeat,
                "fresh_session_each_iteration": True,
            },
        }
        catalog[f"tests/test_mlkem_correctness.py::test_public_key_nonempty_after_keygen[{alg_name}]"] = {
            "category": "correctness",
            "dimension": "correctness",
            "inputs": {"algorithm": alg_name, "operation": "generate_keypair", "check": "public key non-empty"},
        }
        catalog[f"tests/test_mlkem_correctness.py::test_ciphertext_and_secret_nonempty[{alg_name}]"] = {
            "category": "correctness",
            "dimension": "correctness",
            "inputs": {**_session_inputs(alg_name), "checks": ["ciphertext length > 0", "shared secrets length > 0"]},
        }

        catalog[f"tests/test_mlkem_cross_params.py::test_all_parameter_sets_round_trip[{alg_name}]"] = {
            "category": "cross-params",
            "dimension": "correctness",
            "inputs": {"algorithm": alg_name, "round_trips": cross_params_repeat},
        }
        catalog[f"tests/test_mlkem_cross_params.py::test_negative_behavior_consistency_smoke[{alg_name}]"] = {
            "category": "cross-params",
            "dimension": "robustness",
            "inputs": {
                "algorithm": alg_name,
                "smoke_cases": [
                    "flip first ciphertext byte",
                    "truncate ciphertext by 50%",
                    "decapsulate with wrong secret key",
                ],
            },
        }

        catalog[f"tests/test_mlkem_negative.py::test_flip_single_byte_in_ciphertext[{alg_name}]"] = {
            "category": "negative",
            "dimension": "security_behavior",
            "inputs": {
                **_session_inputs(alg_name),
                "tamper_points": test_config["negative"]["flip_single_byte_positions"],
                "mutation": "xor byte with 0xFF",
            },
        }
        catalog[f"tests/test_mlkem_negative.py::test_flip_each_bit_of_first_byte[{alg_name}]"] = {
            "category": "negative",
            "dimension": "security_behavior",
            "inputs": {
                **_session_inputs(alg_name),
                "target_byte": test_config["negative"]["flip_each_bit"]["byte_index"],
                "bit_indices": test_config["negative"]["flip_each_bit"]["bit_indices"],
                "mutation": "flip one bit",
            },
        }
        catalog[f"tests/test_mlkem_negative.py::test_truncated_ciphertext[{alg_name}]"] = {
            "category": "negative",
            "dimension": "robustness",
            "inputs": {
                **_session_inputs(alg_name),
                "truncation_cases": test_config["negative"]["truncated_ciphertext_lengths"],
            },
        }
        catalog[f"tests/test_mlkem_negative.py::test_appended_garbage_ciphertext[{alg_name}]"] = {
            "category": "negative",
            "dimension": "security_behavior",
            "inputs": {
                **_session_inputs(alg_name),
                "garbage_cases": test_config["negative"]["appended_garbage_cases"],
            },
        }
        catalog[f"tests/test_mlkem_negative.py::test_wrong_secret_key_same_algorithm[{alg_name}]"] = {
            "category": "negative",
            "dimension": "robustness",
            "inputs": {
                "algorithm": alg_name,
                "session_a": "valid ciphertext and shared secret",
                "session_b": "independent keypair of same algorithm",
                "operation": "session_b decapsulates ciphertext from session_a",
            },
        }
        catalog[f"tests/test_mlkem_negative.py::test_tampered_public_key_before_encapsulation[{alg_name}]"] = {
            "category": "negative",
            "dimension": "security_behavior",
            "inputs": {
                "algorithm": alg_name,
                "tamper_points": test_config["negative"]["tampered_public_key_positions"],
                "tampered_object": "receiver public key before encapsulation",
                "sender_behavior": "encap with tampered public key",
                "receiver_behavior": "decap with original receiver secret key",
            },
        }
        catalog[f"tests/test_mlkem_negative.py::test_invalid_input_types[{alg_name}]"] = {
            "category": "negative",
            "dimension": "robustness",
            "inputs": {
                "algorithm": alg_name,
                "invalid_inputs": test_config["negative"]["invalid_inputs"],
                "api_targets": ["encap_secret", "decap_secret"],
            },
        }
        catalog[f"tests/test_mlkem_negative.py::test_bytearray_input_behavior_if_used[{alg_name}]"] = {
            "category": "negative",
            "dimension": "robustness",
            "inputs": {
                "algorithm": alg_name,
                "bytearray_targets": ["public_key", "ciphertext"],
                "expected_behavior": "controlled rejection or same semantic result as bytes input",
            },
        }

        catalog[f"tests/test_mlkem_randomness.py::test_shared_secret_uniqueness_same_public_key[{alg_name}]"] = {
            "category": "randomness",
            "dimension": "performance",
            "inputs": {
                "algorithm": alg_name,
                "fixed_receiver_public_key": True,
                "encapsulation_samples": shared_secret_samples,
                "metric": "unique shared secrets",
            },
        }
        catalog[f"tests/test_mlkem_randomness.py::test_ciphertext_uniqueness_same_public_key[{alg_name}]"] = {
            "category": "randomness",
            "dimension": "performance",
            "inputs": {
                "algorithm": alg_name,
                "fixed_receiver_public_key": True,
                "encapsulation_samples": ciphertext_samples,
                "metric": "unique ciphertexts",
            },
        }
        catalog[f"tests/test_mlkem_randomness.py::test_public_key_diversity_across_keygens[{alg_name}]"] = {
            "category": "randomness",
            "dimension": "performance",
            "inputs": {
                "algorithm": alg_name,
                "keygen_samples": public_key_samples,
                "metric": "unique public keys",
            },
        }

        catalog[f"tests/test_mlkem_stability.py::test_repeated_round_trip_1000[{alg_name}]"] = {
            "category": "stability",
            "dimension": "stability",
            "inputs": {"algorithm": alg_name, "independent_round_trips": stability_repeat},
        }
        catalog[f"tests/test_mlkem_stability.py::test_repeated_decap_same_ciphertext[{alg_name}]"] = {
            "category": "stability",
            "dimension": "stability",
            "inputs": {
                **_session_inputs(alg_name),
                "reuse_same_ciphertext": True,
                "repeat_decapsulation": repeated_decap,
            },
        }
        catalog[f"tests/test_mlkem_stability.py::test_repeated_object_creation[{alg_name}]"] = {
            "category": "stability",
            "dimension": "stability",
            "inputs": {
                "algorithm": alg_name,
                "object_creations": repeated_object_creation,
                "per_iteration": ["keygen", "encap", "decap"],
            },
        }
        catalog[f"tests/test_mlkem_stability.py::test_threaded_round_trip_stress[{alg_name}]"] = {
            "category": "stability",
            "dimension": "stability",
            "inputs": {
                "algorithm": alg_name,
                "workers": threaded_workers,
                "round_trips_per_worker": threaded_per_worker,
                "total_round_trips": threaded_workers * threaded_per_worker,
            },
        }

    catalog["tests/test_mlkem_cross_params.py::test_artifact_lengths_are_nonzero"] = {
            "category": "cross-params",
            "dimension": "performance",
            "inputs": {
                "algorithms": configured_algs,
                "collected_fields": ["public_key_length", "ciphertext_length", "shared_secret_length"],
            },
        }

    mismatched_pairs = [
        (left, right)
        for left in configured_algs
        for right in configured_algs
        if left != right
    ]
    for source_alg, target_alg in mismatched_pairs:
        catalog[
            f"tests/test_mlkem_negative.py::test_cross_parameter_decapsulation_mismatch[{source_alg}-{target_alg}]"
        ] = {
            "category": "negative",
            "dimension": "security_behavior",
            "inputs": {
                "ciphertext_source_algorithm": source_alg,
                "decapsulation_target_algorithm": target_alg,
                "expected_behavior": "controlled exception or different shared secret",
            },
        }

    return catalog
