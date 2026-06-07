"""Minimal local liboqs-python compatible wrapper for ML-KEM tests."""

from __future__ import annotations

import ctypes as ct
import ctypes.util
import os
import platform
from pathlib import Path
from typing import Any, ClassVar, Optional, Sequence, TypeVar, Union

if platform.system() == "Windows":
    for dll_dir in (
        Path(__file__).resolve().parents[1] / "mlkem_test_suite" / "build" / "liboqs" / "bin" / "Release",
        Path(__file__).resolve().parents[1] / "mlkem_test_suite" / "build" / "liboqs" / "bin",
    ):
        if dll_dir.exists():
            os.add_dll_directory(str(dll_dir))

OQS_SUCCESS = 0
TKeyEncapsulation = TypeVar("TKeyEncapsulation", bound="KeyEncapsulation")


def _candidate_library_paths() -> list[Path]:
    project_root = Path(__file__).resolve().parents[1]
    roots = (
        project_root / "vendor" / "liboqs",
        project_root / "mlkem_test_suite" / "build" / "liboqs",
        project_root / "build" / "liboqs",
        project_root / "liboqs-build",
    )
    names = ("oqs.dll", "liboqs.dll", "liboqs.so", "liboqs.dylib")
    candidates: list[Path] = []
    for root in roots:
        if not root.exists():
            continue
        for name in names:
            candidates.extend(root.rglob(name))
    found = ctypes.util.find_library("oqs")
    if found:
        candidates.insert(0, Path(found))
    return candidates


def _load_liboqs() -> ct.CDLL:
    loader = ct.WinDLL if platform.system() == "Windows" else ct.CDLL
    for candidate in _candidate_library_paths():
        try:
            return loader(str(candidate))
        except OSError:
            continue
    raise RuntimeError("Could not load local liboqs shared library")


class _NativeKEM(ct.Structure):
    _fields_: ClassVar[Sequence[tuple[str, Any]]] = [
        ("method_name", ct.c_char_p),
        ("alg_version", ct.c_char_p),
        ("claimed_nist_level", ct.c_ubyte),
        ("ind_cca", ct.c_bool),
        ("length_public_key", ct.c_size_t),
        ("length_secret_key", ct.c_size_t),
        ("length_ciphertext", ct.c_size_t),
        ("length_shared_secret", ct.c_size_t),
        ("length_keypair_seed", ct.c_size_t),
        ("length_encaps_seed", ct.c_size_t),
        ("keypair_derand_cb", ct.c_void_p),
        ("keypair_cb", ct.c_void_p),
        ("encaps_derand_cb", ct.c_void_p),
        ("encaps_cb", ct.c_void_p),
        ("decaps_cb", ct.c_void_p),
    ]


_liboqs = _load_liboqs()
_liboqs.OQS_init()
_liboqs.OQS_version.restype = ct.c_char_p
_liboqs.OQS_KEM_new.argtypes = [ct.c_char_p]
_liboqs.OQS_KEM_new.restype = ct.POINTER(_NativeKEM)
_liboqs.OQS_KEM_free.argtypes = [ct.POINTER(_NativeKEM)]
_liboqs.OQS_KEM_keypair.argtypes = [ct.POINTER(_NativeKEM), ct.c_void_p, ct.c_void_p]
_liboqs.OQS_KEM_keypair.restype = ct.c_int
_liboqs.OQS_KEM_encaps.argtypes = [ct.POINTER(_NativeKEM), ct.c_void_p, ct.c_void_p, ct.c_void_p]
_liboqs.OQS_KEM_encaps.restype = ct.c_int
_liboqs.OQS_KEM_decaps.argtypes = [ct.POINTER(_NativeKEM), ct.c_void_p, ct.c_void_p, ct.c_void_p]
_liboqs.OQS_KEM_decaps.restype = ct.c_int
_liboqs.OQS_KEM_alg_count.restype = ct.c_size_t
_liboqs.OQS_KEM_alg_identifier.argtypes = [ct.c_size_t]
_liboqs.OQS_KEM_alg_identifier.restype = ct.c_char_p
_liboqs.OQS_KEM_alg_is_enabled.argtypes = [ct.c_char_p]
_liboqs.OQS_KEM_alg_is_enabled.restype = ct.c_int

if hasattr(_liboqs, "OQS_MEM_cleanse"):
    _liboqs.OQS_MEM_cleanse.argtypes = [ct.c_void_p, ct.c_size_t]


def oqs_version() -> str:
    """Return the loaded liboqs version string."""
    return ct.c_char_p(_liboqs.OQS_version()).value.decode("utf-8")


def get_enabled_kem_mechanisms() -> tuple[str, ...]:
    """Return enabled KEM algorithms from the local liboqs build."""
    names: list[str] = []
    count = int(_liboqs.OQS_KEM_alg_count())
    for index in range(count):
        raw = _liboqs.OQS_KEM_alg_identifier(index)
        if not raw:
            continue
        name = raw.decode("utf-8")
        if _liboqs.OQS_KEM_alg_is_enabled(name.encode("utf-8")) == 1:
            names.append(name)
    return tuple(names)


class MechanismNotSupportedError(Exception):
    """Raised when the algorithm is unavailable in the local liboqs build."""


class KeyEncapsulation:
    """Minimal KEM wrapper compatible with the subset used by this project."""

    def __init__(self, alg_name: str, secret_key: Union[bytes, None] = None) -> None:
        if alg_name not in get_enabled_kem_mechanisms():
            raise MechanismNotSupportedError(f"{alg_name} is not enabled in local liboqs")
        self.alg_name = alg_name
        self._kem = _liboqs.OQS_KEM_new(alg_name.encode("utf-8"))
        if not self._kem:
            raise RuntimeError(f"Could not initialize KEM for {alg_name}")

        kem = self._kem.contents
        self.length_public_key = int(kem.length_public_key)
        self.length_secret_key = int(kem.length_secret_key)
        self.length_ciphertext = int(kem.length_ciphertext)
        self.length_shared_secret = int(kem.length_shared_secret)
        self.length_keypair_seed = int(kem.length_keypair_seed)
        self.details = {
            "name": kem.method_name.decode(),
            "version": kem.alg_version.decode(),
            "claimed_nist_level": int(kem.claimed_nist_level),
            "is_ind_cca": bool(kem.ind_cca),
            "length_public_key": self.length_public_key,
            "length_secret_key": self.length_secret_key,
            "length_ciphertext": self.length_ciphertext,
            "length_shared_secret": self.length_shared_secret,
            "length_keypair_seed": self.length_keypair_seed,
        }
        self.secret_key: Optional[ct.Array[ct.c_char]] = None
        if secret_key is not None:
            self.secret_key = self._as_fixed_buffer(secret_key, self.length_secret_key)

    def __enter__(self: TKeyEncapsulation) -> TKeyEncapsulation:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.free()

    @staticmethod
    def _validate_bytes_like(data: Any, name: str) -> bytes:
        if isinstance(data, bytes):
            return data
        if isinstance(data, bytearray):
            return bytes(data)
        raise TypeError(f"{name} must be bytes-like")

    def _as_fixed_buffer(self, data: Any, expected_length: int) -> ct.Array[ct.c_char]:
        raw = self._validate_bytes_like(data, "input")
        return ct.create_string_buffer(raw, expected_length)

    def generate_keypair(self) -> bytes:
        public_key = ct.create_string_buffer(self.length_public_key)
        self.secret_key = ct.create_string_buffer(self.length_secret_key)
        rv = _liboqs.OQS_KEM_keypair(self._kem, ct.byref(public_key), ct.byref(self.secret_key))
        if rv != OQS_SUCCESS:
            raise RuntimeError("Can not generate keypair")
        return bytes(public_key)

    def export_secret_key(self) -> bytes:
        if self.secret_key is None:
            raise RuntimeError("Secret key is not initialized")
        return bytes(self.secret_key)

    def encap_secret(self, public_key: Any) -> tuple[bytes, bytes]:
        c_public_key = self._as_fixed_buffer(public_key, self.length_public_key)
        ciphertext = ct.create_string_buffer(self.length_ciphertext)
        shared_secret = ct.create_string_buffer(self.length_shared_secret)
        rv = _liboqs.OQS_KEM_encaps(self._kem, ct.byref(ciphertext), ct.byref(shared_secret), c_public_key)
        if rv != OQS_SUCCESS:
            raise RuntimeError("Can not encapsulate secret")
        return bytes(ciphertext), bytes(shared_secret)

    def decap_secret(self, ciphertext: Any) -> bytes:
        if self.secret_key is None:
            raise RuntimeError("Secret key is not initialized")
        c_ciphertext = self._as_fixed_buffer(ciphertext, self.length_ciphertext)
        shared_secret = ct.create_string_buffer(self.length_shared_secret)
        rv = _liboqs.OQS_KEM_decaps(self._kem, ct.byref(shared_secret), c_ciphertext, self.secret_key)
        if rv != OQS_SUCCESS:
            raise RuntimeError("Can not decapsulate secret")
        return bytes(shared_secret)

    def free(self) -> None:
        if getattr(self, "_kem", None):
            if self.secret_key is not None and hasattr(_liboqs, "OQS_MEM_cleanse"):
                _liboqs.OQS_MEM_cleanse(ct.byref(self.secret_key), self.length_secret_key)
                self.secret_key = None
            _liboqs.OQS_KEM_free(self._kem)
            self._kem = None
