# SPDX-License-Identifier: Apache-2.0
"""Independent RFC 9180 HPKE (base mode) for DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305,
written from the RFC, so that the checks run without the `pyhpke` package. It exposes only the
slice of the pyhpke API that the AEP reference implementation calls.
"""
import hashlib
import hmac
from enum import IntEnum

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


class PyHPKEError(Exception):
    """What pyhpke raises when a message cannot be opened or a key cannot be used (its OpenError and the rest)."""


class KEMId(IntEnum):
    DHKEM_X25519_HKDF_SHA256 = 0x0020


class KDFId(IntEnum):
    HKDF_SHA256 = 0x0001


class AEADId(IntEnum):
    CHACHA20_POLY1305 = 0x0003


def _raw_pub(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class KEMKey:
    def __init__(self, key):
        self.key = key

    @classmethod
    def from_pyca_cryptography_key(cls, key):
        return cls(key)


def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()


def _expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def _labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _extract(salt, b"HPKE-v1" + suite_id + label + ikm)


def _labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return _expand(prk, length.to_bytes(2, "big") + b"HPKE-v1" + suite_id + label + info, length)


class _Context:
    def __init__(self, key: bytes, base_nonce: bytes):
        self._aead = ChaCha20Poly1305(key)
        self._base_nonce = base_nonce
        self._seq = 0

    def _nonce(self) -> bytes:
        n = (int.from_bytes(self._base_nonce, "big") ^ self._seq).to_bytes(12, "big")
        self._seq += 1
        return n

    def seal(self, pt: bytes, aad: bytes = b"") -> bytes:
        return self._aead.encrypt(self._nonce(), pt, aad)

    def open(self, ct: bytes, aad: bytes = b"") -> bytes:
        try:
            return self._aead.decrypt(self._nonce(), ct, aad)
        except InvalidTag as e:
            raise PyHPKEError("failed to open") from e


class CipherSuite:
    def __init__(self, kem, kdf, aead):
        if (kem, kdf, aead) != (KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.CHACHA20_POLY1305):
            raise ValueError("HPKE shim: only X25519 / HKDF-SHA256 / ChaCha20-Poly1305")
        self._kem_suite = b"KEM" + int(kem).to_bytes(2, "big")
        self._suite = b"HPKE" + int(kem).to_bytes(2, "big") + int(kdf).to_bytes(2, "big") + int(aead).to_bytes(2, "big")

    @classmethod
    def new(cls, kem, kdf, aead):
        return cls(kem, kdf, aead)

    def _shared_secret(self, dh: bytes, enc: bytes, pk_r: bytes) -> bytes:
        prk = _labeled_extract(self._kem_suite, b"", b"eae_prk", dh)
        return _labeled_expand(self._kem_suite, prk, b"shared_secret", enc + pk_r, 32)

    def _schedule(self, shared_secret: bytes, info: bytes) -> _Context:
        psk_id_hash = _labeled_extract(self._suite, b"", b"psk_id_hash", b"")
        info_hash = _labeled_extract(self._suite, b"", b"info_hash", info)
        ctx = b"\x00" + psk_id_hash + info_hash                      # mode_base
        secret = _labeled_extract(self._suite, shared_secret, b"secret", b"")
        key = _labeled_expand(self._suite, secret, b"key", ctx, 32)
        base_nonce = _labeled_expand(self._suite, secret, b"base_nonce", ctx, 12)
        return _Context(key, base_nonce)

    def create_sender_context(self, pkr: KEMKey, info: bytes = b"", eks=None):
        sk_e = eks.private_key.key if eks is not None else x25519.X25519PrivateKey.generate()
        enc = _raw_pub(sk_e.public_key())
        pk_r = _raw_pub(pkr.key)
        return enc, self._schedule(self._shared_secret(sk_e.exchange(pkr.key), enc, pk_r), info)

    def create_recipient_context(self, enc: bytes, skr: KEMKey, info: bytes = b""):
        try:
            pk_e = x25519.X25519PublicKey.from_public_bytes(enc)
            dh = skr.key.exchange(pk_e)
        except ValueError as e:   # an enc of the wrong length, or a low-order point
            raise PyHPKEError("invalid enc") from e
        pk_r = _raw_pub(skr.key.public_key())
        return self._schedule(self._shared_secret(dh, enc, pk_r), info)
