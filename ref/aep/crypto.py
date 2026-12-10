# SPDX-License-Identifier: Apache-2.0
"""Cryptography (AEP §11): Ed25519 with domain tags, HPKE base mode, the body AEAD.

MTI suite: Ed25519 (RFC 8032), JCS (RFC 8785), SHA-256,
HPKE (RFC 9180) DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + ChaCha20-Poly1305,
suite id "hpke-x25519-sha256-chacha20".
"""
from __future__ import annotations

import hashlib
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from pyhpke import AEADId, CipherSuite, KDFId, KEMId, KEMKey

from .canon import b64u, unb64u

# ---- domain tags (§11.3) --------------------------------------------------------
TAG_ENVELOPE = b"aep/1/envelope"
TAG_RECORD = b"aep/1/record"
TAG_REQUEST = b"aep/1/request"
TAG_OPEN = b"aep/1/open"

SIG_ALG = "ed25519"
ENC_ALG = "hpke-x25519-sha256-chacha20"

_SUITE = CipherSuite.new(KEMId.DHKEM_X25519_HKDF_SHA256, KDFId.HKDF_SHA256, AEADId.CHACHA20_POLY1305)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ---- signing keys ----------------------------------------------------------------

# The Ed25519 points whose order divides 8, by the 32 bytes of their encoding with the sign bit cleared, canonical
# (y below p) and not (y = p, p + 1). Anyone can make a signature that verifies under such a key, so none is a key: an
# Actor ID or a Card key entry that carries one is malformed (§11.2).
_SMALL_ORDER = frozenset(bytes.fromhex(h) for h in (
    "00" * 32, "01" + "00" * 31, "ec" + "ff" * 30 + "7f", "ed" + "ff" * 30 + "7f", "ee" + "ff" * 30 + "7f",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))


def small_order(pub: bytes) -> bool:
    """Whether 32 bytes encode an Ed25519 point of small order (§11.2)."""
    return len(pub) == 32 and pub[:31] + bytes([pub[31] & 0x7F]) in _SMALL_ORDER


class SigningKey:
    """An Ed25519 key pair. The private key never leaves this object (§11.1)."""

    def __init__(self, priv: ed25519.Ed25519PrivateKey):
        self._priv = priv
        self.pub: bytes = priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    @classmethod
    def generate(cls) -> "SigningKey":
        return cls(ed25519.Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "SigningKey":
        return cls(ed25519.Ed25519PrivateKey.from_private_bytes(seed))

    def sign(self, tag: bytes, *parts: bytes) -> bytes:
        """Sign tag ‖ 0x00 ‖ parts[0] ‖ 0x00 ‖ parts[1] … (§11.3)."""
        return self._priv.sign(b"\x00".join((tag,) + parts))


def verify_sig(pub: bytes, sig: bytes, tag: bytes, *parts: bytes) -> bool:
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(sig, b"\x00".join((tag,) + parts))
        return True
    except (InvalidSignature, ValueError):
        return False


# ---- encryption keys ------------------------------------------------------------------

class EncKey:
    """An X25519 key pair for HPKE."""

    def __init__(self, priv: x25519.X25519PrivateKey):
        self._priv = priv
        self.pub: bytes = priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    @classmethod
    def generate(cls) -> "EncKey":
        return cls(x25519.X25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "EncKey":
        return cls(x25519.X25519PrivateKey.from_private_bytes(seed))

    def _kem(self):
        return KEMKey.from_pyca_cryptography_key(self._priv)


def hpke_seal(recipient_pub: bytes, info: bytes, plaintext: bytes, eph_seed: bytes | None = None) -> tuple[bytes, bytes]:
    """HPKE base mode, single shot, empty aad. Returns (enc, ct). eph_seed only for test vectors."""
    pk = KEMKey.from_pyca_cryptography_key(x25519.X25519PublicKey.from_public_bytes(recipient_pub))
    eks = None
    if eph_seed is not None:
        from pyhpke.kem_key import KEMKeyPair
        epriv = x25519.X25519PrivateKey.from_private_bytes(eph_seed)
        eks = KEMKeyPair(KEMKey.from_pyca_cryptography_key(epriv),
                         KEMKey.from_pyca_cryptography_key(epriv.public_key()))
    enc, ctx = _SUITE.create_sender_context(pk, info=info, eks=eks)
    return enc, ctx.seal(plaintext, aad=b"")


def hpke_open(key: EncKey, enc: bytes, info: bytes, ct: bytes) -> bytes:
    ctx = _SUITE.create_recipient_context(enc, key._kem(), info=info)
    return ctx.open(ct, aad=b"")


# ---- body AEAD (§11.4) -----------------------------------------------------------------

def aead_seal(content_key: bytes, aad: bytes, plaintext: bytes, nonce: bytes | None = None) -> str:
    """base64url(nonce ‖ ChaCha20-Poly1305(K, nonce, pt, aad))."""
    nonce = nonce or os.urandom(12)
    ct = ChaCha20Poly1305(content_key).encrypt(nonce, plaintext, aad)
    return b64u(nonce + ct)


def aead_open(content_key: bytes, aad: bytes, body: str) -> bytes:
    raw = unb64u(body)
    nonce, ct = raw[:12], raw[12:]
    return ChaCha20Poly1305(content_key).decrypt(nonce, ct, aad)
