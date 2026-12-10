# SPDX-License-Identifier: Apache-2.0
"""Independent base58btc codec, written from its definition, so that the checks run without the `base58` package."""
_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_INDEX = {c: i for i, c in enumerate(_ALPHABET)}


def b58encode(data: bytes) -> bytes:
    n = int.from_bytes(data, "big")
    out = bytearray()
    while n:
        n, r = divmod(n, 58)
        out.append(_ALPHABET[r])
    pad = len(data) - len(data.lstrip(b"\x00"))
    return bytes([_ALPHABET[0]]) * pad + bytes(reversed(out))


def b58decode(s) -> bytes:
    if isinstance(s, str):
        s = s.encode("ascii")
    n = 0
    for c in s:
        if c not in _INDEX:
            raise ValueError("invalid base58 character")
        n = n * 58 + _INDEX[c]
    pad = len(s) - len(s.lstrip(bytes([_ALPHABET[0]])))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * pad + body
