# SPDX-License-Identifier: Apache-2.0
"""Run the reference package under the review's own JCS, base58 and HPKE instead of the `jcs`, `base58` and
`pyhpke` packages: a second implementation of those three pieces, written from RFC 8785, the base58btc alphabet and
RFC 9180.

Run from the package root:
  python review/run_independent.py selftest                 the HPKE here against the `cryptography` library's own
  python review/run_independent.py vectors                  ref/tools/check_vectors.py over vectors/
  python review/run_independent.py tests                    the whole test suite
  python review/run_independent.py shape                    ref/tools/check_shape.py: what the schema refuses, the
                                                            reference refuses (needs `jsonschema`)
  python review/run_independent.py gen <out dir>            regenerate the vectors (compare the files byte for byte)
  python review/run_independent.py probe <script.py>        run one of the probes

`independent/` goes first on sys.path so that its three modules shadow the installed ones; `ref/` is appended.
Only `cryptography` is needed (Ed25519, X25519, ChaCha20-Poly1305), plus `jsonschema` for the one schema test.
"""
import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
REF = os.path.join(ROOT, "ref")
sys.path.insert(0, os.path.join(HERE, "independent"))
sys.path.append(REF)

mode = sys.argv[1] if len(sys.argv) > 1 else ""
if mode == "selftest":
    import pyhpke
    from cryptography.hazmat.primitives.asymmetric import x25519
    try:
        from cryptography.hazmat.primitives import hpke as lib
    except ImportError:
        sys.exit("this version of `cryptography` has no HPKE to compare with; the vectors are the other check")
    suite = pyhpke.CipherSuite.new(pyhpke.KEMId.DHKEM_X25519_HKDF_SHA256, pyhpke.KDFId.HKDF_SHA256,
                                   pyhpke.AEADId.CHACHA20_POLY1305)
    lib_suite = lib.Suite(lib.KEM.X25519, lib.KDF.HKDF_SHA256, lib.AEAD.CHACHA20_POLY1305)
    sk = x25519.X25519PrivateKey.generate()
    info, pt = b"aep-review-info", b"content key of 32 bytes.........."
    enc, ctx = suite.create_sender_context(pyhpke.KEMKey(sk.public_key()), info=info)
    ct = ctx.seal(pt, aad=b"")
    print("independent seal -> library open:", lib_suite.decrypt(enc + ct, sk, info=info) == pt)
    blob = lib_suite.encrypt(pt, sk.public_key(), info=info)
    opened = suite.create_recipient_context(blob[:32], pyhpke.KEMKey(sk), info=info).open(blob[32:], aad=b"")
    print("library seal -> independent open:", opened == pt)
elif mode == "vectors":
    sys.argv = ["check_vectors.py", os.path.join(ROOT, "vectors")]
    runpy.run_path(os.path.join(REF, "tools", "check_vectors.py"), run_name="__main__")
elif mode == "shape":
    sys.argv = ["check_shape.py", os.path.join(ROOT, "schemas", "aep-v1.schema.json"), os.path.join(ROOT, "vectors")]
    runpy.run_path(os.path.join(REF, "tools", "check_shape.py"), run_name="__main__")
elif mode == "gen" and len(sys.argv) > 2:
    sys.argv = ["gen_vectors.py", sys.argv[2]]
    runpy.run_path(os.path.join(REF, "tools", "gen_vectors.py"), run_name="__main__")
elif mode == "tests":
    import unittest
    sys.argv = ["unittest"] + (sys.argv[2:] or ["tests.test_aep"])
    unittest.main(module=None)
elif mode == "probe" and len(sys.argv) > 2:
    script = sys.argv[2]
    sys.argv = [script]
    runpy.run_path(script, run_name="__main__")
else:
    sys.exit(__doc__)
