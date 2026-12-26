#!/usr/bin/env python3
"""Dev-only helper for test/EntryPoint.t.sol: deterministic ML-DSA-44 signature over a digest.

usage: DILITHIUM_PYREF=<dir containing dilithium_py> python3 -I script/mldsa_sign.py SEED_HEX DIGEST_HEX OUT_FILE

DILITHIUM_PYREF is `pythonref/` of fireblocks-labs/evm-ml-dsa-verifier at the pinned commit (needs
pycryptodome and polyntt installed). Writes 0x-prefixed hex of the 2420-byte signature (empty
context, FIPS 204 pure) to OUT_FILE. Only needed to add digests that are not cached under
test/fixtures/ep_sigs/. Run via: forge test --ffi --threads 1 --match-path test/EntryPoint.t.sol
"""
import os
import sys

sys.path.insert(0, os.environ["DILITHIUM_PYREF"])
from dilithium_py.dilithium.default_parameters import Dilithium2 as D  # noqa: E402
from dilithium_py.shake.shake_wrapper import shake128, shake256  # noqa: E402

seed = bytes.fromhex(sys.argv[1].removeprefix("0x"))
msg = bytes.fromhex(sys.argv[2].removeprefix("0x"))
pk, sk = D.key_derive(seed, _xof=shake256, _xof2=shake128)
sig = D.sign(sk, msg, deterministic=True, _xof=shake256, _xof2=shake128)
assert len(sig) == 2420 and D.verify(pk, msg, sig, _xof=shake256)
if sys.argv[3] == "-":
    print("0x" + sig.hex())
else:
    open(sys.argv[3], "w").write("0x" + sig.hex())
