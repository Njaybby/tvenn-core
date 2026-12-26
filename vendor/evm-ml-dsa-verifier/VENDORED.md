# Vendored: fireblocks-labs/evm-ml-dsa-verifier

- Upstream: https://github.com/fireblocks-labs/evm-ml-dsa-verifier
- Pinned commit: `cca262b537a5ac2ee55efb427e5c61de0308e566` (2026-09-02, "Initial commit")
- Licence: MIT (Fireblocks Ltd.), see `LICENSE`. Files are unmodified copies.
- Included: `src/*.sol`, `helpers/f1600_170.hex` (Keccak-f[1600] helper runtime),
  `prepare/*.py` (public-key blob builder). Upstream tests, docs and pythonref are not vendored.
- UNAUDITED research code (upstream README). Read upstream `docs/SAFETY.md` section 3: a pk blob
  must be validated at registration; the verifier cannot tell a blob from a genuine key.
- Needs `via_ir = true` (set in the root foundry.toml).
