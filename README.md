![Tvenn](docs/tvenn.jpg)

# Tvenn

[![tests](https://github.com/Njaybby/tvenn-core/actions/workflows/test.yml/badge.svg)](https://github.com/Njaybby/tvenn-core/actions/workflows/test.yml)

Tvenn is a smart wallet on QMS where every transaction has to be signed by two keys, a passkey (P-256) and a post-quantum key (ML-DSA-44). You open it with Face ID or a fingerprint, there's no seed phrase, and the gas is sponsored.

It runs on QMS Testnet 2 at https://tvenn-wallet.vercel.app. None of this has been audited, so please don't put real money behind it.

Tvenn used to be called FaceCard. We renamed it on 22 December 2026, after the contracts were already deployed, so `FaceCardAccount` and `FaceCardFactory` are the Tvenn wallet and its factory.

This repo has the wallet contracts, the Canary contracts and the SDK for signing in with Tvenn from another app. The website, the backend and the bridge live in a separate private repo.

## How it works

Most wallets are controlled by a single elliptic curve key, and a big enough quantum computer could work that key out from its public half. Tvenn's account contract checks a second signature from a different family over the same hash, and returns a failure if either one is wrong. Breaking P-256 alone isn't enough to move funds, and neither is breaking ML-DSA alone.

The wallet is an ERC-4337 account on EntryPoint v0.7. When you send something, the app makes both signatures after one Face ID prompt, a paymaster agrees to cover the gas, and a bundler submits the operation. The EntryPoint then calls `validateUserOp` on your account, which checks the passkey through the P-256 precompile and the ML-DSA signature through a verifier contract from Fireblocks.

## Layout

- `src/FaceCardAccount.sol` is the wallet itself.
- `src/FaceCardFactory.sol` creates accounts with CREATE2 and publishes ML-DSA keys.
- `src/HybridSignature.sol` encodes and decodes the two signatures.
- `src/WebAuthn.sol`, `src/P256.sol` and `src/MlDsa.sol` do the signature checks.
- `src/canary/` holds the Canary alarm and its log.
- `sdk/` is the sign-in button and the server-side check, with [its own README](sdk/README.md).
- `vendor/` is a pinned copy of the [Fireblocks ML-DSA verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier).

## Canary

![Canary](docs/canary.jpg)

https://tvenn-canary.vercel.app is a small app built on the SDK. It watches a secp256k1 address that nobody has the key for, because the public key was made by hashing a sentence. If a valid signature for it ever turns up, someone has broken the kind of key most wallets use, and the contract records that on chain. You can try random keys against it, or sign in with Tvenn and guess the year it goes off.

## Deployed contracts

QMS Testnet 2, chain id 19480. The FaceCard names are from before the rename to Tvenn.

| Contract | Address |
|---|---|
| FaceCardFactory | [0x0c565485446F0628E5Bb7c6c6dDbE8e8064E263C](https://testnet.qmsscan.io/address/0x0c565485446F0628E5Bb7c6c6dDbE8e8064E263C) |
| FaceCardAccount (test account, its keys are public) | [0x705219429e71Fc94e365a09Ce52d9b4daf6d75e2](https://testnet.qmsscan.io/address/0x705219429e71Fc94e365a09Ce52d9b4daf6d75e2) |
| MLDSA44Verifier | [0xDc1CcdcEbAff06356563a85489F329dda01bE18c](https://testnet.qmsscan.io/address/0xDc1CcdcEbAff06356563a85489F329dda01bE18c) |
| VerifyingPaymaster | [0x864C10F5151b6c1C2844A844c6de3E3282f7b82C](https://testnet.qmsscan.io/address/0x864C10F5151b6c1C2844A844c6de3E3282f7b82C) |
| Canary | [0xdfC7e3F2b70510F634F8E7b9eD5f3a365B53B496](https://testnet.qmsscan.io/address/0xdfC7e3F2b70510F634F8E7b9eD5f3a365B53B496) |
| CanaryLog | [0x90abe8fe8dd44f2902f008dff7e4f7ad8a74a474](https://testnet.qmsscan.io/address/0x90abe8fe8dd44f2902f008dff7e4f7ad8a74a474) |

`script/check_live.py` fetches the deployed bytecode and compares it with your local build. It covers everything in the table except the paymaster, which is the stock eth-infinitism v0.7.0 sample.

## Building and testing

You need [Foundry](https://getfoundry.sh), and Node 22 for the SDK.

```
git clone --recursive https://github.com/Njaybby/tvenn-core
cd tvenn-core
forge test
python3 script/check_live.py

cd sdk
npm install
npm test
```

The ML-DSA tests run against NIST's ACVP vectors, and `test/EntryPoint.t.sol` goes through the real EntryPoint v0.7 bytecode.

## Gas

Publishing an ML-DSA key costs about 4.5M gas and happens once per wallet. The first transaction also creates the account and comes to about 2.5M. After that a send is around 1.3M, nearly all of it the ML-DSA check, since QMS doesn't have a precompile for it yet.

## ML-DSA key blob

The verifier wants the public key in an expanded 20,545 byte form, stored as contract code. Expanding it on chain isn't practical, so the browser does it (`sdk/src/key-blob.ts`) and the account address commits to the hash of the result. If somebody swaps the blob, the address changes.

The contracts can't tell whether a blob was built correctly from a real key. You can rebuild it from the public key with `vendor/evm-ml-dsa-verifier/prepare/prepare.py` and compare the hashes.

## Known issues

- The ML-DSA key is derived from the passkey on your device, so someone who can use your unlocked passkey can make both signatures.
- There's no recovery. If you lose the passkey, the wallet is gone.
- We run the only bundler and paymaster. When they're down, the app can't send.
- The Fireblocks verifier is unaudited research code as well.

Security reports can go through [GitHub's private form](https://github.com/Njaybby/tvenn-core/security/advisories/new).

## License

MIT. The Fireblocks code in `vendor/` has its own MIT license. The two compiled contracts in `test/fixtures/` (EntryPoint and VerifyingPaymaster) come from [eth-infinitism/account-abstraction](https://github.com/eth-infinitism/account-abstraction) v0.7.0 and are GPL-3.0.
