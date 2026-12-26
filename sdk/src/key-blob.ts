// The on-chain form of an ML-DSA-44 public key: a port of vendor/evm-ml-dsa-verifier/prepare/prepare.py.
// Built in the browser so nobody has to trust a server to prepare their key. The server still runs the
// Python original, and publishKey() compares the two, so a mistake in either stops the sign-up.
import { shake128, shake256 } from '@noble/hashes/sha3';
import { concatBytes } from '@noble/hashes/utils';

const Q = 8380417, N = 256, D = 13;
export const BLOB_LENGTH = 20545;

const ZETAS = (() => {
  const powers = [1]; // products stay under 2^46, so plain numbers are exact
  for (let i = 1; i < N; i++) powers.push((powers[i - 1] * 1753) % Q);
  return powers.map((_, i) => powers[parseInt(i.toString(2).padStart(8, '0').split('').reverse().join(''), 2)]);
})();

/** FIPS 204 Algorithm 41. */
function ntt(w: number[]) {
  let m = 0;
  for (let len = 128; len >= 1; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const z = ZETAS[++m];
      for (let j = start; j < start + len; j++) {
        const t = (z * w[j + len]) % Q;
        w[j + len] = (w[j] - t + Q) % Q;
        w[j] = (w[j] + t) % Q;
      }
    }
  }
  return w;
}

/** FIPS 204 Algorithm 30: numbers below Q drawn from the seed. */
function sample(seed: Uint8Array) {
  const xof = shake128.create({ dkLen: 32 }).update(seed), out: number[] = [];
  while (out.length < N) {
    const buf = xof.xof(168);
    for (let i = 0; i < 168 && out.length < N; i += 3) {
      const v = buf[i] | (buf[i + 1] << 8) | ((buf[i + 2] & 0x7f) << 16);
      if (v < Q) out.push(v);
    }
  }
  return out;
}

/** Eight 32-bit numbers to a word, the first in the lowest bits, each word big-endian. */
function pack(coeffs: number[]) {
  const out = new Uint8Array(N * 4), view = new DataView(out.buffer);
  coeffs.forEach((c, i) => view.setUint32((i - (i % 8) + 7 - (i % 8)) * 4, c));
  return out;
}

export function keyBlob(pk: Uint8Array): Uint8Array {
  if (pk.length !== 1312) throw new Error('bad ML-DSA-44 public key length');
  const rho = pk.slice(0, 32), parts = [new Uint8Array(1), shake256(pk, { dkLen: 64 })];
  for (let row = 0; row < 4; row++) {
    const at = 32 + row * 320;
    parts.push(pack(ntt(Array.from({ length: N }, (_, i) => {
      const bit = i * 10, b = at + (bit >> 3);
      return ((((pk[b] | (pk[b + 1] << 8)) >> (bit & 7)) & 0x3ff) << D) % Q;
    }))));
  }
  for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) parts.push(pack(sample(concatBytes(rho, Uint8Array.of(j, i)))));
  return concatBytes(...parts);
}
