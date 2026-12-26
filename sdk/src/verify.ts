// Checks a sign-in on your server. Nothing here trusts the browser that sent it or Tvenn's own servers.
import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2';
import { keccak_256 } from '@noble/hashes/sha3';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keyBlob } from './key-blob.ts';
import { SIGN_IN_MINUTES, signInDigest, type Hex, type SignIn } from './protocol.ts';

export type { Hex, SignIn } from './protocol.ts';
export const QMS_TESTNET = { chainId: 19480, rpcUrl: 'https://rpc.testnet.qms.finance', factory: '0x0c565485446F0628E5Bb7c6c6dDbE8e8064E263C' as Hex };

export type VerifyOptions = {
  /** Your site, e.g. https://app.example. A sign-in made for any other site is refused. */
  origin: string;
  /** The one-time value your server gave this visitor. Delete it once used. */
  nonce: string;
  walletUrl?: string;
  chain?: typeof QMS_TESTNET;
  now?: Date;
};

const bytes = (h: string) => { if (!/^0x([0-9a-f]{2})*$/i.test(h)) throw new Error('bad hex'); return hexToBytes(h.slice(2)); };
const word = (n: bigint) => { if (n < 0n || n >= 1n << 256n) throw new Error('bad number'); return n.toString(16).padStart(64, '0'); };
const b64url = (b: Uint8Array) => { let s = ''; for (const x of b) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const need = (ok: boolean, why: string) => { if (!ok) throw new Error(`Tvenn sign-in refused: ${why}`); };

/** Tries a few times: a connection to a far-away network can drop. No answer is never a yes. */
async function ethCall(url: string, to: Hex, data: string): Promise<string> {
  for (let i = 0; i < 4; i++) {
    if (i) await new Promise((r) => setTimeout(r, 300 * i));
    try {
      const res = await fetch(url, {
        method: 'POST', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(8_000),
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to, data }, 'latest'] }),
      });
      const { result } = (await res.json()) as { result?: unknown };
      if (typeof result === 'string' && /^0x[0-9a-f]{64}$/i.test(result)) return result;
    } catch { /* try again */ }
  }
  throw new Error('Could not reach the QMS network to check the sign-in.');
}

/** Returns the wallet address, or throws saying what was wrong. */
export async function verifySignIn(s: SignIn, { origin, nonce, walletUrl = 'https://tvenn-wallet.vercel.app', chain = QMS_TESTNET, now = new Date() }: VerifyOptions): Promise<Hex> {
  need(typeof s === 'object' && s !== null && typeof s.signature === 'object' && s.signature !== null, 'not a sign-in');
  need(s.origin === origin, 'made for another site');
  need(typeof nonce === 'string' && nonce.length >= 16 && s.nonce === nonce, 'wrong nonce');
  need(s.chainId === chain.chainId, 'wrong network');
  const digest = signInDigest(s); // also checks the shape of every field
  const from = Date.parse(s.issuedAt), until = Date.parse(s.expiresAt), t = now.getTime();
  need(until - from <= SIGN_IN_MINUTES * 60_000 && from <= t + 120_000 && t < until, 'expired');

  // The passkey, on Tvenn's own site, with the person checked.
  const wallet = new URL(walletUrl), k = s.signature;
  const auth = bytes(k.authenticatorData), rpIdHash = sha256(utf8ToBytes(wallet.hostname));
  need(auth.length >= 37 && bytesToHex(auth.slice(0, 32)) === bytesToHex(rpIdHash), 'passkey from another site');
  need((auth[32] & 0x05) === 0x05, 'person was not checked');
  const client = JSON.parse(k.clientDataJSON);
  need(client.type === 'webauthn.get' && client.challenge === b64url(digest) && client.origin === wallet.origin && client.crossOrigin !== true, 'passkey signed something else');
  const qx = BigInt(k.qx), qy = BigInt(k.qy);
  const signature = hexToBytes(word(BigInt(k.r)) + word(BigInt(k.s))), point = hexToBytes(`04${word(qx)}${word(qy)}`);
  need(p256.verify(signature, concatBytes(auth, sha256(utf8ToBytes(k.clientDataJSON))), point), 'bad passkey signature');

  // The quantum-era key.
  const publicKey = bytes(k.mldsaPublicKey);
  need(ml_dsa44.verify(bytes(k.mldsa), digest, publicKey), 'bad ML-DSA signature');

  // Those two keys, and no others, give this address.
  const blob = keyBlob(publicKey), blobHash = keccak_256(blob), factory = bytes(chain.factory);
  const init = concatBytes(Uint8Array.of(0x62, blob.length >> 16, (blob.length >> 8) & 255, blob.length & 255), hexToBytes('80600d6000396000f3'), blob);
  const blobAddr = keccak_256(concatBytes(Uint8Array.of(0xff), factory, blobHash, keccak_256(init))).slice(12);
  const selector = bytesToHex(keccak_256(utf8ToBytes('getAddress(uint256,uint256,bytes32,address,bytes32,bytes32)')).slice(0, 4));
  const data = `0x${selector}${word(qx)}${word(qy)}${bytesToHex(rpIdHash)}${bytesToHex(blobAddr).padStart(64, '0')}${bytesToHex(blobHash)}${word(0n)}`;
  const result = await ethCall(chain.rpcUrl, chain.factory, data);
  need(`0x${result.slice(26)}`.toLowerCase() === s.address.toLowerCase(), 'keys belong to another wallet');
  return s.address;
}
