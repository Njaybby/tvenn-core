// What an app and the Tvenn window say to each other, and the exact text a sign-in signs.
// Tvenn's website uses this same file.
import { sha256 } from '@noble/hashes/sha2';
import { utf8ToBytes } from '@noble/hashes/utils';

export type Hex = `0x${string}`;

/** App to Tvenn. The asking site is never in here: Tvenn takes it from the browser. */
export type Request =
  | { tvenn: 1; id: string; method: 'signIn'; nonce: string; statement?: string }
  | { tvenn: 1; id: string; method: 'send'; from: Hex; to: Hex; value: string; data: Hex };

/** Tvenn to app. */
export type Reply =
  | { tvenn: 1; type: 'ready' }
  | { tvenn: 1; type: 'sending'; id: string }
  | { tvenn: 1; type: 'result'; id: string; result: SignIn | { hash: Hex } }
  | { tvenn: 1; type: 'error'; id: string; code: ErrorCode; message: string };
export type ErrorCode = 'cancelled' | 'bad_request' | 'wrong_account' | 'failed';

export type SignInFields = {
  origin: string; address: Hex; chainId: number; nonce: string; statement?: string; issuedAt: string; expiresAt: string;
};
/** Everything a server needs to check a sign-in. Safe to send over the network: it holds no secrets. */
export type SignIn = SignInFields & {
  signature: { qx: string; qy: string; authenticatorData: Hex; clientDataJSON: string; r: string; s: string; mldsaPublicKey: Hex; mldsa: Hex };
};

export const SIGN_IN_MINUTES = 10;

/** Real websites, plus this computer for development. */
export function goodOrigin(origin: string): boolean {
  try {
    const u = new URL(origin);
    return u.origin === origin && (u.protocol === 'https:' || (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1')));
  } catch { return false; }
}

/** Why a request can't be shown to anyone, or null when it is fine. */
export function problemWith(input: unknown): string | null {
  const r = input as Record<string, unknown> | null, is = (shape: RegExp, v: unknown) => typeof v === 'string' && shape.test(v);
  if (!r || r.tvenn !== 1 || typeof r.id !== 'string' || r.id.length > 100) return 'not a Tvenn request';
  if (r.method === 'signIn') {
    if (!is(/^[A-Za-z0-9]{16,128}$/, r.nonce)) return 'nonce must be 16 to 128 letters and digits';
    // One line of printable text, so it cannot fake other lines of the message.
    if (r.statement !== undefined && !is(/^[^\p{C}\p{Zl}\p{Zp}]{1,200}$/u, r.statement)) return 'statement must be one line of up to 200 characters';
    return null;
  }
  if (r.method === 'send') {
    const address = /^0x[0-9a-fA-F]{40}$/;
    if (!is(address, r.from) || !is(address, r.to)) return 'from and to must be addresses';
    if (!is(/^\d{1,30}$/, r.value)) return 'value must be a whole number of wei';
    if (!is(/^0x([0-9a-fA-F]{2}){0,8192}$/, r.data)) return 'data must be hex, up to 8 KB';
    if (r.data === '0x' && BigInt(r.value as string) === 0n) return 'nothing to send';
    return null;
  }
  return 'unknown method';
}

/** The text being signed, in the layout of ERC-4361 (Sign-In with Ethereum). */
export function signInMessage(f: SignInFields): string {
  const why = problemWith({ tvenn: 1, id: '', method: 'signIn', nonce: f.nonce, statement: f.statement });
  if (why) throw new Error(why);
  if (!goodOrigin(f.origin)) throw new Error('bad origin');
  if (!/^0x[0-9a-fA-F]{40}$/.test(f.address) || !Number.isSafeInteger(f.chainId)) throw new Error('bad account');
  for (const t of [f.issuedAt, f.expiresAt]) if (typeof t !== 'string' || Number.isNaN(Date.parse(t)) || new Date(t).toISOString() !== t) throw new Error('bad time');
  return [
    `${new URL(f.origin).host} wants you to sign in with your Tvenn account:`, f.address.toLowerCase(), '',
    ...(f.statement ? [f.statement, ''] : []),
    `URI: ${f.origin}`, 'Version: 1', `Chain ID: ${f.chainId}`, `Nonce: ${f.nonce}`, `Issued At: ${f.issuedAt}`, `Expiration Time: ${f.expiresAt}`,
  ].join('\n');
}

/** What both keys sign. The prefix and SHA-256 keep it from ever doubling as a transaction, which is a Keccak hash. */
export const signInDigest = (f: SignInFields): Uint8Array => sha256(utf8ToBytes(`Tvenn sign-in v1\n${signInMessage(f)}`));
