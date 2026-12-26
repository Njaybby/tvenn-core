// Sign-ins made with software keys, with the network's one answer faked.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { problemWith, goodOrigin, signInDigest, signInMessage, type Hex, type SignIn } from '../src/protocol.ts';
import { verifySignIn } from '../src/verify.ts';

const address = '0x67A7B11C7C9B9635030aF9450913957E26d5D3c4' as Hex, origin = 'https://app.example', nonce = 'a1b2c3d4e5f60718';
const now = new Date('2026-12-24T12:00:00.000Z'), wallet = 'https://tvenn-wallet.vercel.app';
let onChain: string = address;
globalThis.fetch = (async () => Response.json({ result: `0x${onChain.slice(2).toLowerCase().padStart(64, '0')}` })) as any;

const priv = p256.utils.randomSecretKey(), pub = p256.getPublicKey(priv, false), quantum = ml_dsa44.keygen(new Uint8Array(32).fill(7));
const hex = (b: Uint8Array) => `0x${bytesToHex(b)}` as Hex;
function make(over: { fields?: object; site?: string; flags?: number; type?: string; quantum?: typeof quantum } = {}): SignIn {
  const f = { origin, address, chainId: 19480, nonce, statement: 'Welcome.', issuedAt: now.toISOString(), expiresAt: new Date(+now + 600_000).toISOString(), ...over.fields };
  const digest = signInDigest(f), site = new URL(over.site ?? wallet), q = over.quantum ?? quantum;
  const auth = concatBytes(sha256(utf8ToBytes(site.hostname)), Uint8Array.of(over.flags ?? 5, 0, 0, 0, 0));
  const clientDataJSON = `{"type":"${over.type ?? 'webauthn.get'}","challenge":"${Buffer.from(digest).toString('base64url')}","origin":"${site.origin}","crossOrigin":false}`;
  const sig = p256.sign(concatBytes(auth, sha256(utf8ToBytes(clientDataJSON))), priv);
  return { ...f, signature: { qx: hex(pub.slice(1, 33)), qy: hex(pub.slice(33)), r: hex(sig.slice(0, 32)), s: hex(sig.slice(32)), authenticatorData: hex(auth), clientDataJSON, mldsaPublicKey: hex(q.publicKey), mldsa: hex(ml_dsa44.sign(digest, q.secretKey)) } };
}
const check = (s: SignIn, o: object = {}) => verifySignIn(s, { origin, nonce, now, ...o });
const swap = (h: string, at: number) => (h.slice(0, at) + (h[at] === '0' ? '1' : '0') + h.slice(at + 1)) as Hex;

test('a good sign-in gives the address', async () => {
  assert.equal(await check(make()), address);
  assert.equal(await check(JSON.parse(JSON.stringify(make()))), address);
});

test('a sign-in works for one site, one nonce, one network and ten minutes', async () => {
  await assert.rejects(check(make({ fields: { origin: 'https://evil.example' } })), /another site/);
  await assert.rejects(check({ ...make({ fields: { origin: 'https://evil.example' } }), origin }), /signed something else/);
  await assert.rejects(check(make(), { nonce: 'ffffffffffffffff' }), /wrong nonce/);
  await assert.rejects(check(make(), { nonce: undefined }), /wrong nonce/);
  await assert.rejects(check(make({ fields: { chainId: 1 } })), /wrong network/);
  await assert.rejects(check(make(), { now: new Date(+now + 600_000) }), /expired/);
  await assert.rejects(check(make(), { now: new Date(+now - 600_000) }), /expired/);
  await assert.rejects(check(make({ fields: { expiresAt: '2027-12-24T12:00:00.000Z' } })), /expired/);
});

test('both signatures have to be right', async () => {
  const good = make(), sig = good.signature;
  await assert.rejects(check({ ...good, signature: { ...sig, r: swap(sig.r, 20) } }), /passkey signature/);
  await assert.rejects(check({ ...good, signature: { ...sig, mldsa: swap(sig.mldsa, 200) } }), /ML-DSA/);
  await assert.rejects(check({ ...good, statement: 'Something else.' }), /signed something else/);
  await assert.rejects(check(make({ flags: 1 })), /not checked/);
  await assert.rejects(check(make({ site: 'https://evil.example' })), /passkey from another site/);
  await assert.rejects(check(make({ type: 'webauthn.create' })), /signed something else/);
});

test('keys that belong to another wallet are refused', async () => {
  onChain = '0x1111111111111111111111111111111111111111';
  await assert.rejects(check(make()), /another wallet/);
  onChain = address;
});

test('a dropped connection is retried, and no answer is a refusal', async () => {
  const real = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async (...a: Parameters<typeof fetch>) => { if (++calls < 3) throw new TypeError('fetch failed'); return real(...a); }) as any;
  assert.equal(await check(make()), address);
  globalThis.fetch = (async () => { throw new TypeError('fetch failed'); }) as any;
  await assert.rejects(check(make()), /Could not reach/);
  globalThis.fetch = real;
});

test('text from an app cannot fake lines of the message', () => {
  const ask = (o: object) => problemWith({ tvenn: 1, id: 'x', method: 'signIn', nonce, ...o });
  assert.equal(ask({ statement: 'Hello, welcome back!' }), null);
  for (const statement of ['a\nURI: https://evil.example', 'a\u2028b', 'a\u202eb', '', 'x'.repeat(201), 5]) assert.ok(ask({ statement }), JSON.stringify(statement));
  for (const n of ['short', 'has spaces in it now', 'x'.repeat(129), undefined]) assert.ok(ask({ nonce: n }));
  assert.match(signInMessage(make()), /^app\.example wants you to sign in/);
});

test('only well-formed sends and real sites get through', () => {
  const ask = (o: object) => problemWith({ tvenn: 1, id: 'x', method: 'send', from: address, to: address, value: '1', data: '0x', ...o });
  assert.equal(ask({}), null);
  for (const bad of [{ value: '-1' }, { value: 1 }, { value: '0' }, { data: '0x1' }, { data: '0xzz' }, { to: '0x12' }, { from: undefined }]) assert.ok(ask(bad), JSON.stringify(bad));
  for (const o of ['https://app.example', 'http://localhost:5180']) assert.ok(goodOrigin(o));
  for (const o of ['http://app.example', 'null', 'file://', 'https://app.example/x', 'http://localhost.evil.example']) assert.ok(!goodOrigin(o));
});
