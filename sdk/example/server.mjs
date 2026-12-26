// A small app that uses Sign in with Tvenn. Run: npm run example, then open http://localhost:5180
// TVENN_URL points it at another Tvenn, for example one running on this computer.
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { TVENN_URL } from '../dist/index.js';
import { verifySignIn } from '../dist/verify.js';

const PORT = Number(process.env.PORT ?? 5180), ORIGIN = `http://localhost:${PORT}`;
const walletUrl = process.env.TVENN_URL ?? TVENN_URL;
const nonces = new Map(); // nonce -> when it stops working. Use your database if you run several servers.
const sessions = new Map(); // session cookie -> wallet address

const files = { '/': ['index.html', 'text/html; charset=utf-8'], '/sdk/index.js': ['../dist/index.js', 'text/javascript'] };
const json = (res, status, data, headers = {}) => { res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(data)); };
const cookie = (req, name) => (req.headers.cookie ?? '').split('; ').find((c) => c.startsWith(`${name}=`))?.slice(name.length + 1);

createServer(async (req, res) => {
  try {
    const path = new URL(req.url, ORIGIN).pathname;
    if (req.method === 'GET' && files[path]) {
      const [file, type] = files[path];
      res.writeHead(200, { 'content-type': type });
      return res.end(await readFile(new URL(file, import.meta.url)));
    }
    if (path === '/config') return json(res, 200, { walletUrl });
    if (path === '/me') return json(res, 200, { address: sessions.get(cookie(req, 'session')) ?? null });
    if (req.method !== 'POST' || req.headers.origin !== ORIGIN) return json(res, 404, { error: 'not found' });

    if (path === '/nonce') {
      for (const [n, ends] of nonces) if (ends < Date.now()) nonces.delete(n);
      const nonce = randomBytes(16).toString('hex');
      nonces.set(nonce, Date.now() + 10 * 60_000);
      // The cookie ties the nonce to this browser, so nobody can be signed in with someone else's sign-in.
      return json(res, 200, { nonce }, { 'set-cookie': `nonce=${nonce}; HttpOnly; SameSite=Lax; Path=/` });
    }
    if (path === '/sign-in') {
      let body = '';
      for await (const chunk of req) if ((body += chunk).length > 32_768) return json(res, 413, { error: 'too large' });
      const nonce = cookie(req, 'nonce'), ends = nonces.get(nonce);
      if (!nonces.delete(nonce) || ends < Date.now()) return json(res, 401, { error: 'Start again: that sign-in has expired.' }); // works once
      const address = await verifySignIn(JSON.parse(body), { origin: ORIGIN, nonce, walletUrl });
      const id = randomBytes(32).toString('hex');
      sessions.set(id, address);
      return json(res, 200, { address }, { 'set-cookie': `session=${id}; HttpOnly; SameSite=Lax; Path=/` });
    }
    json(res, 404, { error: 'not found' });
  } catch (e) { json(res, 401, { error: e.message }); }
}).listen(PORT, '127.0.0.1', () => console.log(`Example app on ${ORIGIN}, using ${walletUrl}`));
