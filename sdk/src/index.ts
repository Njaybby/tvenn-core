// Sign in with Tvenn, for the browser. Opens a Tvenn window, which is the only place a Tvenn passkey works.
import type { ErrorCode, Hex, Reply, Request, SignIn } from './protocol.ts';

export type { Hex, SignIn } from './protocol.ts';
export const TVENN_URL = 'https://tvenn-wallet.vercel.app';

/** `blocked`: the browser stopped the window, and the person turned down the link shown instead. `closed`: the person closed it. `pending`: they closed it mid-send, so it may still land. */
export class TvennError extends Error {
  code: ErrorCode | 'blocked' | 'closed' | 'pending' | 'busy';
  constructor(code: TvennError['code'], message: string) { super(message); this.name = 'TvennError'; this.code = code; }
}

type Ask = Request extends infer R ? (R extends Request ? Omit<R, 'tvenn' | 'id'> : never) : never;
export type SignInOptions = {
  /** One-time value from your server (16 to 128 letters and digits), or a function that fetches it. */
  nonce: string | (() => Promise<string>);
  /** One line shown to the person, up to 200 characters. */
  statement?: string;
};
export type SendOptions = { from: Hex; to: Hex; value?: bigint; data?: Hex };

/** Shown when the browser won't open the window: a link the person clicks themselves gets past pop-up blockers. */
function offerLink(url: string, refuse: () => void): () => void {
  const back = document.activeElement as HTMLElement | null, d = document.createElement('dialog');
  d.setAttribute('aria-label', 'Open Tvenn');
  d.style.cssText = 'box-sizing:border-box;width:min(380px,calc(100vw - 32px));margin:auto;padding:28px;border:0;border-radius:28px;background:#fff;color:#111318;font:400 17px/1.45 system-ui,sans-serif;text-align:center;box-shadow:0 30px 90px -20px rgba(8,22,60,.55)';
  const p = document.createElement('p'), a = document.createElement('a'), no = document.createElement('button');
  p.textContent = 'Your browser stopped the Tvenn window. Open it yourself:';
  p.style.cssText = 'margin:0 0 20px';
  Object.assign(a, { href: url, target: '_blank', rel: 'opener', textContent: 'Open Tvenn' });
  a.style.cssText = 'display:block;padding:16px;border-radius:999px;background:#111318;color:#fff;font-weight:500;text-decoration:none';
  no.type = 'button'; no.textContent = 'Cancel';
  no.style.cssText = 'margin-top:10px;padding:12px 20px;border:0;background:none;color:inherit;font:inherit;cursor:pointer';
  a.addEventListener('click', () => { p.textContent = 'Finish in the Tvenn tab. If nothing opened, try again:'; });
  no.addEventListener('click', refuse);
  d.addEventListener('cancel', (e) => { e.preventDefault(); refuse(); });
  d.append(p, a, no); document.body.append(d); d.showModal();
  return () => { d.remove(); back?.focus?.(); };
}

export function createTvenn({ walletUrl = TVENN_URL }: { walletUrl?: string } = {}) {
  const wallet = new URL(walletUrl).origin;
  let busy = false;

  /** Call straight from a click: browsers block windows opened later. */
  function ask<T>(prepare: () => Ask | Promise<Ask>): Promise<T> {
    if (busy) return Promise.reject(new TvennError('busy', 'A Tvenn window is already open.'));
    const w = 460, h = 760;
    const left = Math.max(0, window.screenX + (window.outerWidth - w) / 2), top = Math.max(0, window.screenY + (window.outerHeight - h) / 2);
    let popup: Window | null = window.open(`${wallet}/connect`, 'tvenn', `popup,width=${w},height=${h},left=${left},top=${top}`);
    busy = true;
    const id = crypto.randomUUID();
    const request = Promise.resolve().then(prepare).then((r) => ({ ...r, tvenn: 1, id }) as Request);
    return new Promise<T>((resolve, reject) => {
      let sending = false, hideLink = () => {};
      const done = (finish: () => void) => { busy = false; clearInterval(watch); removeEventListener('message', hear); hideLink(); finish(); };
      const hear = (e: MessageEvent) => {
        if (e.origin !== wallet || e.data?.tvenn !== 1) return;
        const m = e.data as Reply;
        // A window opened by the link has no handle here, so the first Tvenn window to say it's ready is the one.
        if (!popup && m.type === 'ready') { popup = e.source as Window; hideLink(); }
        if (!popup || e.source !== popup) return;
        if (m.type === 'ready') return void request.then((r) => popup?.postMessage(r, wallet), () => {});
        if (m.id !== id) return;
        if (m.type === 'sending') sending = true;
        if (m.type === 'result') done(() => resolve(m.result as T));
        if (m.type === 'error') done(() => reject(new TvennError(m.code, m.message)));
      };
      const watch = setInterval(() => {
        if (popup?.closed) done(() => reject(sending ? new TvennError('pending', 'The window closed while sending. It may still go through.') : new TvennError('closed', 'The Tvenn window was closed.')));
      }, 400);
      addEventListener('message', hear);
      if (!popup) hideLink = offerLink(`${wallet}/connect`, () => done(() => reject(new TvennError('blocked', 'The Tvenn window was blocked.'))));
      request.catch((e) => done(() => { popup?.close(); reject(e); }));
    });
  }

  return {
    /** Resolves with a signed sign-in. Send it to your server and check it with `verifySignIn` before trusting it. */
    signIn: ({ nonce, statement }: SignInOptions) =>
      ask<SignIn>(async () => ({ method: 'signIn', nonce: typeof nonce === 'string' ? nonce : await nonce(), ...(statement ? { statement } : {}) })),
    /** Asks the person to approve a transaction. Resolves once it is on chain. */
    send: async ({ from, to, value = 0n, data = '0x' }: SendOptions) =>
      (await ask<{ hash: Hex }>(() => ({ method: 'send', from, to, value: value.toString(), data }))).hash,
  };
}
export type Tvenn = ReturnType<typeof createTvenn>;

const MARK = '<svg viewBox="4 14 56 36" width="28" height="18" aria-hidden="true"><path fill="currentColor" d="M12 14H35.1L26.1 50H12A8 8 0 0 1 4 42V22A8 8 0 0 1 12 14Z"/><path fill="#6f8bff" d="M52 50H30.9L39.9 14H52A8 8 0 0 1 60 22V42A8 8 0 0 1 52 50Z"/></svg>';

/** The "Sign in with Tvenn" button, ready to append to a page. */
export function signInButton(tvenn: Tvenn, { onSignIn, onError, theme = 'dark', ...options }: SignInOptions & {
  onSignIn: (s: SignIn) => unknown; onError?: (e: TvennError) => void; theme?: 'dark' | 'light';
}): HTMLButtonElement {
  const b = document.createElement('button');
  b.type = 'button';
  b.innerHTML = `${MARK}<span>Sign in with Tvenn</span>`;
  const dark = theme === 'dark';
  b.style.cssText = `display:inline-flex;align-items:center;justify-content:center;gap:12px;min-height:48px;padding:0 24px;border-radius:999px;cursor:pointer;font:500 16px/1 system-ui,sans-serif;border:1px solid ${dark ? '#111318' : '#c9ced9'};background:${dark ? '#111318' : '#fff'};color:${dark ? '#fff' : '#111318'}`;
  b.addEventListener('click', async () => {
    b.disabled = true;
    b.style.opacity = '.6';
    try { await onSignIn(await tvenn.signIn(options)); }
    catch (e) { onError?.(e instanceof TvennError ? e : new TvennError('failed', e instanceof Error ? e.message : String(e))); }
    finally { b.disabled = false; b.style.opacity = ''; }
  });
  return b;
}
