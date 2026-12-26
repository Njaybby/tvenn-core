# Sign in with Tvenn

Lets people use their Tvenn wallet in your QMS app: one button to sign in, one call to ask for a transaction.
Tvenn pays the network fee. Testnet only, nothing audited.

Passkeys only work on the site they were made on, so your app opens a small Tvenn window, the person approves
there, and the answer comes back to your page. Someone without a wallet can make one in that window.

## Install

The package isn't on npm yet, so build it from this repo. You need Node 22.

```
git clone https://github.com/Njaybby/tvenn-core
cd tvenn-core/sdk
npm install
npm run build
npm pack
```

That leaves `tvenn-sdk-0.1.0.tgz` in the folder. Copy it into your app and install it from there:

```
npm install ./tvenn-sdk-0.1.0.tgz
```

Commit the file along with your app, so your host can install it too. The button code runs in the browser, so your
app needs a bundler such as Vite, Next or esbuild.

## Add the button

```js
import { createTvenn, signInButton } from '@tvenn/sdk';

const tvenn = createTvenn();
document.querySelector('#login').append(signInButton(tvenn, {
  nonce: () => fetch('/nonce', { method: 'POST' }).then((r) => r.text()),
  statement: 'Welcome to Cafe.',          // optional, one line
  onSignIn: (signIn) => fetch('/sign-in', { method: 'POST', body: JSON.stringify(signIn) }),
  onError: (e) => console.log(e.code),
}));
```

To use your own button, call `tvenn.signIn({ nonce, statement })` straight from its click handler. Browsers block
windows opened any later.

## Check it on your server

Don't trust a sign-in until your server has checked it.

```js
import { verifySignIn } from '@tvenn/sdk/verify';

const address = await verifySignIn(signIn, { origin: 'https://cafe.example', nonce });   // throws if anything is wrong
```

Your server makes the nonce (16 to 128 random letters and digits), ties it to that visitor with a cookie, and deletes
it on first use. `example/server.mjs` shows all of it.

The check covers both signatures, that they were made for your site, on Tvenn's site, in the last 10 minutes, and
that those keys belong to that wallet address. It asks the QMS network, not Tvenn's servers.
People do approve the sign-in on Tvenn's website though, so that site has to be up, and you are trusting it to show
them the right thing.

## Ask for a transaction

```js
const hash = await tvenn.send({ from: address, to: contract, data: '0x', value: 0n });
```

It resolves once the transaction is on chain.

- Tvenn pays only for plain QMS transfers and for contracts on its list. Open an issue to
  ask for yours.
- The call itself can use up to 200,000 gas.
- Tvenn shows the contract address and the raw data. It can't explain what a contract call does.

## Errors

Every failure is a `TvennError` with a `code`:

| Code | Meaning |
|---|---|
| `blocked` | the browser blocked the window, and the person cancelled the link we show instead |
| `closed` | the person closed it |
| `cancelled` | the person pressed Cancel |
| `pending` | closed while sending: it may still go through, so check before retrying |
| `wrong_account` | a different wallet is open than the one in `from` |
| `busy` | a Tvenn window is already open |
| `bad_request` | something in the request is malformed |
| `failed` | anything else, with a message |

## Good to know

- Your site must use `https`, or `localhost` while developing.
- A `Cross-Origin-Opener-Policy: same-origin` header on your page cuts the link to the window. Use
  `same-origin-allow-popups`.
- Checking works with Tvenn's own `verifySignIn` only. Wallets have no ERC-1271 support, so general Ethereum
  sign-in libraries can't check them.

## Working on it

    npm install
    npm test                     # forged, replayed and malformed sign-ins
    npm run example              # http://localhost:5180, against the live Tvenn
