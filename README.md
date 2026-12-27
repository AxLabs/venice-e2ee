# @axlabs/venice-e2ee

[![npm](https://img.shields.io/npm/v/@axlabs/venice-e2ee.svg)](https://www.npmjs.com/package/@axlabs/venice-e2ee)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)

End-to-end encryption for [Venice AI](https://venice.ai)'s TEE-backed inference, maintained by [AxLabs](https://axlabs.com). Prompts are encrypted client-side and only decrypted inside Intel TDX Trusted Execution Environments — Venice never sees plaintext.

> **Note:** This library uses standard cryptographic primitives (ECDH, HKDF, AES-256-GCM) via audited implementations (`@noble/secp256k1`, Web Crypto API). It implements no custom cryptography — it packages Venice's E2EE protocol into a reusable library. Review [SECURITY.md](SECURITY.md) for the trust model and known limitations before relying on it.

**Protocol:** ECDH (secp256k1) key exchange → HKDF-SHA256 key derivation → AES-256-GCM encryption

## Install

```bash
npm install @axlabs/venice-e2ee
```

Or use the browser bundle directly:

```html
<script type="module">
  import { createVeniceE2EE } from './venice-e2ee.browser.js';
</script>
```

## Usage

```js
import { createVeniceE2EE } from '@axlabs/venice-e2ee';

const e2ee = createVeniceE2EE({ apiKey: 'your-venice-api-key' });

// Create a session for this request: a new key pair, and an attested model key
// (fetched and verified on first use, then cached)
const session = await e2ee.createSession('e2ee-qwen3-5-122b-a10b');

// Inspect attestation result
console.log(session.attestation);
// { nonceVerified: true, signingKeyBound: true, debugMode: false, serverTdxValid: true, errors: [] }

// Encrypt messages
const { encryptedMessages, headers, veniceParameters } = await e2ee.encrypt(
  [{ role: 'user', content: 'Hello from the encrypted side' }],
  session
);

// Send to Venice API
const response = await fetch('https://api.venice.ai/api/v1/chat/completions', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}`, ...headers },
  body: JSON.stringify({
    model: 'e2ee-qwen3-5-122b-a10b',
    messages: encryptedMessages,
    stream: true,
    venice_parameters: veniceParameters,
  }),
});

// Decrypt streaming response. Tool-call deltas and finish_reason are
// separate events; only `content` is ciphertext.
for await (const event of e2ee.decryptStream(response.body, session)) {
  if (event.kind === 'content') process.stdout.write(event.content);
}

// Wipe the private key. In real code, do this in a `finally` block.
e2ee.endSession(session);
```

### Parallel requests

One instance can serve any number of requests and models at the same time. Create a session for every request:

- **Your key pair** is new for every session, so a session can't break another one's reply. Creating one takes a few milliseconds.
- **The model's attested key** is cached per model for `sessionTTL` and shared. Simultaneous first requests for a model wait for the same attestation.

You can also use one session for several requests to the same model. Then end it after the last reply.

## API

### `createVeniceE2EE(options)`

Creates an E2EE instance that verifies attestations and caches the attested model keys.

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `apiKey` | `string` | required | Venice API key |
| `baseUrl` | `string` | `https://api.venice.ai` | API base URL |
| `sessionTTL` | `number` | `1800000` (30 min) | How long an attested model key is reused before the model is attested again, in ms |
| `verifyAttestation` | `boolean` | `true` | Verify the TEE attestation of a model before its key is used |
| `dcapVerifier` | `DcapVerifier` | — | Optional full DCAP verifier (see below) |
| `allowPlaintextResponses` | `boolean` | `false` | Return unencrypted response content instead of throwing. Leave off unless you need it: with it on, a server that stops encrypting goes unnoticed |

Returns an object with:

- **`createSession(modelId)`** — Returns a new `E2EESession` with its own key pair, and the attestation result. Fetches and verifies the TEE attestation if the model has no cached key. Throws if verification fails.
- **`encrypt(messages, session)`** — Encrypts message `content`. `user` and `system` content is always ciphertext. Non-empty assistant and `tool` content (including tool results) is encrypted too. `tool_calls`, `tool_call_id`, and `name` are copied through in the clear, and `content: null` stays `null`. Returns `{ encryptedMessages, headers, veniceParameters }`.
- **`decryptChunk(hexChunk, session)`** — Decrypts a single response chunk (hex-encoded ciphertext with embedded server ephemeral key). Throws if the chunk is not encrypted; empty and whitespace-only chunks are returned as is.
- **`decryptStream(body, session)`** — Async generator that parses an SSE stream and yields structured events: `{ kind: 'content', content }` (decrypted), `{ kind: 'tool_calls', tool_calls }` (unchanged), and `{ kind: 'finish', finish_reason }`. Throws on unencrypted content, a malformed event, a stream that ends without `[DONE]`, or an error Venice reports mid-stream (`VeniceStreamError`, with Venice's `code` and `type`). Events yielded before the error are not withdrawn, so discard partial output.
- **`endSession(session)`** — Zeroizes the session's private key. Call it when the reply has been read or has failed. Using the session afterwards throws. Without this call, the key stays in memory until garbage collection.
- **`clearSession()`** — Forgets all cached model keys, so the next `createSession` attests the model again. Existing sessions keep working; end them with `endSession`.

## Attestation verification

The first `createSession` call for a model, and the first one after `sessionTTL`, fetches a TDX attestation quote from Venice and verifies it client-side:

1. **Nonce binding** — confirms the client nonce appears in REPORTDATA (raw or SHA-256)
2. **Signing key binding** — confirms the signing key's Ethereum address matches REPORTDATA
3. **Debug mode rejection** — rejects TEEs running in debug mode
4. **Server cross-check** — flags inconsistencies with Venice's own verification results

If any check fails, `createSession` throws with a descriptive error. The attestation result is available on `session.attestation`.

To disable verification (not recommended):

```js
const e2ee = createVeniceE2EE({ apiKey, verifyAttestation: false });
```

### Full DCAP verification (optional)

For full TDX DCAP verification (PCK cert chain, quote signatures, TCB evaluation), install the optional peer dependency and inject the verifier:

```bash
npm install @phala/dcap-qvl
```

```js
import { createVeniceE2EE } from '@axlabs/venice-e2ee';
import { createDcapVerifier } from '@axlabs/venice-e2ee/dcap';

const e2ee = createVeniceE2EE({
  apiKey: 'your-venice-api-key',
  dcapVerifier: createDcapVerifier(), // uses Phala PCCS by default
});
```

Version 0.7.5 or later of `@phala/dcap-qvl` is required, which needs Node.js 18.17 or later. Versions up to 0.5.2 don't check that certificate revocation lists come from Intel ([GHSA-2cjj-h43h-m6xj](https://github.com/advisories/GHSA-2cjj-h43h-m6xj)).

Session creation fails unless the TCB status is `UpToDate`, `SWHardeningNeeded`, `ConfigurationNeeded` or `ConfigurationAndSWHardeningNeeded`. This also applies to statuses returned by your own `dcapVerifier`.

This adds ~500KB to browser bundles. For most use cases, the default binding checks + server cross-check are sufficient.

### `isE2EEModel(modelId)`

Returns `true` if the model ID starts with `e2ee-`.

### Low-level exports

For custom integrations, the individual crypto and attestation primitives are also exported:

```js
import {
  generateKeypair,      // secp256k1 ephemeral keypair
  deriveAESKey,         // ECDH shared secret → HKDF → AES-256-GCM key
  encryptMessage,       // AES-GCM encrypt → hex(pubkey + nonce + ciphertext)
  decryptChunk,         // per-chunk ECDH + AES-GCM decrypt
  decryptSSEStream,     // SSE parser + decryption async generator
  verifyAttestation,    // run attestation checks on a raw response
  deriveEthAddress,     // secp256k1 pubkey → Ethereum address
  toHex,
  fromHex,
} from '@axlabs/venice-e2ee';
```

## How it works

```
Client                              Venice TEE (Intel TDX)
  |                                        |
  |── GET /tee/attestation?model=&nonce= ─>|
  |<── { signing_key, intel_quote, ... } ──|
  |                                        |
  |  Parse TDX quote                       |
  |  Verify nonce in REPORTDATA            |
  |  Verify signing key address binding    |
  |  Reject debug mode                     |
  |                                        |
  |  generateKeypair()                     |
  |  deriveAESKey(clientPriv, teePub)      |
  |  encryptMessage(aesKey, msg)           |
  |                                        |
  |── POST /chat/completions  ────────────>|
  |   X-Venice-TEE-Client-Pub-Key: ...     |
  |   X-Venice-TEE-Model-Pub-Key: ...      |
  |   { messages: [encrypted] }            |
  |                                        |
  |<── SSE stream (per-chunk encryption) ──|
  |    each chunk: hex(ephemeralPub +       |
  |                     nonce + ciphertext) |
  |                                        |
  |  decryptChunk(clientPriv, chunk)        |
  |  → ECDH(clientPriv, chunkEphPub)       |
  |  → HKDF → AES-GCM decrypt             |
```

Each response chunk uses a fresh server ephemeral key, so every chunk requires its own ECDH key derivation.

## Security

**What's verified:**
- Signing key is cryptographically bound to the TEE via TDX REPORTDATA
- Client nonce prevents replay attacks
- Debug-mode TEEs are rejected
- ECDH intermediates are zeroized after key derivation
- A session's private key is zeroized by `endSession`

**What's not verified client-side (by default):**
- TDX quote signature chain (available via optional DCAP verifier)
- NVIDIA GPU attestation
- TEE code measurements (Venice doesn't publish expected values yet)
- Who encrypted a response: chunks are not signed by the attested key (see [SECURITY.md](SECURITY.md))

For the full trust model and known limitations, see [SECURITY.md](SECURITY.md). For the verification design and module layout, see [ARCHITECTURE.md](ARCHITECTURE.md).

## Development

This repo pins its Node version in [`.nvmrc`](.nvmrc). If you use [nvm](https://github.com/nvm-sh/nvm), run `nvm use` first:

```bash
nvm use               # match the pinned Node version
npm install
npm test              # unit + integration tests
npm run build         # TypeScript → dist/
npm run build:browser # single-file ESM bundle
```

Set `VENICE_API_KEY` in `.env` to run integration tests against the live API.

See [DEVELOPMENT.md](DEVELOPMENT.md) for CI details and the npm release process.

## Acknowledgments

- This library was forked from [`elkimek/venice-e2ee`](https://github.com/elkimek/venice-e2ee) at commit [`758ce76`](https://github.com/elkimek/venice-e2ee/commit/758ce76df5a688a9b0a4f5553be3e73ad4a4aa64) and is now maintained by [AxLabs](https://axlabs.com).
- [Phala Network](https://phala.network/) — TDX DCAP quote verification is powered by [`@phala/dcap-qvl`](https://github.com/Phala-Network/dcap-qvl) (Apache-2.0), a pure JavaScript implementation of the Intel DCAP Quote Verification Library.
- [Paul Miller](https://paulmillr.com/) — ECDH key exchange uses [`@noble/secp256k1`](https://github.com/paulmillr/noble-secp256k1) and key derivation uses [`@noble/hashes`](https://github.com/paulmillr/noble-hashes) (MIT), audited noble cryptography libraries.

## License

GPL-3.0 — see [LICENSE](LICENSE)

Copyright © AxLabs.
