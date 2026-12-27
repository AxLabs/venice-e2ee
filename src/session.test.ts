import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createVeniceE2EE } from './index.js';
import { deriveAESKey, encryptMessage, generateKeypair } from './crypto.js';
import type { E2EESession, VeniceE2EEOptions } from './types.js';

const MODEL_A = 'e2ee-model-a';
const MODEL_B = 'e2ee-model-b';

/** Models whose attestation was requested, in order. */
let attested: string[];
/** Models whose next attestation request fails. */
let failing: Set<string>;
/** Signing key returned for each model. */
let signingKeys: Map<string, string>;

function signingKey(model: string): string {
  const key = signingKeys.get(model) ?? generateKeypair().pubKeyHex;
  signingKeys.set(model, key);
  return key;
}

beforeEach(() => {
  attested = [];
  failing = new Set();
  signingKeys = new Map();
  vi.stubGlobal('fetch', async (url: string) => {
    const model = new URL(url).searchParams.get('model')!;
    attested.push(model);
    await new Promise((resolve) => setTimeout(resolve, 5));
    if (failing.delete(model)) return new Response('', { status: 503 });
    return Response.json({ signing_key: signingKey(model) });
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function createClient(options: Partial<VeniceE2EEOptions> = {}) {
  return createVeniceE2EE({ apiKey: 'test', verifyAttestation: false, ...options });
}

async function encryptReply(session: E2EESession, text: string): Promise<string> {
  const server = generateKeypair();
  const key = await deriveAESKey(server.privateKey, session.pubKeyHex);
  return encryptMessage(key, server.publicKey, text);
}

/** Reads a two-chunk reply and runs `between` after the first chunk. */
async function readReply(
  e2ee: ReturnType<typeof createVeniceE2EE>,
  session: E2EESession,
  between: () => unknown = () => {}
): Promise<string> {
  const lines: string[] = [];
  for (const text of ['Hello ', 'world']) {
    const content = await encryptReply(session, text);
    lines.push(`data: ${JSON.stringify({ choices: [{ delta: { content } }] })}\n\n`);
  }
  lines.push('data: [DONE]\n\n');

  const body = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        const line = lines.shift();
        if (line) controller.enqueue(new TextEncoder().encode(line));
        else controller.close();
      },
    },
    { highWaterMark: 0 }
  );

  let text = '';
  for await (const event of e2ee.decryptStream(body, session)) {
    if (event.kind === 'content') text += event.content;
    if (text === 'Hello ') await between();
  }
  return text;
}

function isWiped(session: E2EESession): boolean {
  return session.privateKey.every((byte) => byte === 0);
}

describe('a running reply is not affected by', () => {
  it('a session for another model', async () => {
    const e2ee = createClient();
    const session = await e2ee.createSession(MODEL_A);
    expect(await readReply(e2ee, session, () => e2ee.createSession(MODEL_B))).toBe('Hello world');
  });

  it('a new session for the same model after the model key expired', async () => {
    const e2ee = createClient({ sessionTTL: 1000 });
    const session = await e2ee.createSession(MODEL_A);
    const start = Date.now();
    const reply = await readReply(e2ee, session, () => {
      vi.spyOn(Date, 'now').mockReturnValue(start + 5000);
      return e2ee.createSession(MODEL_A);
    });
    expect(reply).toBe('Hello world');
    expect(attested).toEqual([MODEL_A, MODEL_A]);
  });

  it('clearSession', async () => {
    const e2ee = createClient();
    const session = await e2ee.createSession(MODEL_A);
    expect(await readReply(e2ee, session, () => e2ee.clearSession())).toBe('Hello world');
  });

  it('the end of another session for the same model', async () => {
    const e2ee = createClient();
    const session = await e2ee.createSession(MODEL_A);
    const other = await e2ee.createSession(MODEL_A);
    expect(await readReply(e2ee, session, () => e2ee.endSession(other))).toBe('Hello world');
  });
});

describe('createSession', () => {
  it('keeps a session usable when another model is requested before its reply starts', async () => {
    const e2ee = createClient();
    const session = await e2ee.createSession(MODEL_A);
    await e2ee.createSession(MODEL_B);
    expect(await readReply(e2ee, session)).toBe('Hello world');
  });

  it('gives two models requested at the same time their own sessions', async () => {
    const e2ee = createClient();
    const [a, b] = await Promise.all([e2ee.createSession(MODEL_A), e2ee.createSession(MODEL_B)]);
    expect(a).toMatchObject({ modelId: MODEL_A, modelPubKeyHex: signingKey(MODEL_A) });
    expect(b).toMatchObject({ modelId: MODEL_B, modelPubKeyHex: signingKey(MODEL_B) });
    expect(attested).toEqual([MODEL_A, MODEL_B]);
  });

  it('attests a model once for simultaneous calls, with a new key pair for each', async () => {
    const e2ee = createClient();
    const sessions = await Promise.all(
      Array.from({ length: 5 }, () => e2ee.createSession(MODEL_A))
    );
    expect(attested).toEqual([MODEL_A]);
    expect(new Set(sessions.map((session) => session.pubKeyHex)).size).toBe(5);
    const replies = await Promise.all(sessions.map((session) => readReply(e2ee, session)));
    expect(replies).toEqual(Array(5).fill('Hello world'));
  });

  it('does not attest a model again when switching back to it', async () => {
    const e2ee = createClient();
    for (const model of [MODEL_A, MODEL_B, MODEL_A]) await e2ee.createSession(model);
    expect(attested).toEqual([MODEL_A, MODEL_B]);
  });

  it('tries again after a failed attestation, without affecting other models', async () => {
    const e2ee = createClient();
    failing.add(MODEL_A);
    const [a, b] = await Promise.allSettled([
      e2ee.createSession(MODEL_A),
      e2ee.createSession(MODEL_B),
    ]);
    expect(a.status).toBe('rejected');
    expect(b.status).toBe('fulfilled');
    expect((await e2ee.createSession(MODEL_A)).modelId).toBe(MODEL_A);
    expect(attested).toEqual([MODEL_A, MODEL_B, MODEL_A]);
  });

  it('does not cache a model key that cannot be used', async () => {
    const e2ee = createClient();
    signingKeys.set(MODEL_A, '04abcd');
    await expect(e2ee.createSession(MODEL_A)).rejects.toThrow();
    signingKeys.delete(MODEL_A);
    expect((await e2ee.createSession(MODEL_A)).modelPubKeyHex).toBe(signingKey(MODEL_A));
  });
});

describe('endSession', () => {
  it('wipes the private key and makes the session unusable', async () => {
    const e2ee = createClient();
    const session = await e2ee.createSession(MODEL_A);
    const chunk = await encryptReply(session, 'Hello');
    e2ee.endSession(session);

    expect(isWiped(session)).toBe(true);
    await expect(e2ee.encrypt([{ role: 'user', content: 'Hi' }], session)).rejects.toThrow(
      'session has ended'
    );
    await expect(e2ee.decryptChunk(chunk, session)).rejects.toThrow('session has ended');
  });

  it('stops a running reply with a clear error', async () => {
    const e2ee = createClient();
    const session = await e2ee.createSession(MODEL_A);
    await expect(readReply(e2ee, session, () => e2ee.endSession(session))).rejects.toThrow(
      'session has ended'
    );
  });

  it('keeps the attested model key', async () => {
    const e2ee = createClient();
    e2ee.endSession(await e2ee.createSession(MODEL_A));
    await e2ee.createSession(MODEL_A);
    expect(attested).toEqual([MODEL_A]);
  });
});

describe('clearSession', () => {
  it('makes the next session attest the model again', async () => {
    const e2ee = createClient();
    await e2ee.createSession(MODEL_A);
    e2ee.clearSession();
    await e2ee.createSession(MODEL_A);
    expect(attested).toEqual([MODEL_A, MODEL_A]);
  });

  it('does not let a pending attestation back into the cache', async () => {
    const e2ee = createClient();
    const pending = e2ee.createSession(MODEL_A);
    e2ee.clearSession();
    await pending;
    await e2ee.createSession(MODEL_A);
    expect(attested).toEqual([MODEL_A, MODEL_A]);
  });
});
