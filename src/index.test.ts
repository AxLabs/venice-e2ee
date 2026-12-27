import { afterEach, describe, expect, it, vi } from 'vitest';
import { generateKeypair, deriveAESKey, encryptMessage, toHex, fromHex } from './crypto.js';
import { deriveEthAddress } from './attestation.js';
import { createVeniceE2EE, isE2EEModel } from './index.js';
import type { E2EESession } from './types.js';

function buildMockQuote(ethAddress: Uint8Array, nonceBytes: Uint8Array): string {
  const quote = new Uint8Array(632);
  quote[0] = 4;
  quote[4] = 0x81;
  quote.set(ethAddress, 568);
  quote.set(nonceBytes, 568 + 32);
  return toHex(quote);
}

function makeAttestationResponse(modelId: string, pubKeyHex: string, nonceHex: string) {
  const ethAddr = deriveEthAddress(pubKeyHex);
  return {
    nonce: nonceHex,
    model: modelId,
    signing_key: pubKeyHex,
    signing_address: `0x${toHex(ethAddr)}`,
    intel_quote: buildMockQuote(ethAddr, fromHex(nonceHex)),
    server_verification: {
      tdx: { valid: true },
      signingAddressBinding: { bound: true },
      nonceBinding: { bound: true, method: 'raw' as const },
      verifiedAt: new Date().toISOString(),
      verificationDurationMs: 10,
    },
  };
}

async function testSession(): Promise<E2EESession> {
  const client = generateKeypair();
  const model = generateKeypair();
  return {
    ...client,
    modelPubKeyHex: model.pubKeyHex,
    aesKey: await deriveAESKey(client.privateKey, model.pubKeyHex),
    modelId: 'e2ee-test',
    created: Date.now(),
  };
}

function plaintextStream(): ReadableStream<Uint8Array> {
  const event = JSON.stringify({ choices: [{ delta: { content: 'plain' } }] });
  return new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(`data: ${event}\n\ndata: [DONE]\n\n`));
      controller.close();
    },
  });
}

async function readText(
  e2ee: ReturnType<typeof createVeniceE2EE>,
  session: E2EESession
): Promise<string> {
  let text = '';
  for await (const event of e2ee.decryptStream(plaintextStream(), session)) {
    if (event.kind === 'content') text += event.content;
  }
  return text;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('allowPlaintextResponses', () => {
  it('is off by default for decryptChunk and decryptStream', async () => {
    const e2ee = createVeniceE2EE({ apiKey: 'test', verifyAttestation: false });
    const session = await testSession();
    await expect(e2ee.decryptChunk('plain', session)).rejects.toThrow('unencrypted content');
    await expect(readText(e2ee, session)).rejects.toThrow('unencrypted content');
  });

  it('restores passthrough when enabled', async () => {
    const e2ee = createVeniceE2EE({
      apiKey: 'test',
      verifyAttestation: false,
      allowPlaintextResponses: true,
    });
    const session = await testSession();
    expect(await e2ee.decryptChunk('plain', session)).toBe('plain');
    expect(await readText(e2ee, session)).toBe('plain');
  });
});

describe('createVeniceE2EE policy configuration', () => {
  it('rejects a required DCAP policy when verification is disabled', () => {
    expect(() =>
      createVeniceE2EE({
        apiKey: 'test-key',
        verifyAttestation: false,
        requireDcap: true,
      })
    ).toThrow('Attestation policy cannot be required');
  });

  it('rejects a measurement policy when verification is disabled', () => {
    expect(() =>
      createVeniceE2EE({
        apiKey: 'test-key',
        verifyAttestation: false,
        expectedMeasurements: { mrTd: '0'.repeat(96) },
      })
    ).toThrow('Attestation policy cannot be required');
  });

  it('rejects requireGpu when verification is disabled', () => {
    expect(() =>
      createVeniceE2EE({
        apiKey: 'test-key',
        verifyAttestation: false,
        requireGpu: true,
      })
    ).toThrow('Attestation policy cannot be required');
  });
});

describe('createVeniceE2EE session lifecycle and transport', () => {
  it('caches a session within TTL, deduplicates same-model calls, and refreshes on expiry', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-01T00:00:00Z'));

    const modelKey = generateKeypair();
    let fetchCount = 0;
    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    vi.stubGlobal('fetch', async (url: string) => {
      fetchCount++;
      const parsed = new URL(url);
      if (fetchCount === 1) await firstGate;
      const body = makeAttestationResponse(
        parsed.searchParams.get('model')!,
        modelKey.pubKeyHex,
        parsed.searchParams.get('nonce')!
      );
      return { ok: true, status: 200, json: async () => body, text: async () => '' };
    });

    const e2ee = createVeniceE2EE({ apiKey: 'k', sessionTTL: 1_000 });
    const p1 = e2ee.createSession('e2ee-a');
    const p2 = e2ee.createSession('e2ee-a');
    releaseFirst();
    const [s1, s2] = await Promise.all([p1, p2]);

    expect(s1).toBe(s2);
    expect(fetchCount).toBe(1);

    const s3 = await e2ee.createSession('e2ee-a');
    expect(s3).toBe(s1);
    expect(fetchCount).toBe(1);

    vi.advanceTimersByTime(1_001);
    const s4 = await e2ee.createSession('e2ee-a');
    expect(s4).not.toBe(s1);
    expect(fetchCount).toBe(2);
    expect(s1.privateKey.every((b) => b === 0)).toBe(true);
  });

  it('does not return model A session to a concurrent createSession(model B) call', async () => {
    const keyA = generateKeypair();
    const keyB = generateKeypair();
    let releaseA!: () => void;
    const gateA = new Promise<void>((resolve) => {
      releaseA = resolve;
    });

    vi.stubGlobal('fetch', async (url: string) => {
      const parsed = new URL(url);
      const model = parsed.searchParams.get('model')!;
      if (model === 'e2ee-a') await gateA;
      const pubKeyHex = model === 'e2ee-a' ? keyA.pubKeyHex : keyB.pubKeyHex;
      const body = makeAttestationResponse(model, pubKeyHex, parsed.searchParams.get('nonce')!);
      return { ok: true, status: 200, json: async () => body, text: async () => '' };
    });

    const e2ee = createVeniceE2EE({ apiKey: 'k' });
    const promiseA = e2ee.createSession('e2ee-a');
    const sessionB = await e2ee.createSession('e2ee-b');
    releaseA();
    const sessionA = await promiseA;

    expect(sessionB.modelId).toBe('e2ee-b');
    expect(sessionB.modelPubKeyHex).toBe(keyB.pubKeyHex);
    expect(sessionA.modelId).toBe('e2ee-a');
    expect(sessionA.modelPubKeyHex).toBe(keyA.pubKeyHex);

    const cachedB = await e2ee.createSession('e2ee-b');
    expect(cachedB).toBe(sessionB);
  });

  it('does not repopulate cache if clearSession() runs while createSession() is in flight', async () => {
    const keyA = generateKeypair();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let fetchCount = 0;

    vi.stubGlobal('fetch', async (url: string) => {
      fetchCount++;
      const parsed = new URL(url);
      if (fetchCount === 1) await gate;
      const body = makeAttestationResponse(
        parsed.searchParams.get('model')!,
        keyA.pubKeyHex,
        parsed.searchParams.get('nonce')!
      );
      return { ok: true, status: 200, json: async () => body, text: async () => '' };
    });

    const e2ee = createVeniceE2EE({ apiKey: 'k' });
    const first = e2ee.createSession('e2ee-a');
    e2ee.clearSession();
    release();
    await first;

    await e2ee.createSession('e2ee-a');
    expect(fetchCount).toBe(2);
  });

  it('keeps an active decryptStream working when session is replaced mid-stream, and rejects cleared sessions', async () => {
    const keyA = generateKeypair();
    const keyB = generateKeypair();

    vi.stubGlobal('fetch', async (url: string) => {
      const parsed = new URL(url);
      const model = parsed.searchParams.get('model')!;
      const pubKeyHex = model === 'e2ee-a' ? keyA.pubKeyHex : keyB.pubKeyHex;
      const body = makeAttestationResponse(model, pubKeyHex, parsed.searchParams.get('nonce')!);
      return { ok: true, status: 200, json: async () => body, text: async () => '' };
    });

    const e2ee = createVeniceE2EE({ apiKey: 'k' });
    const sessionA = await e2ee.createSession('e2ee-a');

    const encryptChunk = async (text: string) => {
      const eph = generateKeypair();
      const aes = await deriveAESKey(eph.privateKey, sessionA.pubKeyHex);
      return encryptMessage(aes, eph.publicKey, text);
    };

    const c1 = await encryptChunk('hello ');
    const c2 = await encryptChunk('world');

    let controller!: ReadableStreamDefaultController<Uint8Array>;
    const enc = new TextEncoder();
    const body = new ReadableStream<Uint8Array>({
      start(ctrl) {
        controller = ctrl;
        ctrl.enqueue(enc.encode(`data: ${JSON.stringify({ choices: [{ delta: { content: c1 } }] })}\n\n`));
      },
    });

    const gen = e2ee.decryptStream(body, sessionA);
    const first = await gen.next();
    expect(first.value).toEqual({ kind: 'content', content: 'hello ' });

    await e2ee.createSession('e2ee-b');
    expect(sessionA.privateKey.every((b) => b === 0)).toBe(true);

    controller.enqueue(
      enc.encode(`data: ${JSON.stringify({ choices: [{ delta: { content: c2 } }] })}\n\ndata: [DONE]\n\n`)
    );
    controller.close();

    const second = await gen.next();
    expect(second.value).toEqual({ kind: 'content', content: 'world' });
    expect((await gen.next()).done).toBe(true);

    await expect(e2ee.decryptChunk(c1, sessionA)).rejects.toThrow(/session has been cleared/i);
  });

  it('strips trailing slashes from baseUrl and truncates signature fetch error details', async () => {
    const requestedUrls: string[] = [];
    vi.stubGlobal('fetch', async (url: string) => {
      requestedUrls.push(url);
      if (url.includes('/tee/signature')) {
        return { ok: false, status: 502, text: async () => 'x'.repeat(500) };
      }
      return { ok: true, status: 200, json: async () => ({ nonce: '00', model: 'e2ee-a' }) };
    });

    const e2ee = createVeniceE2EE({ apiKey: 'k', baseUrl: 'https://api.venice.ai///' });
    await e2ee.attest('e2ee-a');
    expect(requestedUrls[0]).toMatch(/^https:\/\/api\.venice\.ai\/api\/v1\/tee\/attestation\?/);

    await expect(e2ee.fetchResponseSignature('e2ee-a', 'req-1')).rejects.toThrow(
      new RegExp(`TEE signature fetch failed \\(502\\): ${'x'.repeat(200)}$`)
    );
    expect(requestedUrls[1]).toBe(
      'https://api.venice.ai/api/v1/tee/signature?model=e2ee-a&request_id=req-1'
    );
  });

  it('detects e2ee model ids', () => {
    expect(isE2EEModel('e2ee-qwen3-5-122b-a10b')).toBe(true);
    expect(isE2EEModel('llama-3.3-70b')).toBe(false);
  });
});
