import { describe, it, expect } from 'vitest';
import { createVeniceE2EE } from './index.js';
import { generateKeypair, deriveAESKey } from './crypto.js';
import type { E2EESession } from './types.js';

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
