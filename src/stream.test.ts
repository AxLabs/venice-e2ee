import { describe, it, expect } from 'vitest';
import {
  generateKeypair,
  deriveAESKey,
  encryptMessage,
} from './crypto.js';
import { decryptSSEStream, VeniceStreamError } from './stream.js';
import type { DecryptedStreamEvent } from './types.js';

async function collectEvents(
  stream: ReadableStream<Uint8Array>,
  privateKey: Uint8Array
): Promise<DecryptedStreamEvent[]> {
  const events: DecryptedStreamEvent[] = [];
  for await (const event of decryptSSEStream(stream, privateKey)) {
    events.push(event);
  }
  return events;
}

function createSSEStream(events: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  const sseText = events.map((e) => `data: ${e}\n\n`).join('');
  return new ReadableStream({
    start(controller) {
      controller.enqueue(encoder.encode(sseText));
      controller.close();
    },
  });
}

function createChunkedSSEStream(events: string[]): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  const sseText = events.map((e) => `data: ${e}\n\n`).join('');
  // Split into small chunks to simulate real streaming
  const bytes = encoder.encode(sseText);
  const chunkSize = 20;
  return new ReadableStream({
    start(controller) {
      for (let i = 0; i < bytes.length; i += chunkSize) {
        controller.enqueue(bytes.slice(i, i + chunkSize));
      }
      controller.close();
    },
  });
}

async function encryptForStream(
  plaintext: string,
  serverPrivateKey: Uint8Array,
  clientPubKeyHex: string
): Promise<string> {
  const serverEphemeral = generateKeypair();
  const aesKey = await deriveAESKey(serverEphemeral.privateKey, clientPubKeyHex);
  return encryptMessage(aesKey, serverEphemeral.publicKey, plaintext);
}

describe('decryptSSEStream', () => {
  it('decrypts a single-chunk stream', async () => {
    const client = generateKeypair();
    const cipherHex = await encryptForStream('Hello!', client.privateKey, client.pubKeyHex);

    // Wait — encryptForStream uses a server ephemeral key and client pub key.
    // decryptSSEStream uses client private key to decrypt.
    // The cipher was created with ECDH(server_eph_priv, client_pub), embedded server_eph_pub.
    // decryptChunk does ECDH(client_priv, server_eph_pub) — same shared secret. ✓

    const sseEvent = JSON.stringify({
      choices: [{ delta: { content: cipherHex } }],
    });

    const stream = createSSEStream([sseEvent, '[DONE]']);
    const events = await collectEvents(stream, client.privateKey);

    expect(events).toEqual([{ kind: 'content', content: 'Hello!' }]);
  });

  it('decrypts multiple chunks with per-chunk ephemeral keys', async () => {
    const client = generateKeypair();
    const plaintexts = ['The ', 'answer ', 'is ', '42.'];

    const events: string[] = [];
    for (const pt of plaintexts) {
      const cipherHex = await encryptForStream(pt, client.privateKey, client.pubKeyHex);
      events.push(
        JSON.stringify({ choices: [{ delta: { content: cipherHex } }] })
      );
    }
    events.push('[DONE]');

    const stream = createSSEStream(events);
    const decoded = await collectEvents(stream, client.privateKey);

    expect(decoded).toEqual(plaintexts.map((content) => ({ kind: 'content', content })));
  });

  it('handles chunked delivery (split across reads)', async () => {
    const client = generateKeypair();
    const cipherHex = await encryptForStream('streamed', client.privateKey, client.pubKeyHex);

    const events = [
      JSON.stringify({ choices: [{ delta: { content: cipherHex } }] }),
      '[DONE]',
    ];

    const stream = createChunkedSSEStream(events);
    const decoded = await collectEvents(stream, client.privateKey);

    expect(decoded).toEqual([{ kind: 'content', content: 'streamed' }]);
  });

  it('passes through plaintext content (whitespace tokens)', async () => {
    const client = generateKeypair();

    const events = [
      JSON.stringify({ choices: [{ delta: { content: ' ' } }] }),
      JSON.stringify({ choices: [{ delta: { content: '\n' } }] }),
      '[DONE]',
    ];

    const stream = createSSEStream(events);
    const decoded = await collectEvents(stream, client.privateKey);

    expect(decoded).toEqual([
      { kind: 'content', content: ' ' },
      { kind: 'content', content: '\n' },
    ]);
  });

  it('skips events without content', async () => {
    const client = generateKeypair();
    const cipherHex = await encryptForStream('data', client.privateKey, client.pubKeyHex);

    const events = [
      JSON.stringify({ choices: [{ delta: {} }] }),
      JSON.stringify({ choices: [{ delta: { content: cipherHex } }] }),
      JSON.stringify({ choices: [] }),
      '[DONE]',
    ];

    const stream = createSSEStream(events);
    const decoded = await collectEvents(stream, client.privateKey);

    expect(decoded).toEqual([{ kind: 'content', content: 'data' }]);
  });

  it('handles empty stream', async () => {
    const client = generateKeypair();
    const stream = createSSEStream(['[DONE]']);
    const decoded = await collectEvents(stream, client.privateKey);
    expect(decoded).toEqual([]);
  });

  it('yields tool-call deltas unchanged, then the finish reason', async () => {
    const client = generateKeypair();
    const cipherHex = await encryptForStream('Checking.', client.privateKey, client.pubKeyHex);
    const firstCall = {
      index: 0,
      id: 'call_weather',
      type: 'function',
      function: { name: 'get_weather', arguments: '' },
    };
    const argumentDelta = {
      index: 0,
      function: { arguments: '{"city":"Paris"}' },
    };

    const events = [
      JSON.stringify({
        choices: [{ delta: { content: cipherHex }, finish_reason: null }],
      }),
      JSON.stringify({
        choices: [{ delta: { tool_calls: [firstCall] }, finish_reason: null }],
      }),
      JSON.stringify({
        choices: [{ delta: { tool_calls: [argumentDelta] }, finish_reason: null }],
      }),
      JSON.stringify({
        choices: [{ delta: {}, finish_reason: 'tool_calls' }],
      }),
      '[DONE]',
    ];

    const decoded = await collectEvents(createSSEStream(events), client.privateKey);

    expect(decoded).toEqual([
      { kind: 'content', content: 'Checking.' },
      { kind: 'tool_calls', tool_calls: [firstCall] },
      { kind: 'tool_calls', tool_calls: [argumentDelta] },
      { kind: 'finish', finish_reason: 'tool_calls' },
    ]);
  });

  it('keeps content, tool calls, and finish_reason from one SSE event in that order', async () => {
    const client = generateKeypair();
    const call = {
      index: 0,
      id: 'call_1',
      type: 'function',
      function: { name: 'lookup', arguments: '{}' },
    };
    const sseEvent = JSON.stringify({
      choices: [
        {
          delta: { content: ' ', tool_calls: [call] },
          finish_reason: 'length',
        },
      ],
    });

    const decoded = await collectEvents(createSSEStream([sseEvent, '[DONE]']), client.privateKey);

    expect(decoded).toEqual([
      { kind: 'content', content: ' ' },
      { kind: 'tool_calls', tool_calls: [call] },
      { kind: 'finish', finish_reason: 'length' },
    ]);
  });

  describe('fails closed', () => {
    const contentEvent = (content: unknown) => JSON.stringify({ choices: [{ delta: { content } }] });

    /** Reads until the stream throws, keeping what was yielded before that. */
    async function readUntilError(
      stream: ReadableStream<Uint8Array>,
      privateKey: Uint8Array,
      allowPlaintext?: boolean
    ): Promise<{ events: DecryptedStreamEvent[]; error: unknown }> {
      const events: DecryptedStreamEvent[] = [];
      try {
        for await (const event of decryptSSEStream(stream, privateKey, allowPlaintext)) {
          events.push(event);
        }
      } catch (error) {
        return { events, error };
      }
      return { events, error: undefined };
    }

    function rawStream(text: string): ReadableStream<Uint8Array> {
      return new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(text));
          controller.close();
        },
      });
    }

    it('throws when the server switches to plaintext, without yielding it', async () => {
      const client = generateKeypair();
      const cipher = await encryptForStream('Hello', client.privateKey, client.pubKeyHex);
      const { events, error } = await readUntilError(
        createSSEStream([contentEvent(cipher), contentEvent('plain'), '[DONE]']),
        client.privateKey
      );
      expect(events).toEqual([{ kind: 'content', content: 'Hello' }]);
      expect(String(error)).toContain('unencrypted content');
    });

    it('returns plaintext when the caller opts in', async () => {
      const client = generateKeypair();
      const { events, error } = await readUntilError(
        createSSEStream([contentEvent('plain'), '[DONE]']),
        client.privateKey,
        true
      );
      expect(error).toBeUndefined();
      expect(events).toEqual([{ kind: 'content', content: 'plain' }]);
    });

    it('throws on content that is not a string', async () => {
      const client = generateKeypair();
      const { error } = await readUntilError(
        createSSEStream([contentEvent([{ type: 'text', text: 'plain' }]), '[DONE]']),
        client.privateKey
      );
      expect(error).toBeInstanceOf(TypeError);
    });

    it('throws on a failed authentication tag', async () => {
      const client = generateKeypair();
      const cipher = await encryptForStream('Hello', client.privateKey, client.pubKeyHex);
      const tampered = cipher.slice(0, -1) + (cipher.endsWith('0') ? '1' : '0');
      const { error } = await readUntilError(
        createSSEStream([contentEvent(tampered), '[DONE]']),
        client.privateKey
      );
      expect(String(error)).toContain('E2EE decryption failed');
    });

    it('decrypts events that omit the space after "data:"', async () => {
      const client = generateKeypair();
      const cipher = await encryptForStream('Hello', client.privateKey, client.pubKeyHex);
      const { events, error } = await readUntilError(
        rawStream(`data:${contentEvent(cipher)}\n\ndata:[DONE]\n\n`),
        client.privateKey
      );
      expect(error).toBeUndefined();
      expect(events).toEqual([{ kind: 'content', content: 'Hello' }]);
    });

    it('ignores comments, other SSE fields, and empty data lines', async () => {
      const client = generateKeypair();
      const { events, error } = await readUntilError(
        rawStream(': keep-alive\r\n\r\nevent: ping\r\ndata:\r\n\r\ndata: [DONE]\r\n\r\n'),
        client.privateKey
      );
      expect(error).toBeUndefined();
      expect(events).toEqual([]);
    });

    it('accepts [DONE] without a trailing newline', async () => {
      const client = generateKeypair();
      const { error } = await readUntilError(rawStream('data: [DONE]'), client.privateKey);
      expect(error).toBeUndefined();
    });

    it.each(['{"choices":[{', '"text"', '[]', 'null'])('throws on malformed event %s', async (event) => {
      const client = generateKeypair();
      const { error } = await readUntilError(createSSEStream([event, '[DONE]']), client.privateKey);
      expect(String(error)).toContain('malformed event');
    });

    it('throws when the stream ends without [DONE]', async () => {
      const client = generateKeypair();
      const cipher = await encryptForStream('Hello', client.privateKey, client.pubKeyHex);
      const { events, error } = await readUntilError(
        rawStream(`data: ${contentEvent(cipher)}`),
        client.privateKey
      );
      expect(events).toEqual([{ kind: 'content', content: 'Hello' }]);
      expect(String(error)).toContain('truncated');
      expect(String(error)).not.toContain('[DONE]');
    });

    it('throws a VeniceStreamError for an error event', async () => {
      const client = generateKeypair();
      const reported = { message: 'timed out', type: 'api_error', code: 'stream_inactivity_timeout' };
      const { error } = await readUntilError(
        createSSEStream([JSON.stringify({ error: reported }), '[DONE]']),
        client.privateKey
      );
      expect(error).toBeInstanceOf(VeniceStreamError);
      expect(error).toMatchObject({
        message: 'Venice stream reported an error: timed out',
        code: 'stream_inactivity_timeout',
        type: 'api_error',
        error: reported,
      });
    });

    it('reports error events that carry a string or no details', async () => {
      const client = generateKeypair();
      const text = await readUntilError(createSSEStream(['{"error":"busy"}']), client.privateKey);
      expect(String(text.error)).toContain('busy');
      const empty = await readUntilError(createSSEStream(['{"error":{}}']), client.privateKey);
      expect(String(empty.error)).toContain('unknown error');
    });

    it('cancels the upstream response when it stops reading early', async () => {
      const client = generateKeypair();
      let cancelled = false;
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(`data: ${contentEvent('plain')}\n\n`));
        },
        cancel() {
          cancelled = true;
        },
      });
      const { error } = await readUntilError(stream, client.privateKey);
      expect(String(error)).toContain('unencrypted content');
      expect(cancelled).toBe(true);
    });
  });

  it('does not treat a null finish_reason as a terminal event', async () => {
    const client = generateKeypair();
    const events = [
      JSON.stringify({ choices: [{ delta: {}, finish_reason: null }] }),
      JSON.stringify({ choices: [{ finish_reason: 'stop' }] }),
      '[DONE]',
    ];

    const decoded = await collectEvents(createSSEStream(events), client.privateKey);
    expect(decoded).toEqual([{ kind: 'finish', finish_reason: 'stop' }]);
  });

  it('throws when an unterminated SSE line exceeds the buffer cap', async () => {
    const client = generateKeypair();
    const huge = `data: ${'a'.repeat(16 * 1024 * 1024 + 1)}`;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(huge));
        controller.close();
      },
    });
    await expect(collectEvents(stream, client.privateKey)).rejects.toThrow(
      'maximum SSE line buffer size'
    );
  });
});
