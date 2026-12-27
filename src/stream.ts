import { decryptChunk } from './crypto.js';
import type { DecryptedStreamEvent, ToolCall } from './types.js';

/**
 * An error Venice reports as a `data: {"error": ...}` event after the stream has
 * started, e.g. `stream_inactivity_timeout`. The HTTP status is already 200 by
 * then, so this event is the only sign that the response failed.
 */
export class VeniceStreamError extends Error {
  readonly code: string | number | null;
  readonly type: string | null;
  /** The `error` value exactly as received. */
  readonly error: unknown;

  constructor(error: unknown) {
    const fields = (error && typeof error === 'object' ? error : {}) as Record<string, unknown>;
    const detail = typeof error === 'string' ? error : fields.message;
    super(
      `Venice stream reported an error: ${typeof detail === 'string' && detail ? detail : 'unknown error'}`
    );
    this.name = 'VeniceStreamError';
    this.code =
      typeof fields.code === 'string' || typeof fields.code === 'number' ? fields.code : null;
    this.type = typeof fields.type === 'string' ? fields.type : null;
    this.error = error;
  }
}

const MAX_LINE_BUFFER_CHARS = 16 * 1024 * 1024; // 16 MiB cap on an unterminated SSE line

/**
 * Parse an SSE stream from Venice's chat completions endpoint and yield
 * structured events. Text in `delta.content` is decrypted. `delta.tool_calls`
 * and a non-null `finish_reason` are forwarded unchanged — tool-call metadata
 * is plaintext by Venice's E2EE rules.
 *
 * Throws instead of ending normally when the response cannot be trusted to be
 * complete and encrypted: plaintext `delta.content` (unless
 * `allowPlaintextResponses` is set), a malformed event, a stream that ends
 * without `data: [DONE]`, an unterminated SSE line over 16 MiB, or an error
 * Venice reports mid-stream. Events already yielded are not withdrawn, so
 * discard partial output when this throws.
 *
 * Usage:
 *   for await (const event of decryptSSEStream(response.body, session.privateKey)) {
 *     if (event.kind === 'content') process.stdout.write(event.content);
 *   }
 */
export async function* decryptSSEStream(
  body: ReadableStream<Uint8Array>,
  privateKey: Uint8Array,
  allowPlaintextResponses = false
): AsyncGenerator<DecryptedStreamEvent> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  // Snapshot the private key so an external session refresh/zeroization cannot
  // break an active stream mid-flight; zeroize this copy in finally.
  const streamKey = new Uint8Array(privateKey);
  let buffer = '';
  let ended = false;

  try {
    while (!ended) {
      const { done, value } = await reader.read();
      ended = done;
      buffer += done ? decoder.decode() : decoder.decode(value, { stream: true });
      if (buffer.length > MAX_LINE_BUFFER_CHARS) {
        throw new Error('Venice stream exceeded maximum SSE line buffer size');
      }
      const lines = buffer.split('\n');
      // At the end of the stream the remainder is the last line, not a partial one.
      buffer = done ? '' : lines.pop()!;

      for (const line of lines) {
        const parsed = await parseDataLine(line, streamKey, allowPlaintextResponses);
        switch (parsed.status) {
          case 'ignore':
            break;
          case 'done':
            return;
          case 'events':
            yield* parsed.events;
            break;
          default: {
            const unexpected: never = parsed;
            throw new Error(`Unhandled SSE parse result: ${JSON.stringify(unexpected)}`);
          }
        }
      }
    }
    // Leave the literal `[DONE]` out of the message: proxies forward it over SSE,
    // where a client that searches for the sentinel would see a normal ending.
    throw new Error('Venice stream ended early; the response is truncated');
  } finally {
    streamKey.fill(0);
    // Stop the upstream response when we leave early; it is not read any further.
    if (!ended) await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}

interface UpstreamChoice {
  delta?: {
    content?: string | null;
    tool_calls?: ToolCall[];
  };
  finish_reason?: string | null;
}

interface UpstreamEvent {
  choices?: UpstreamChoice[];
  error?: unknown;
}

type ParsedLine =
  | { status: 'ignore' }
  | { status: 'done' }
  | { status: 'events'; events: DecryptedStreamEvent[] };

async function parseDataLine(
  line: string,
  privateKey: Uint8Array,
  allowPlaintext: boolean
): Promise<ParsedLine> {
  // The space after `data:` is optional in SSE.
  if (!line.startsWith('data:')) return { status: 'ignore' };
  const data = line.slice('data:'.length).trim();
  if (data === '[DONE]') return { status: 'done' };
  if (!data) return { status: 'ignore' };

  const payload = parseEvent(data);
  if (payload.error !== undefined && payload.error !== null) {
    throw new VeniceStreamError(payload.error);
  }

  const events = await eventsFromPayload(payload, privateKey, allowPlaintext);
  if (events.length === 0) return { status: 'ignore' };
  return { status: 'events', events };
}

/** Parses one event. Skipping a broken one would silently drop the text it carried. */
function parseEvent(data: string): UpstreamEvent {
  let payload: unknown;
  try {
    payload = JSON.parse(data);
  } catch {
    payload = undefined;
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Venice stream contained a malformed event; the response is incomplete');
  }
  return payload as UpstreamEvent;
}

async function eventsFromPayload(
  payload: UpstreamEvent,
  privateKey: Uint8Array,
  allowPlaintext: boolean
): Promise<DecryptedStreamEvent[]> {
  const choice = payload.choices?.[0];
  if (!choice) return [];

  const events: DecryptedStreamEvent[] = [];
  const content = choice.delta?.content;
  if (content !== undefined && content !== null) {
    events.push({
      kind: 'content',
      content: await decryptContent(privateKey, content, allowPlaintext),
    });
  }

  const toolCalls = choice.delta?.tool_calls;
  if (Array.isArray(toolCalls) && toolCalls.length > 0) {
    events.push({ kind: 'tool_calls', tool_calls: toolCalls });
  }

  if (typeof choice.finish_reason === 'string' && choice.finish_reason.length > 0) {
    events.push({ kind: 'finish', finish_reason: choice.finish_reason });
  }

  return events;
}

async function decryptContent(
  privateKey: Uint8Array,
  content: string,
  allowPlaintext: boolean
): Promise<string> {
  try {
    return await decryptChunk(privateKey, content, allowPlaintext);
  } catch (e: unknown) {
    if ((e instanceof DOMException || e instanceof Error) && e.name === 'OperationError') {
      throw new Error(
        'E2EE decryption failed — session may be stale. Clear the session and retry.',
        { cause: e }
      );
    }
    throw e;
  }
}
