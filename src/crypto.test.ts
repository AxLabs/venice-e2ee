import { describe, it, expect } from 'vitest';
import {
  generateKeypair,
  deriveAESKey,
  encryptMessage,
  decryptChunk,
  toHex,
  fromHex,
} from './crypto.js';

describe('hex utilities', () => {
  it('roundtrips bytes through hex', () => {
    const bytes = new Uint8Array([0, 1, 127, 128, 255]);
    expect(fromHex(toHex(bytes))).toEqual(bytes);
  });

  it.each(['0g', '1z', 'ff 1', 'zz'])('rejects malformed hex %s', (value) => {
    expect(() => fromHex(value)).toThrow('Invalid hex character');
  });

  it('handles empty input', () => {
    expect(toHex(new Uint8Array(0))).toBe('');
    expect(fromHex('')).toEqual(new Uint8Array(0));
  });
});

describe('key generation', () => {
  it('generates valid secp256k1 keypair', () => {
    const kp = generateKeypair();
    expect(kp.privateKey).toBeInstanceOf(Uint8Array);
    expect(kp.privateKey.length).toBe(32);
    expect(kp.publicKey).toBeInstanceOf(Uint8Array);
    expect(kp.publicKey.length).toBe(65); // uncompressed
    expect(kp.publicKey[0]).toBe(0x04); // uncompressed prefix
    expect(kp.pubKeyHex).toHaveLength(130); // 65 bytes * 2 hex chars
  });

  it('generates unique keypairs', () => {
    const a = generateKeypair();
    const b = generateKeypair();
    expect(a.pubKeyHex).not.toBe(b.pubKeyHex);
  });
});

describe('AES key derivation', () => {
  it('derives identical keys from both sides of ECDH', async () => {
    const alice = generateKeypair();
    const bob = generateKeypair();

    // Alice derives key using Bob's public key
    const aliceKey = await deriveAESKey(alice.privateKey, bob.pubKeyHex);
    // Bob derives key using Alice's public key
    const bobKey = await deriveAESKey(bob.privateKey, alice.pubKeyHex);

    // Both should produce working encrypt/decrypt — verify by encrypting
    // with one and decrypting with the other
    const plaintext = 'ECDH symmetry test';
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aliceKey,
      new TextEncoder().encode(plaintext)
    );
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      bobKey,
      ct
    );
    expect(new TextDecoder().decode(pt)).toBe(plaintext);
  });
});

describe('encrypt/decrypt roundtrip', () => {
  it('client encrypts, server decrypts', async () => {
    const client = generateKeypair();
    const server = generateKeypair();

    // Client derives AES key with server's public key
    const clientAES = await deriveAESKey(client.privateKey, server.pubKeyHex);

    // Client encrypts message
    const plaintext = 'Hello, Venice TEE!';
    const cipherHex = await encryptMessage(
      clientAES,
      client.publicKey,
      plaintext
    );

    // Ciphertext format: hex(pubKey65 + nonce12 + ciphertext)
    expect(cipherHex.length).toBeGreaterThan(154); // (65+12)*2 = 154 min

    // Server decrypts — decryptChunk extracts embedded client pubkey,
    // does ECDH(server_priv, client_pub) which equals ECDH(client_priv, server_pub)
    const decrypted = await decryptChunk(server.privateKey, cipherHex);
    expect(decrypted).toBe(plaintext);
  });

  it('server response chunks (per-chunk ephemeral keys)', async () => {
    const client = generateKeypair();

    // Server generates ephemeral keypair per response chunk
    const serverEphemeral = generateKeypair();

    // Server derives AES key using (server_ephemeral_priv, client_pub)
    const serverAES = await deriveAESKey(
      serverEphemeral.privateKey,
      client.pubKeyHex
    );

    // Server encrypts response chunk
    const responseText = 'The answer is 42.';
    const responseCipherHex = await encryptMessage(
      serverAES,
      serverEphemeral.publicKey,
      responseText
    );

    // Client decrypts using their private key
    const decrypted = await decryptChunk(client.privateKey, responseCipherHex);
    expect(decrypted).toBe(responseText);
  });

  it('handles multiple chunks with different ephemeral keys', async () => {
    const client = generateKeypair();
    const chunks = ['chunk one', 'chunk two', 'chunk three'];

    for (const chunk of chunks) {
      // Each chunk gets a fresh server ephemeral keypair
      const serverEphemeral = generateKeypair();
      const serverAES = await deriveAESKey(
        serverEphemeral.privateKey,
        client.pubKeyHex
      );
      const cipherHex = await encryptMessage(
        serverAES,
        serverEphemeral.publicKey,
        chunk
      );
      const decrypted = await decryptChunk(client.privateKey, cipherHex);
      expect(decrypted).toBe(chunk);
    }
  });
});

describe('decryptChunk on unencrypted content', () => {
  const unencrypted: Array<[string, string]> = [
    ['short text', 'hello'],
    ['long text', 'plain model output. '.repeat(20)],
    ['short hex', 'deadbeef'],
    ['hex one byte shorter than an empty message', '04' + 'a'.repeat(182)],
    ['hex without an EC point prefix', '05' + 'a'.repeat(198)],
    ['hex of odd length', '04' + 'a'.repeat(199)],
    ['text padded with whitespace', '  hi\n'],
  ];

  it.each(unencrypted)('rejects %s', async (_name, content) => {
    const kp = generateKeypair();
    await expect(decryptChunk(kp.privateKey, content)).rejects.toThrow('unencrypted content');
  });

  it.each(unencrypted)('returns %s when plaintext is allowed', async (_name, content) => {
    const kp = generateKeypair();
    expect(await decryptChunk(kp.privateKey, content, true)).toBe(content);
  });

  it.each(['', ' ', '   ', '\n', '\r\n\t'])('accepts whitespace %j', async (content) => {
    const kp = generateKeypair();
    expect(await decryptChunk(kp.privateKey, content)).toBe(content);
  });

  it('does not put the content in the error message', async () => {
    const kp = generateKeypair();
    const error = await decryptChunk(kp.privateKey, 'private answer').catch((e: unknown) => e);
    expect(String(error)).not.toContain('private answer');
  });

  it('rejects content that is not a string', async () => {
    const kp = generateKeypair();
    await expect(
      decryptChunk(kp.privateKey, [{ text: 'hi' }] as unknown as string)
    ).rejects.toThrow(TypeError);
  });

  it('decrypts an encrypted empty message, the shortest valid chunk', async () => {
    const client = generateKeypair();
    const server = generateKeypair();
    const key = await deriveAESKey(server.privateKey, client.pubKeyHex);
    const chunk = await encryptMessage(key, server.publicKey, '');
    expect(chunk).toHaveLength(186);
    expect(await decryptChunk(client.privateKey, chunk)).toBe('');
  });

  it('still rejects a failed authentication tag when plaintext is allowed', async () => {
    const client = generateKeypair();
    const server = generateKeypair();
    const key = await deriveAESKey(server.privateKey, client.pubKeyHex);
    const chunk = await encryptMessage(key, server.publicKey, 'secret');
    const tampered = chunk.slice(0, -1) + (chunk.endsWith('0') ? '1' : '0');
    await expect(decryptChunk(client.privateKey, tampered, true)).rejects.toThrow();
  });

  it('derives AES keys from 0x-prefixed and 128-char uncompressed public keys', async () => {
    const alice = generateKeypair();
    const bob = generateKeypair();
    const k1 = await deriveAESKey(alice.privateKey, `0x${bob.pubKeyHex}`);
    const k2 = await deriveAESKey(alice.privateKey, bob.pubKeyHex.slice(2));
    const ct1 = await encryptMessage(k1, alice.publicKey, 'via 0x');
    const ct2 = await encryptMessage(k2, alice.publicKey, 'via 128-hex');
    expect(await decryptChunk(bob.privateKey, ct1)).toBe('via 0x');
    expect(await decryptChunk(bob.privateKey, ct2)).toBe('via 128-hex');
  });

  it('rejects invalid client public key bytes in encryptMessage', async () => {
    const alice = generateKeypair();
    const bob = generateKeypair();
    const key = await deriveAESKey(alice.privateKey, bob.pubKeyHex);
    await expect(encryptMessage(key, new Uint8Array(33), 'hello')).rejects.toThrow(
      /65 uncompressed bytes/
    );
  });
});
