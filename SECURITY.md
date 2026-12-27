# Security Policy

`@axlabs/venice-e2ee` is maintained by [AxLabs](https://axlabs.com).

## Reporting a Vulnerability

If you discover a security vulnerability, please report it privately via
[GitHub Security Advisories](https://github.com/AxLabs/venice-e2ee/security/advisories/new).

Do **not** open a public issue for security vulnerabilities.

We aim to acknowledge receipt within 48 hours and to release a fix within
7 days for critical issues.

## Scope

In scope for security reports:

- ECDH key exchange (secp256k1)
- HKDF-SHA256 key derivation
- AES-256-GCM encryption/decryption
- TDX attestation parsing and binding checks
- Per-chunk streaming decryption
- Session management and key zeroization

## Trust model and known limitations

This library implements Venice AI's E2EE protocol. Users should understand the
guarantees it does — and does not — provide:

- **Level 1 binding checks (default).** The library parses the TDX quote and
  verifies that the client nonce and the signing key's Ethereum address appear
  in `REPORTDATA`, and it rejects debug-mode TEEs. These checks confirm that
  fields inside a quote match client-supplied values, but on their own they do
  **not** prove the quote was issued by genuine Intel hardware. Always pair them
  with the DCAP verifier when a strong trust guarantee is required.
- **Full DCAP verification (optional).** Inject a verifier via
  `createVeniceE2EE({ dcapVerifier })` to validate the PCK certificate chain,
  quote signatures, certificate revocation, and TCB level. Out-of-date, revoked
  and unknown TCB statuses are rejected.
- **Code-measurement allowlisting is optional.** Measurements are reported on
  the attestation result. Callers with trusted expected values can enforce
  `expectedMeasurements`; that policy requires successful DCAP verification.
- **GPU attestation is optional.** An injected `gpuVerifier` checks
  `nvidia_payload` against NVIDIA. A shared nonce does not prove the GPU and
  the TDX quote came from the same machine.
- **Unencrypted responses are rejected.** Response content that is not encrypted
  throws, unless `allowPlaintextResponses` is set. Whitespace-only chunks are
  accepted in the clear because they carry no model output.
- **Responses are encrypted, but their sender is not proven.** Each chunk is
  encrypted to the client's public key with a fresh ephemeral key that the
  attested signing key does not sign. The client's public key travels in a
  request header, so Venice or anyone who can alter the traffic can produce
  chunks that decrypt correctly. Chunks are not numbered either, so they can be
  dropped, reordered, or replayed within a session. Fixing this needs a protocol
  change by Venice.
- **Tool-call metadata is plaintext.** Tool names, JSON schemas, call ids, and
  arguments are not part of the encrypted `content` channel — the enclave chat
  template reads them as JSON. Prompts and tool-result bodies are encrypted.
  `delta.tool_calls` in a response is forwarded without any check, so treat it as
  unauthenticated input before running a tool.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full verification design.
