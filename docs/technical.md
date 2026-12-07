# Technical documentation

## Architecture

```mermaid
flowchart LR
  U[User] --> H[Harness<br/>packages/harness]
  H --> S[Encrypted store<br/>per-item AES-256-GCM]
  H --> T[Taint tags<br/>derived items inherit]
  H --> C[Context builder<br/>rebuild, never edit]
  C --> G[Outbound gate<br/>scan exact bytes]
  G --> M{{Model<br/>mock / WebLLM / provider}}
  S --> L[Transparency log<br/>hash-chained, signed roots]
  G --> L
  H --> R[Forget Receipt]
  L --> R
  R --> V[Verifier<br/>CLI + browser, same code]
  S -. keys .-> K[Keystore<br/>destroy = shred]
  H -.-> K
```

One TypeScript core (`packages/core`) is shared verbatim by the Node CLI and
the browser demo. Crypto primitives: Web Crypto (AES-256-GCM, HMAC-SHA-256)
plus `@noble/hashes` / `@noble/ed25519` for synchronous SHA-256 and Ed25519
signatures identical in both runtimes.

## Core mechanisms

**Encrypted items & crypto-shredding** (`crypto.ts`, `store.ts`). Each item
(message, title, summary, note, tool output) gets a random 256-bit data key
and a random IV; the item ID is bound as GCM additional data. The persisted
form is `{idHash, kind, keyIdHash, iv, ciphertext, taintTags, derivedFrom}` —
no plaintext, and no data keys (the keystore is a separate component; in
production it sits behind a master key in an OS keychain/HSM). Forget deletes
keys; decryption then fails by construction, for every copy, everywhere.

**Taint tracking** (`store.ts:derive`). Derived items union the tags of their
sources. Title/summary generation in the harness goes through `derive()`, so
auto-generated artefacts cannot launder a secret.

**Context rebuild** (`store.ts:buildContext`). After a forget the cached
context is discarded wholesale and rebuilt by decrypting only items with no
excluded tag and a live key. The harness bumps a KV-generation counter to
model cache invalidation for local models. Rebuild is all-or-nothing: there
is no “remove the secret substring” path anywhere in the code.

**Outbound gate** (`gate.ts`). The single choke point for model requests.
At forget time, secret values move into the gate’s volatile tombstone watch
(memory only, never persisted). Every send scans the exact outbound text
(exact + alphanumeric-normalized matching), appends `{requestHash, scan}`
to the log, and returns a signed attestation bound to the log sequence.
A hit throws and the transport is never invoked.

**Sparse Merkle tree** (`merkle.ts`). Depth-20 tree; slot = first 20 bits of
SHA-256(itemID) (item IDs are random 128-bit, so slots leak nothing). Empty
slots use a precomputed zero-hash chain, enabling non-inclusion proofs:
20 sibling hashes recomputing the empty leaf to the committed root.

**Transparency log** (`log.ts`). Append-only events
`{seq, type, at, payloadHash, prevHash, hash}`; payloads are hashed, never
stored raw. After every event the current Merkle root is Ed25519-signed and
chained to the previous checkpoint signature (Certificate-Transparency shape).

## The Forget Receipt

Signed JSON (`receipt.ts`): `root_before`, `root_after` (previously signed
checkpoints), `tombstone` (HMAC commitment under a store-local key that never
appears in the receipt), `key_destruction` records (individually signed),
`non_inclusion_proofs`, `outbound_attestations`, `rebuild_proof` (context
hash + input/shredded item-hash sets), `redteam_report`, `logHead`, and
`scope_statement`. The whole document is Ed25519-signed; the embedded public
key is all a verifier needs.

## Verification algorithm (`verify.ts`)

1. Verify the whole-receipt signature under the embedded public key.
2. Verify `root_before` / `root_after` checkpoint signatures and that the
   roots differ.
3. Check tombstone format: 64-hex HMAC, not a plain hash of any matched tag.
4. Replay every non-inclusion proof against `root_after` (empty-leaf path).
5. Verify each key-destruction record signature.
6. Verify each post-forget attestation: signature, `scan: clean`, timestamp
   after the tombstone, request hash ≠ tombstone commitment.
7. Check rebuild inputs ∩ shredded items = ∅.
8. Verify the signed log head; check the scope statement is present and
   names the provider exclusion; check the red-team report shows 0 leakage.

Any single-byte change breaks the whole-receipt signature and, for most
fields, an individual check as well. The verifier is a pure function of the
receipt object — identical in CLI and browser.

## Integration with opencode

`docs/ARCHITECTURE-NOTES.md` maps the five minimal patch points in the
current opencode monorepo (context assembly in
`core/src/session/runner/to-llm-message.ts`, persistence in
`session/sql.ts`/`store.ts`, title generation in `session/title.ts`,
compaction in `session/compaction.ts`, model requests in
`session/model-request.ts`/`runner/model.ts`, plus plugin commands via
`packages/plugin`). This repo implements those same points as
`packages/harness` (plugin-shaped middleware + standalone agent loop) so the
mechanisms are real and tested today; upstreaming into a fork is then a
mechanical port, documented honestly rather than claimed as done.

## Data formats

- **Store export** (`exportState()`): JSON with ciphertext items, log events
  and checkpoints; safe to scan for plaintext (the canary suite does).
- **Receipt**: see fields above; contains hashes/signatures/proofs only.
- **Attestation**: `{requestHash, scan:"clean", at, seq, signature}`.

## Limitations & stretch goals

- Provider-side retention is out of scope (see scope statement). Stretch:
  TEE attestation chaining (bind the provider’s enclave measurement to the
  receipt), or a provider-side deletion certificate verified against the
  same log.
- ZK proof of non-containment (prove a committed context lacks the secret
  without revealing other items) — the rebuild-proof sets are the
  transparent version of that statement.
- Fuzzy/embedding-based gate scanning beyond exact+normalized matching.
- Persistent encrypted keystore with master-key wrapping; multi-device key
  escrow; configurable Merkle depth for very large stores.
