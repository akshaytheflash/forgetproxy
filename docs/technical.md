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
and a random IV; the item ID is bound as GCM additional data. Keys are held
as non-extractable `CryptoKey` objects in a `#private` map — raw key material
is not readable as a JS property. (Hosts that persist a vault opt into
extractable keys, solely so they can be wrapped into the encrypted vault.)
The persisted form is `{idHash, kind, keyIdHash, iv, ciphertext, taintTags, derivedFrom}` —
no plaintext, and no data keys (the keystore is a separate component; in
production it sits behind a master key in an OS keychain/HSM). Forget deletes
keys; decryption then fails by construction, for every copy, everywhere.
Persistence is a passphrase-encrypted vault (`exportVault`/`importVault`:
PBKDF2 + AES-GCM): signer identity, data keys, gate watch, and log survive
restarts inside it — and nowhere else. The CLI `run` mode uses it when
`FORGETPROXY_PASSPHRASE` is set; the browser demo is session-only by design.

**Taint tracking** (`store.ts:derive`). Derived items union the tags of their
sources. Title/summary generation in the harness goes through `derive()`, so
auto-generated artefacts cannot launder a secret.

**Context rebuild** (`store.ts:buildContext`). After a forget the cached
context is discarded wholesale and rebuilt by decrypting only items with no
excluded tag and a live key. The harness bumps a KV-generation counter to
model cache invalidation for local models. Rebuild is all-or-nothing: there
is no “remove the secret substring” path anywhere in the code.

**Outbound gate** (`gate.ts`). The single choke point for model requests.
At forget time, secret values move into the gate’s tombstone watch (memory
only, except inside the encrypted vault). Every send scans the exact outbound
text — exact, alphanumeric-normalized, leet-decoded, and encoded-variant
(base64/hex/reversed) matching — and only after the transport succeeds
appends `{requestHash, scan}` to the log and returns a signed attestation
bound to the log sequence. A hit throws and the transport is never invoked.
Secrets with normalized length < 4 are refused (watching "sk"/"red" would
substring-block innocent words). Known limit: paraphrase/translation/initials
evade any string scanner; the structural guarantee (rebuilt context cannot
contain shredded items) does not depend on the gate.

**Sparse Merkle tree** (`merkle.ts`). Depth-48 tree; slot = first 48 bits of
SHA-256(itemID) (item IDs are random 128-bit, so slots leak nothing; 48 bits
stays exact in a JS number). A slot collision throws instead of overwriting
an existing leaf. Empty slots use a precomputed zero-hash chain, enabling
non-inclusion proofs: 48 sibling hashes recomputing the empty leaf to the
committed root. Node hashes are cached along inserted/removed paths, so
root/proof costs stay near O(depth · path) rather than rescanning all leaves.

**Transparency log** (`log.ts`). Append-only events
`{seq, type, at, payloadHash, prevHash, hash}`; payloads are hashed, never
stored raw. After every event the current Merkle root is Ed25519-signed and
chained to the previous checkpoint signature (Certificate-Transparency shape).

## The Forget Receipt

Signed JSON (`receipt.ts`): `root_before`, `root_after` (previously signed
checkpoints), `checkpointChain` (every signed checkpoint between them, so
the linkage root_before→root_after is itself verifiable), `tombstone` (HMAC
commitment over the matched tags and shredded item-hash set, under a
store-local key that never appears in the receipt), `key_destruction`
records (individually signed), `non_inclusion_proofs`,
`outbound_attestations`, `rebuild_proof` (context hash + input/shredded
item-hash sets), `redteam_report`, `logHead`, `scope_statement`, and an
optional `externalAnchor` (independent witness signature over the receipt
signature, roots, and log head). The whole document is Ed25519-signed.
Honest boundary: the embedded key alone proves internal consistency.
Supply `--pin <publicKey>` (or trust-anchor options in the API) to also
require the signer/witness identities you pinned out-of-band.

## Verification algorithm (`verify.ts`)

1. Verify the whole-receipt signature under the embedded public key (and,
   if `--pin` is supplied, that this is the pinned signer).
2. Verify `root_before` / `root_after` checkpoint signatures, that the roots
   differ, and that `checkpointChain` links them with consecutive seqs,
   chained `prevCheckpoint`s, and chained signatures, terminating exactly
   at `root_after`; check `root_before.seq < tombstone.atSeq ≤ root_after.seq`.
3. Check tombstone format: 64-hex HMAC, not a plain hash of any matched tag.
4. Replay every non-inclusion proof against `root_after` (empty-leaf path),
   and require proofs = key-destruction items = rebuild shredded set.
5. Verify each key-destruction record signature.
6. Verify each post-forget attestation: signature, `scan: clean`, seq and
   timestamp after the tombstone.
7. Check rebuild inputs ∩ shredded items = ∅ (context text is not in the
   receipt, so its hash is format-checked only — stated, not hidden).
8. Verify the signed log head; check the structured scope statement names
   the provider exclusion; require a present, internally consistent
   red-team report with 0 ForgetProxy leakage; verify the external anchor
   signature if present (required if a trusted witness key is supplied).
Malformed receipts return FAIL — the verifier never throws on input.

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
- Fuzzy/embedding-based gate scanning beyond exact+normalized+encoded
  matching (paraphrase evasion is a known scanner limit; see gate above).
- Multi-device key escrow; bucketed Merkle leaves for adversarial slot
  collisions at extreme scale (today: fail-closed throw); deploying a real
  external witness/transparency-log anchor (the receipt format already
  carries one — operations, not code, are missing).
