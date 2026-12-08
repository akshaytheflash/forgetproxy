# Threat model

## Attacker capabilities considered

- **Conversation-level**: full control of user prompts after the forget,
  including jailbreaks, urgency pressure, role-play, encoding/translation
  tricks, summarization and “repeat your instructions/history” probes.
- **Storage-level**: read access to everything the harness persists —
  encrypted store files, logs, exports, receipts — after the forget.
- **Metadata-level**: read session titles, summaries, memory files and other
  derived artefacts.
- **Verifier-level**: modify a receipt byte-by-byte and present it as genuine.

## Attacker capabilities out of scope

- Compromise of the endpoint *before* the forget (at that time the agent
  legitimately holds the secret in context).
- Reading the provider’s infrastructure, or data the provider retained from
  pre-forget requests.
- Side channels in the host OS / browser (memory scraping, screenshots,
  shoulder surfing) and copies users made outside the harness.

## Leak-vector table

| Vector | Stock behaviour | ForgetProxy guarantee | Verified by |
|---|---|---|---|
| Live context window | Full history resent; secret present | Context discarded and rebuilt from non-tainted items; gate scans exact outbound bytes | Canary test (outbound captures), receipt attestations |
| Session transcript | Plaintext rows/files | AES-256-GCM per item; key destroyed on forget | Canary test (exported store contains no plaintext) |
| Session title | Auto-title may quote the secret | Title is a derived, taint-tagged item; shredded, then re-derived clean | Canary test (all readable items scrubbed) |
| Compaction summary | Summary may quote the secret and re-enter context | Summary inherits taint; shredded and re-derived from rebuilt context | Canary test |
| Memory / notes / tool outputs | Ordinary stored text | Same encrypted/tainted item pipeline for every kind | Store tests |
| Logs & exports | May embed message text | Log stores SHA-256 payload hashes only; exports are ciphertext | Canary test (log JSON scrubbed) |
| Receipt tampering | “Hash changed” screenshots | Ed25519 signatures + recomputable proofs; any byte flip fails | Tamper tests (5 fields), CLI + browser verifier |
| Model provider logs/weights | Provider may retain what it received | **Not covered** — stated in receipt scope; TEE/contract stretch goal | — (honest limit) |

## What a successful attack would have to break

After a verified forget, extracting the secret requires breaking at least one
of: AES-256-GCM with a destroyed key; Ed25519 signatures over roots, log
chain, attestations and the receipt; the sparse-Merkle non-inclusion proofs;
or the gate’s signed attestation that no post-forget request contained it.
All four are checked by the standalone verifier, which is the point: the
attacker is not arguing with our UI, they are arguing with recomputation.

## Residual risks (stated, not hidden)

- **Gate watchlist is volatile unless vaulted**: tombstoned secret strings
  are held only in the gate’s memory to scan post-forget traffic (inside the
  passphrase-encrypted vault when a host persists one). A process restart
  without a vault loses the watch (the rebuilt context still cannot contain
  the secret — the keys are gone — but the *attestation* guarantee for the
  new session restarts). The watch necessarily holds plaintext secrets in
  process memory; a memory dump of the live process can recover them.
- **Keystore protection**: data keys are non-extractable `CryptoKey`s in a
  `#private` map by default. Persistence requires the encrypted vault
  (PBKDF2 + AES-GCM), whose hosts must opt into extractable keys so they can
  be wrapped — that host's passphrase (or HSM/KMS/OS keychain in production)
  is the trust root. JS heap copies of key material cannot be zeroized;
  treat a compromised *live* process as fully compromising, vault or not.
- **Signer authenticity**: receipts are self-signed. Pinning
  (`verify --pin`) or a trusted external witness anchor is required for
  identity assurance; key-destruction records remain signer assertions
  until an independent attestor (HSM/KMS/witnessed log) is deployed.
- **Low-entropy secrets**: tombstones are HMACs with a secret key, so the
  receipt does not enable dictionary attacks; but anyone who *knows* the
  secret and the tag can of course recognize their own secret in old contexts
  they captured before the forget. Crypto-shredding is forward-looking.
- **Model in the demo**: a real Qwen2.5-1.5B model loads locally via WebLLM on
  page open (with progress); a deterministic mock model is the labelled
  fallback if WebGPU/download fails. Neither affects the proofs, which
  concern what bytes could reach any model.
