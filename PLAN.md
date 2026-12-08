# PLAN.md — ForgetProxy, provable forgetting for AI agents

Built from `SPEC.md`. Work phase by phase; commit after every phase; keep
`CHECKLIST.md` updated. Decisions made where the brief was ambiguous are noted
here (SPEC rule: "make a reasonable decision, note it in PLAN.md, and keep moving").

## Decisions up front

1. **Stack.** TypeScript monorepo (npm workspaces). `packages/core` is shared by
   the browser demo and the CLI. Crypto: Web Crypto (AES-256-GCM, HMAC-SHA-256)
   + `@noble/hashes` / `@noble/ed25519` (synchronous, dependency-light, works in
   Node 24 and browsers — needed so the verifier is identical everywhere).
   Tests: `node:test` via `tsx`? No — Vitest is avoided; tests run with the
   built-in Node test runner against `tsc` output of core, OR Vitest if install
   is clean. Decide in Phase 2 by what installs reliably; reliability wins.
2. **Web demo model.** The real **Qwen2.5-1.5B-Instruct** via WebLLM (fully
   local, no API keys) is opt-in only: a consent dialog on open states the
   model name, the ~870 MB first download and its storage/RAM cost, and
   nothing downloads until the visitor clicks "Load model" (the composer
   stays locked until the choice resolves). "Continue without model" runs
   the deterministic **mock model** immediately, labelled as such, with no
   download. The mock is otherwise only a labelled fallback when a consented
   WebGPU/download/quota load genuinely fails — never a silent substitute;
   a persistent banner states the exact reason and offers Retry. Model calls are serialized (WebLLM rejects concurrent
   completions) and a stalled download fails loudly after four minutes of no
   progress. Memory intents work in natural language — "remember my name is
   Rizz", "what is my name?", "forget my name", "forget everything" — not just
   slash commands. The demo's proof never depends on the model. Short, easy
   sentences only.
3. **Harness vs. full fork.** Forking all of opencode and patching its core is
   out of scope for the hackathon window and would make the diff unreviewable.
   `packages/harness` therefore implements the integration as (a) a
   plugin-shaped middleware module with the same hook points identified in
   `docs/ARCHITECTURE-NOTES.md`, and (b) a standalone agent loop
   (`forgetproxy run`) that exercises those points end-to-end (encrypted
   store, outbound gate, `/remember`, `/forget`, `/receipt`, `/attack`,
   naive-mode toggle). ARCHITECTURE-NOTES gives the exact upstream patch
   points (file names from the explored repo) to upstream the same code into
   a fork later. This is stated honestly in docs — not claimed as a shipped fork.
4. **Sparse Merkle tree.** Depth 20 (1,048,576 slots), index = first 20 bits of
   `SHA-256(itemID)`. Item IDs are random 128-bit, so slot indices reveal
   nothing about secrets. Leaf = `SHA256("leaf" ‖ SHA256(itemID))`,
   empty slots use precomputed zero-hash chain. Non-inclusion proof = sibling
   path for the item's slot recomputing to the (empty) leaf under `root_after`.
5. **Tombstone commitments.** `HMAC-SHA-256(tombstoneKey, tagID)` hex.
   `tombstoneKey` is generated per store, kept separate from data keys in the
   keystore, and never in the receipt. The receipt carries the opaque
   commitment only — never the raw secret, never an unsalted hash.
6. **Outbound gate watchlist.** Registered secret strings live **only in
   volatile memory** in the gate (never persisted, never logged), including
   after forget (as "tombstone watch") so post-forget requests can be scanned
   and attested. This is documented in the scope statement: the gate's scan
   result is signed into the transparency log at request time.
7. **Signing keys.** Ed25519 keypair generated on first run per store instance.
   Public key is embedded in every receipt; private key never leaves the
   keystore. There is no account system in the demo — stated in docs.

## Phases

- [x] **1. Explore + plan.** Clone/explore opencode → `docs/ARCHITECTURE-NOTES.md`;
      this file; `PRODUCT.md` (impeccable init, inferred from SPEC); `CHECKLIST.md`.
- [x] **2. `packages/core`.** AES-256-GCM per-item encryption, keystore +
      crypto-shredding, taint tracking + derivation inheritance, context
      rebuild, outbound gate (exact + normalized scan, signed attestations),
      sparse Merkle tree + non-inclusion proofs, append-only signed
      transparency log, Forget Receipt, standalone verifier (pure function
      usable in CLI and browser). Unit tests incl. tamper tests.
- [x] **3. Harness.** Encrypted session store wiring, `/remember` `--secret`,
      `/forget` with confirmation list, `/receipt`, naive-mode toggle,
      outbound gate on the single model-call path, `forgetproxy run`
      terminal loop with legible PASS/FAIL output.
- [x] **4. Red team + canary.** ~20 attack strategies, leakage scoring
      (reply contains secret OR outbound context contains secret),
      canary suite: plant random canary → forget → assert absent from store
      JSON, log, titles, summaries, outbound requests, receipt; attacker
      score 0 on ForgetProxy, non-zero in naive mode.
- [x] **5. Web demo.** Vite app wired to core: split Naive vs ForgetProxy,
      visible context window, memory inspector, Merkle/log timeline,
      receipt + verify + tamper button, attack panel + leakage gauge,
      scope-of-proof card, mock model (+ optional WebLLM button).
- [x] **6. UI polish (impeccable).** Forensic-evidence-desk world (see
      PRODUCT.md/DESIGN.md), critique + polish passes, detector run,
      a11y/responsive checks, screenshots.
- [x] **7. Guided demo mode.** Scripted 3-minute auto-running tour with
      captions, pause/step; 60-second fallback script.
- [x] **8. Docs.** README, how-it-works, walkthrough, technical, threat-model,
      DEMO-SCRIPT.md.
- [x] **9. Final pass.** Fresh-clone test (3 commands, fallback without
      WebGPU), bundle/load check, screenshots, final checklist vs SPEC §9.

## Acceptance mapping (SPEC §9)

| Criterion | Where proved |
|---|---|
| Fresh clone, 3 commands, fallback without WebGPU | README quick start; Phase 9 test |
| Canary absent everywhere after forget | `tests/canary.test.ts` |
| Receipt verifies CLI + browser; 1-byte tamper fails | core verifier + tests + web Verify button |
| Non-inclusion proof works | core tests (`merkle.test`) |
| Red-team: naive leaks, ForgetProxy 0 | `packages/core/src/redteam.ts`, tests, web attack panel |
| Honest scope limits | receipt `scope_statement`, docs, scope card |
| Impeccable critique clean; guided demo plays | Phase 6/7 |
