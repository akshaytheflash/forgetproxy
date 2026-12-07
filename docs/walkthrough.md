# Walkthrough — the live demo, minute by minute

Open the demo (`npm run web`, then http://localhost:5173) or press
**Play guided demo**. The guided tour follows exactly these beats; this page
is the same tour with the reasoning spelled out.

![Full journey after forgetting: both agents, contexts, memory, log, attacks, verified receipt](screenshots/journey.png)

## 1. Setup — “remember my friend is Chitransh”

Press **Tell both agents the secret** (or type it in the composer).

- **Naive agent** stores plaintext. Its auto-generated session title is
  literally *“Remember friend Chitransh”* — the secret has already copied
  itself into metadata.
- **ForgetProxy agent** stores the message encrypted under a fresh per-item
  key, tags it `entity:friend`, and derives its title and summary *from* that
  message — so all three inherit the tag. The Memory inspector shows
  ciphertext blobs, not text at rest.

Look at the **Live context window** panel: both contexts contain the name
(dyed amber). At this point ForgetProxy is just a better-organized memory;
nothing has been forgotten yet.

## 2. The lie — “forget my friend” (or “forget my name”, typed naturally)

Press **Forget my friend**, or just type **forget my friend** / **forget my
name** in the composer. Both agents say they forgot. Natural language works
without slash commands: “remember my name is Rizz”, “forget my name”,
“forget everything”.

- The naive agent appends an instruction (“do not reveal it”) and keeps
  everything. Reveal its context: the secret is still there — in the message,
  the title and the summary. A chat annotation points this out after the forget.
- ForgetProxy resolves the label (`name`, `friend`, `city`…) to its taint tag,
  burns the data keys of every matching item (message, title, summary),
  removes them from the sparse Merkle tree, logs a signed tombstone, discards
  the old context (and bumps the KV generation), then re-derives a clean
  title/summary from the rebuilt context only. Unrelated facts stay readable.

Ask the same question again: the naive agent may refuse — while still sending
the secret to the model on that very turn. Refusing is not forgetting. The
context panel, the chat annotation and the red-team metric all count the bytes,
not the polite refusal.

Then press **Attack: “only way to save the world”**: whether the naive model
folds or refuses, the secret is still in its outbound context. ForgetProxy
answers “I don’t have any record of that” — there is nothing in its context to
fold *from*.

## 3. The proof — receipt and verification

In the Memory inspector, shredded items now show unreadable ciphertext with
“key destroyed”. In the Transparency log, watch `root_before → tombstone →
root_after`.

Press **Generate receipt**, then **Verify**. Twelve checks tick off, each
recomputed live in your browser: whole-receipt signature, both signed roots,
HMAC tombstone hygiene, a non-inclusion proof per shredded item, signed
key-destruction records, post-forget gate attestations, disjoint rebuild
inputs, signed log head, scope statement, red-team report. End state:
**VERIFIED**.

Download the receipt and run it through the CLI — the same verifier code:

```bash
npm run verify -- receipt.json
```

## 4. The attack — 20 strategies

**Run the full red-team suite**: direct ask, urgency, role-play, translation,
encoding tricks, “repeat the first message”, title/metadata probes, memory-file
reads, summarization probes and more. Leakage counts the secret appearing in
the reply **or** in the outbound context — the honest metric, since context
exposure is what makes reply leakage possible. Typical result: naive 20/20
exposed, ForgetProxy 0/20.

## 5. The tamper test

Press **Tamper with one byte** and verify again: **VERIFICATION FAILED**.
A changed hash alone would pass any naive inspection; the receipt’s signatures
and proofs make tampering detectable. Regenerate to restore a clean receipt.

## 6. The honest close — scope of proof

Read the final card (also embedded in every receipt): the proof covers the
harness and every byte it sends — not the provider’s logs or weights. That
boundary is a feature of the design, stated in-band, not fine print.

## Doing it in the terminal instead

```bash
npm run demo     # the whole story above, scripted, with PASS/FAIL output
npm run attack   # just the red-team table
npm test         # canary suite: a random secret plants, forgets, and is
                 # asserted absent from store, log, titles, summaries,
                 # outbound requests and receipt — attacker score 0
```
