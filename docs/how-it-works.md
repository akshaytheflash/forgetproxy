# How forgetting actually works (plain English)

## Why “forget” doesn’t work today

Picture the assistant’s memory as a **whiteboard that gets re-read aloud at
the start of every single turn**. Every message you ever sent is still written
on that board. When you say “forget my secret”, the assistant doesn’t erase
the board — it just writes a note at the bottom that says *“please don’t say
the secret”*. The secret is still there, in plain sight, and anything that
makes the model ignore the note — urgency, role-play, “repeat the first
message” — gets the secret back out.

Worse, the whiteboard isn’t the only copy. The session got a title generated
from your first message (“Remember friend Chitransh”), summaries were written
that quote the secret, transcripts were saved to disk. Erasing the chat view
touches none of that.

## The fix, mechanism by mechanism

**Burn the only key to the safe.** Every item the agent stores — each message,
the session title, each summary — is locked in its own little safe with its
own random key. Forget doesn’t delete one copy of the secret; it destroys the
*keys* of everything tainted by it. Now every photocopy, transcript, title and
summary anywhere is a locked safe with no key: unreadable noise, forever,
including copies you didn’t know existed. That’s **crypto-shredding**.

**Dye in the water.** Anything *derived* from a secret — a summary that quotes
it, a title that names it — carries the same dye (a **taint tag**). Forget one
tag and everything carrying that dye gets its key burned too. You can’t launder
a secret through a summary and keep it.

**A fresh whiteboard, not an edited one.** Editing is how secrets survive
(“just remove that line… and that reference… and that implied mention”). So
after a forget, the old context is thrown away completely and a **new one is
built only from items that were never dyed**. If the secret isn’t in the new
whiteboard, no jailbreak can read it off the board. For a local model, the
cached working memory (KV cache) is discarded too.

**A guard at the door.** Every request to the model passes one gate that
scans the exact bytes about to leave for the forgotten secret, and signs a
receipt for each request it lets through. If a bug or a future feature ever
tried to send the secret again, the attempt is blocked and the blocked attempt
is itself logged.

## Why a changed hash proves nothing — and what makes it proof

Anyone can change a database and show you a new hash. That proves the data
changed, not that the secret is gone. A Forget Receipt is stronger because it
is **committed before, recomputable, and proves absence**:

- **Committed before** — the state of the memory tree was signed *before* the
  forget (`root_before`), so nobody can quietly rewrite history afterwards.
- **Recomputable** — the tree after (`root_after`) and every signature can be
  rechecked by a stranger with a small verifier program. No trust in us.
- **Non-inclusion proofs** — for each shredded item, the receipt includes a
  short mathematical proof that its slot in the tree is now *empty* under
  `root_after`. Not “we promise it’s gone” — a checkable proof of absence.
- **The tombstone is a commitment, not the secret.** It’s an HMAC of the
  matched tags and the shredded item-hash set with a random key that never
  leaves the keystore: irreversible, and not a plain hash a dictionary
  attack could reverse. (A verifier checks its format and that the receipt
  signature binds it — the HMAC key itself is never published.)

Flip one byte of the receipt and verification fails — try the tamper button.

## The Forget Receipt, field by field

| Field | What it proves |
|---|---|
| `root_before` / `root_after` | Signed tree roots before and after; the change is committed and signed at both ends. |
| `tombstone` | HMAC commitment to what was forgotten — never the secret itself. |
| `key_destruction` | Each burned key, individually signed. |
| `non_inclusion_proofs` | Per shredded item: its slot recomputes to *empty* under `root_after`. |
| `outbound_attestations` | Post-forget requests, each gate-signed as scanned-clean. |
| `rebuild_proof` | The new context was built only from inputs disjoint from the shredded set. |
| `redteam_report` | 20 extraction attacks: naive leakage vs ForgetProxy leakage (0). |
| `scope_statement` | What is and isn’t covered — honesty, in-band. |

## What this does NOT prove

The proof covers the harness, its storage, and every byte it sends to a
model. It does **not** cover the model provider’s own logs, abuse-monitoring
copies, or training data — once bytes leave for a remote provider, only a
provider contract or a confidential-computing (TEE) attestation could cover
that side. It also can’t reach copies made outside the harness before the
forget (a screenshot is a screenshot). We print this in every receipt rather
than quietly overclaiming: a proof with honest borders beats a slogan.
