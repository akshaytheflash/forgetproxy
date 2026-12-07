# ARCHITECTURE-NOTES.md — opencode leak vectors (exploration)

Explored: `github.com/anomalyco/opencode` at commit `fafbb19`
("docs(app): bring the dock Lab pages up to date with the New question UI"),
sparse checkout of `packages/core`, `packages/server`, `packages/plugin`,
`packages/sdk/js`, on 2026-12-07. Note: the repo has been restructured into a
large monorepo — there is no longer a single `packages/opencode` app package.
Paths below are from the current tree and will drift; they are the patch
points ForgetProxy needs, not a line-by-line audit.

## Where things live today

| Concern | Location (current tree) | Why it leaks |
|---|---|---|
| Messages built for the LLM | `packages/core/src/session/runner/to-llm-message.ts` (`toLLMMessages`) | The context is re-assembled from stored history every turn. Whatever is in history — including a "forgotten" secret — is sent again. This is the #1 leak vector. |
| Session/message persistence | `packages/core/src/session/sql.ts` (Drizzle SQLite: `SessionTable` `session_v2` incl. `title` column, `SessionMessageTable`), `packages/core/src/session/store.ts` (`SessionStore`) | Transcripts are durable rows. Deleting chat UI state does not touch these rows. |
| Session titles | `packages/core/src/session/title.ts` (`SessionTitle.generate`) | Auto-title feeds the first message (≤2,000 chars) or conversation (≤8,000 chars) to a title agent and stores the result in `session.title`. A first message like *"remember my friend is Chitransh"* produces the title *"Remember friend Chitransh"* — a copy of the secret in metadata that survives any in-chat "forget". |
| Compaction summaries | `packages/core/src/session/compaction.ts` (`SessionCompaction`), persisted via `message-updater.ts` (`session.compaction.*` events → `Compaction.summary`), re-injected by `to-llm-message.ts` | Summaries are derived text that re-enters the context. If the summarizer saw the secret, the summary carries it — and compaction makes it *more* durable, not less. |
| Model request path | `packages/core/src/session/model-request.ts`, `runner/model.ts`, context/model selection in `context.ts` (`selectTitle` etc.) | The single place every provider request is assembled. The right choke point for an outbound gate — but not a plugin hook today. |
| Plugins/hooks | `packages/plugin/src` (promise + effect hosts, `app.ts`, `message.ts`, `storage.ts`, …) | Plugins can observe/extend chat behaviour and persist their own storage, but cannot currently intercept `toLLMMessages`, title generation, or compaction output. Those three need core patch points. |
| Transfers/exports | `packages/core/src/session/transfer.ts` (already contains a `redact(...)` pass for titles/compaction summaries!) | Interesting precedent: the codebase already knows titles and summaries are sensitive enough to redact on export. ForgetProxy generalises this to erasure at rest. |

## Leak-vector table (what "forget" must cover)

| # | Vector | Stock behaviour | ForgetProxy mechanism |
|---|---|---|---|
| 1 | Live context window | Full history resent every turn | Discard + rebuild from non-tainted items only (§3 of SPEC) |
| 2 | Session transcript rows | Plaintext in SQLite | Per-item AES-256-GCM; shred key |
| 3 | Session title | LLM title may quote the secret | Title is a derived item; inherits taint; re-derived after forget |
| 4 | Compaction summary | Summarizer output may quote the secret | Summary is a derived item; inherits taint; re-derived |
| 5 | Memory/markdown/tool outputs | Stored as ordinary parts/files | Every stored item kind is encrypted + taint-tagged at write time |
| 6 | Logs / exports | May contain message text | Log stores hashes/commitments only, never plaintext |
| 7 | Provider-side logs & weights | Out of harness control | **Not covered** — stated in receipt scope; TEE/contract is a stretch goal |

## Minimal integration plan (fork patch points, smallest reviewable diff)

1. `to-llm-message.ts` — build context exclusively through
   `ForgetProxy.buildContext()` (decrypt non-tainted items; shredded items
   are structurally absent). *One function swap.*
2. `title.ts` / `compaction.ts` — wrap generated text with
   `store.derive(...)` so taint is inherited from inputs; after a forget,
   re-derive title/summary from the rebuilt context.
3. `store.ts` / `sql.ts` — persist items via the encrypted store
   (ciphertext + keyId + taint tags) instead of plaintext rows.
4. `model-request.ts` / `runner/model.ts` — route every `LLMRequest` through
   `OutboundGate.send()` (scan exact bytes → signed attestation → log).
5. Plugin surface (`packages/plugin`) — register `/remember`, `/forget`,
   `/receipt`, `/attack` commands; resolution of `/forget <what>` against
   taint tags with a confirmation list happens here.

For the hackathon, `packages/harness` implements exactly these five points as
a self-contained middleware + agent loop (see PLAN.md decision #3), so the
mechanisms are real and testable today; upstreaming is then a mechanical
port of the patch points above.
