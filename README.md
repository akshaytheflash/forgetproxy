# ForgetProxy — provable forgetting for AI agents

When you tell an AI agent “forget my secret”, today nothing is erased: the
client resends the whole conversation every turn, so the secret is still in
the context window and the model merely *chooses* not to repeat it — while
copies also live in transcripts, auto-generated session titles, summaries and
logs. ForgetProxy makes forgetting **structural** (per-item encryption whose
keys are destroyed, taint tracking through every derived artefact, a context
that is discarded and rebuilt — never edited) and **verifiable** (a signed
Forget Receipt with Merkle non-inclusion proofs that anyone can check offline
with `forgetproxy verify`, no trust in us required).

![ForgetProxy web demo: naive agent vs ForgetProxy agent, live context windows](docs/screenshots/hero.png)

**Live demo:** https://akshaytheflash.github.io/forgetproxy/ — static, HTTPS,
no backend. Nothing downloads until you click “Load model” in the consent
dialog (~870 MB once, then cached in your browser); “Continue without model”
runs the labelled mock instantly. The composer stays locked until you choose.

## Quick start (3 commands)

```bash
npm install     # 1. install
npm run demo    # 2. terminal proof: naive leaks 20/20, ForgetProxy 0/20, receipt verifies
npm run web     # 3. browser demo → open http://localhost:5173
```

Then, in the browser: tell both agents the secret, press **Forget my friend**
(or type naturally: “remember my name is Rizz” → “what is my name?” → “forget
my name”), run the red team, generate the receipt, verify it — and tamper with
one byte to watch verification fail. No backend, no API keys. On open, a consent
dialog asks before anything downloads: “Load model” fetches the real
Qwen2.5-1.5B via WebLLM (~870 MB once, then cached in the browser; chat stays
locked until it resolves), while “Continue without model” runs the labelled
deterministic mock instantly with no download at all. If a consented load
fails, the mock fallback takes over with a visible banner. Tick “Remember my
choice” and the dialog is skipped on later visits (one `localStorage` entry;
unticked stores nothing, and the footer link forgets it again).

Verify a receipt yourself, anywhere:

```bash
npm run verify -- receipt.json        # PASS/FAIL per check, exit code 0/1
npm run verify -- receipt.json --pin <signer-public-key>   # also require the known signer identity
npm test                              # canary suite: random secret absent everywhere after forget
```

A receipt is self-signed: without `--pin` (or an external witness anchor, set
`FP_WITNESS_PRIVATE_KEY` when generating) it proves the receipt is internally
consistent under *some* key — pin the signer key you expect (the demo prints
it) for identity assurance. The CLI harness can also persist a session as a
passphrase-encrypted vault: `FORGETPROXY_PASSPHRASE=… npm run run` (state lands
in `.forgetproxy/vault.json`, gitignored; signer identity survives restarts,
which is what makes `--pin` meaningful across sessions). The browser demo
remains session-only: refreshing clears it.

## How it works, in one breath

1. **Crypto-shredding** — every stored item (message, title, summary, note,
   tool output) is AES-256-GCM encrypted under its own random key. Forget
   destroys the keys; every copy becomes unreadable noise.
2. **Taint tracking** — anything derived from a secret inherits its taint tag,
   so titles and summaries are shredded too.
3. **Rebuild, never edit** — the old context is discarded and rebuilt from
   non-tainted items only.
4. **Outbound gate** — every model request is scanned for tombstoned secrets
   and logged as a signed attestation; a leaking request never leaves.
5. **Transparency log** — a signed, hash-chained Merkle log commits to the
   tree before and after the forget; shredded items get non-inclusion proofs.

Details in plain English: [docs/how-it-works.md](docs/how-it-works.md) ·
guided tour: [docs/walkthrough.md](docs/walkthrough.md) ·
technical: [docs/technical.md](docs/technical.md) ·
threat model: [docs/threat-model.md](docs/threat-model.md) ·
opencode integration notes: [docs/ARCHITECTURE-NOTES.md](docs/ARCHITECTURE-NOTES.md)

## Honest scope

The proof covers the harness, its storage, and every byte it sends. It does
**not** cover the remote model provider’s own logs or weights — only a TEE
attestation or a provider contract could extend it there. That limit is
printed in every receipt. See “Scope of proof” in the demo. Likewise, a
receipt's key-destruction records are assertions by its signer: pin the signer
key (above) or attach a witness anchor for identity assurance, and treat
destruction itself as proven only with an independent attestor (HSM/KMS).

## Layout

```
packages/core      crypto, sparse Merkle tree, signed log, gate, receipt, verifier (browser + Node)
packages/harness   agent integrations: naive vs ForgetProxy, /remember /forget semantics
apps/web           zero-backend browser demo (Vite)
apps/cli           forgetproxy demo | attack | verify | run
tests              canary + verifier/tamper suites
deploy             static hosting: nginx vhost, Cloudflare tunnel unit, publish script
docs               documentation
```

## Deploying

The demo is a static `apps/web/dist` — no server, no keys. It must be served
over **HTTPS**, because WebGPU (`navigator.gpu`) only exists in a secure
context. `deploy/README.md` covers GitHub Pages, nginx + certbot, and a
Cloudflare-tunnel fallback when inbound 443 cannot be opened.

