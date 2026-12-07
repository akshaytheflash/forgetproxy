# PRODUCT.md — ForgetProxy

> Impeccable `init`, inferred from the explicit brief in `SPEC.md`
> (no interview was run; assumptions are labelled). Update after Phase 6 critique.

## Who it's for
Hackathon judges and technical evaluators opening a URL with no setup, plus
developers who want to verify a forgetting claim themselves with a CLI.

## What it is
A proof that an AI agent actually forgot something: per-item encryption with
crypto-shredding, taint tracking through every derived artefact, a rebuilt
(not edited) context, a scanned outbound gate, and a signed Forget Receipt
anyone can verify offline. The web demo runs fully in the browser — no
backend, no API keys, mock model by default with an optional local model.

## Primary job of the UI (Mode: Persuade, with Operate surfaces inside)
In three minutes, make a skeptical judge *convinced* — by showing the secret
still sitting in the naive agent's context and title, then watching it become
structurally unreachable in ForgetProxy, with every green check computed live.

## Visual world (chosen by user, Phase 1)
**Forensic evidence desk.** Dark lab/report aesthetic: evidence-bag labelling,
exhibit numbers, mono-spaced hashes, tamper-evident seals, one "taint dye"
accent colour that follows the secret wherever it spreads. Light mode is a
paper dossier rendition of the same system. No generic SaaS gradients, no
default component-library look.

## Hard constraints from the brief
- No fake proofs: every PASS must come from real computation in `packages/core`.
- Never overclaim: scope-of-proof honesty is a feature, displayed prominently.
- Demo reliability above ambition: mock model fallback must always work.
- Keyboard accessible, responsive, no placeholder/lorem copy.
