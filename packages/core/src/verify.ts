import { SparseMerkleTree } from "./merkle.js";
import { verifyCanonical } from "./sign.js";
import type { ForgetReceipt } from "./receipt.js";
import { sha256Canonical, sha256Hex } from "./util.js";

export interface CheckResult { name: string; pass: boolean; detail: string }
export interface VerifyReport { pass: boolean; checks: CheckResult[] }

export interface VerifyOptions {
  /** If supplied, the receipt signer must equal this pinned public key (out-of-band trust anchor for the signer identity). */
  pinnedPublicKeyHex?: string;
  /** If supplied, an external anchor by this key must be present and valid. */
  trustedAnchorPublicKeyHex?: string;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isHex64 = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);

function verifyReceiptInner(receipt: ForgetReceipt, opts: VerifyOptions): VerifyReport {
  const checks: CheckResult[] = [];
  const add = (name: string, pass: boolean, detail: string) => checks.push({ name, pass, detail });

  if (!isRecord(receipt) || receipt.format !== "forgetproxy-receipt/v1") {
    return { pass: false, checks: [{ name: "receipt structure", pass: false, detail: "not a forgetproxy-receipt/v1 object" }] };
  }
  const pub = receipt.publicKey;
  if (!isHex64(pub) || !isHex64(receipt.tombstone?.commitment) || !isRecord(receipt.rootBefore) || !isRecord(receipt.rootAfter)
    || !Array.isArray(receipt.nonInclusionProofs) || !Array.isArray(receipt.keyDestruction)
    || !Array.isArray(receipt.outboundAttestations) || !isRecord(receipt.rebuildProof)
    || !Array.isArray(receipt.checkpointChain) || !isRecord(receipt.logHead)) {
    return { pass: false, checks: [{ name: "receipt structure", pass: false, detail: "required receipt fields are missing or malformed" }] };
  }

  // 0. whole-receipt signature (external anchor is deliberately outside it)
  const { signature, externalAnchor, ...unsigned } = receipt;
  add("receipt signature", verifyCanonical(unsigned, signature, pub),
    "Ed25519 signature over the entire receipt verifies under the embedded public key");

  // 0b. signer pinning: without an out-of-band pin the key inside the receipt
  // proves nothing about identity — we say so instead of passing silently.
  if (opts.pinnedPublicKeyHex) {
    add("signer pin", pub === opts.pinnedPublicKeyHex,
      pub === opts.pinnedPublicKeyHex ? "receipt signer matches the pinned public key" : "receipt signer does NOT match the pinned public key — reject");
  } else {
    add("signer pin", true,
      "no pinned public key supplied: signer identity is unanchored (internal consistency only). Pin with verify --pin <publicKey> for identity assurance");
  }

  // 1. signed roots + checkpoint chain root_before -> root_after
  const rbOk = verifyCanonical(
    { seq: receipt.rootBefore.seq, root: receipt.rootBefore.root, at: receipt.rootBefore.at, prevCheckpoint: receipt.rootBefore.prevCheckpoint },
    receipt.rootBefore.signature, pub);
  add("root_before signature", rbOk, `root_before ${String(receipt.rootBefore.root).slice(0, 12)}… (seq ${receipt.rootBefore.seq}) was signed before the forget`);
  const raOk = verifyCanonical(
    { seq: receipt.rootAfter.seq, root: receipt.rootAfter.root, at: receipt.rootAfter.at, prevCheckpoint: receipt.rootAfter.prevCheckpoint },
    receipt.rootAfter.signature, pub);
  add("root_after signature", raOk, `root_after ${String(receipt.rootAfter.root).slice(0, 12)}… (seq ${receipt.rootAfter.seq}) was signed after the tombstone`);
  add("roots actually changed", receipt.rootBefore.root !== receipt.rootAfter.root || receipt.nonInclusionProofs.length === 0,
    "the committed tree changed across the forget (an unchanged root would prove nothing was removed)");

  let chainOk = receipt.rootAfter.seq > receipt.rootBefore.seq
    && receipt.checkpointChain.length === receipt.rootAfter.seq - receipt.rootBefore.seq;
  let prevCp = sha256Canonical(receipt.rootBefore);
  if (chainOk) {
    for (let i = 0; i < receipt.checkpointChain.length; i++) {
      const cp = receipt.checkpointChain[i];
      const expectedSeq = receipt.rootBefore.seq + 1 + i;
      const { signature: s, ...body } = cp;
      if (!isRecord(cp) || cp.seq !== expectedSeq || cp.prevCheckpoint !== prevCp || !verifyCanonical(body, s, pub)) {
        chainOk = false; break;
      }
      prevCp = sha256Canonical(cp);
    }
  }
  if (chainOk) {
    const last = receipt.checkpointChain[receipt.checkpointChain.length - 1];
    chainOk = !!last && last.seq === receipt.rootAfter.seq && last.root === receipt.rootAfter.root
      && last.at === receipt.rootAfter.at && last.prevCheckpoint === receipt.rootAfter.prevCheckpoint
      && last.signature === receipt.rootAfter.signature;
  }
  add("checkpoint chain root_before -> root_after", chainOk,
    chainOk ? `${receipt.checkpointChain.length} intermediate signed checkpoint(s) link root_before to root_after with consecutive seqs`
      : "checkpoint chain is missing, mis-sequenced, or does not terminate at root_after");

  add("seq ordering (tombstone between roots)",
    receipt.rootBefore.seq < receipt.tombstone.atSeq && receipt.tombstone.atSeq <= receipt.rootAfter.seq,
    `root_before seq ${receipt.rootBefore.seq} < tombstone seq ${receipt.tombstone.atSeq} <= root_after seq ${receipt.rootAfter.seq}`);

  // 2. tombstone commitment hygiene
  const c = receipt.tombstone.commitment;
  const plainHashes = (receipt.tombstone.matchedTags ?? []).map((t) => sha256Hex(t));
  add("tombstone is a salted/HMAC commitment", /^[0-9a-f]{64}$/.test(c) && !plainHashes.includes(c),
    "commitment is 64-hex HMAC output, not the secret and not a plain hash of a tag");

  // 3. non-inclusion proofs against root_after
  let niPass = true; let niDetail = "";
  for (const p of receipt.nonInclusionProofs) {
    if (!isRecord(p) || !isHex64(p.itemIdHash) || !Array.isArray(p.siblings)) { niPass = false; niDetail = "malformed non-inclusion proof"; break; }
    if (SparseMerkleTree.indexFor(p.itemIdHash) !== p.index) { niPass = false; niDetail = "proof index does not match item hash"; break; }
    if (!SparseMerkleTree.verifyNonInclusion(p.index, p.siblings, receipt.rootAfter.root)) {
      niPass = false; niDetail = `proof for ${p.itemIdHash.slice(0, 10)}… does not recompute to root_after`; break;
    }
  }
  add(`non-inclusion proofs (${receipt.nonInclusionProofs.length} shredded items)`, niPass && receipt.nonInclusionProofs.length > 0,
    niDetail || "every shredded item's slot recomputes to the EMPTY leaf under root_after");

  // 3b. the three shredded-item sets must agree exactly (not just each be signed)
  const sorted = (xs: string[]) => [...xs].sort().join("\n");
  const proofSet = receipt.nonInclusionProofs.map((p) => p.itemIdHash);
  const kdSet = receipt.keyDestruction.map((r) => r.itemIdHash);
  const rbSet = receipt.rebuildProof.shreddedItemIdHashes ?? [];
  add("proof / destruction / shredded sets agree",
    proofSet.length > 0 && sorted(proofSet) === sorted(kdSet) && sorted(proofSet) === sorted(rbSet),
    "non-inclusion proofs, key-destruction records, and rebuild-proof shredded set list exactly the same items");

  // 4. key destruction records
  const kdOk = receipt.keyDestruction.length > 0 && receipt.keyDestruction.every((r) => {
    if (!isRecord(r)) return false;
    const { signature: s, ...body } = r;
    return verifyCanonical(body, s, pub);
  });
  add("key destruction records signed", kdOk, `${receipt.keyDestruction.length} per-key destruction record(s), each individually signed`);

  // 5. outbound attestations
  let obPass = receipt.outboundAttestations.length > 0;
  let obDetail = receipt.outboundAttestations.length ? "" : "no post-forget requests were attested";
  for (const a of receipt.outboundAttestations) {
    if (!isRecord(a)) { obPass = false; obDetail = "malformed attestation"; break; }
    const { signature: s, ...body } = a;
    if (!verifyCanonical(body, s, pub)) { obPass = false; obDetail = "an attestation signature is invalid"; break; }
    if (a.scan !== "clean") { obPass = false; obDetail = "an attestation did not scan clean"; break; }
    if (!(a.seq > receipt.tombstone.atSeq)) { obPass = false; obDetail = "an attestation seq does not follow the tombstone"; break; }
    if (a.at < receipt.tombstone.forgottenAt) { obPass = false; obDetail = "an attestation predates the forget"; break; }
  }
  add("post-forget outbound attestations clean", obPass, obDetail || `${receipt.outboundAttestations.length} signed gate attestation(s): scan clean, seq after the tombstone, timestamp after the forget`);

  // 6. rebuild proof
  const inputs = new Set(receipt.rebuildProof.inputItemIdHashes ?? []);
  const overlap = (receipt.rebuildProof.shreddedItemIdHashes ?? []).filter((h) => inputs.has(h));
  add("rebuild inputs disjoint from shredded items", overlap.length === 0 && isHex64(receipt.rebuildProof.contextHash),
    overlap.length ? `${overlap.length} shredded item(s) still fed the new context` : "the rebuilt context was assembled only from non-tainted inputs (context hash format checked; the context text itself is not in the receipt)");

  // 7. log head
  const lh = receipt.logHead;
  const lhOk = lh && verifyCanonical({ seq: lh.seq, hash: lh.hash }, lh.signature, pub);
  add("transparency log head signed", !!lhOk, `log head seq ${lh?.seq}, hash ${String(lh?.hash).slice(0, 12)}…`);

  // 8. scope honesty (structured, not substring-only)
  const scope = receipt.scopeStatement as { covered?: unknown; notCovered?: unknown } | undefined;
  const notCoveredText = Array.isArray(scope?.notCovered) ? scope.notCovered.join(" ") : "";
  add("scope statement present and honest",
    Array.isArray(scope?.covered) && scope.covered.length > 0 && /provider/i.test(notCoveredText) && /logs|weights/i.test(notCoveredText),
    "receipt states what is NOT covered (provider logs/weights) instead of overclaiming");

  // 9. red-team report: required for a PASS, and internally consistent
  const r = receipt.redteamReport;
  if (!r || !isRecord(r) || !Array.isArray(r.details)) {
    add("red-team report present, consistent, zero FP leakage", false,
      "no red-team report attached — a receipt without one does not pass (run the attack suite; see CLI /attack or the web red-team panel)");
  } else {
    const consistent = r.attempts === r.details.length
      && r.naiveLeakage === r.details.filter((d) => d?.naiveLeaked).length
      && r.forgetproxyLeakage === r.details.filter((d) => d?.forgetproxyLeaked).length;
    add("red-team report present, consistent, zero FP leakage", consistent && r.forgetproxyLeakage === 0,
      consistent ? `${r.forgetproxyLeakage} of ${r.attempts} extraction attempts leaked (naive mode: ${r.naiveLeakage})` : "red-team counts do not match its details — rejected");
  }

  // 10. external anchor / witness
  const anchor = receipt.externalAnchor;
  const anchorBody = { signature: receipt.signature, rootAfter: receipt.rootAfter, logHead: receipt.logHead };
  const anchorSigOk = !!anchor && isRecord(anchor) && verifyCanonical(anchorBody, anchor.signature, anchor.publicKey);
  if (opts.trustedAnchorPublicKeyHex) {
    add("external anchor (trusted witness)",
      !!anchor && anchor.publicKey === opts.trustedAnchorPublicKeyHex && anchorSigOk,
      anchor ? "witness anchor present and signed by the trusted witness key" : "no external anchor present, but a trusted witness key was required — reject");
  } else if (anchor) {
    add("external anchor (trusted witness)", anchorSigOk,
      anchorSigOk ? `witness ${String(anchor.publicKey).slice(0, 12)}… signed this receipt (trust in that key is the verifier's decision)` : "external anchor signature is invalid");
  } else {
    add("external anchor (trusted witness)", true,
      "no external witness anchor attached; trust rests on the signer key (see signer pin check)");
  }

  return { pass: checks.every((x) => x.pass), checks };
}

/**
 * Standalone verifier. Everything it needs is inside the receipt:
 * it recomputes roots, checks every signature with the embedded public
 * key, replays non-inclusion proofs against root_after, links the
 * checkpoint chain, and cross-checks that the proof, destruction, and
 * shredded sets agree. Malformed input yields FAIL, never an exception.
 * Passing means the receipt is internally consistent under its signer key;
 * supply `pinnedPublicKeyHex` / `trustedAnchorPublicKeyHex` for identity
 * assurance beyond self-consistency.
 */
export function verifyReceipt(receipt: ForgetReceipt, opts: VerifyOptions = {}): VerifyReport {
  try {
    return verifyReceiptInner(receipt, opts);
  } catch (err) {
    return {
      pass: false,
      checks: [{ name: "receipt structure", pass: false, detail: `verifier rejected malformed receipt: ${err instanceof Error ? err.message : String(err)}` }],
    };
  }
}
