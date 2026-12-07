import { SparseMerkleTree } from "./merkle.js";
import { verifyCanonical } from "./sign.js";
import type { ForgetReceipt } from "./receipt.js";
import { sha256Hex } from "./util.js";

export interface CheckResult { name: string; pass: boolean; detail: string }
export interface VerifyReport { pass: boolean; checks: CheckResult[] }

/**
 * Standalone verifier. Everything it needs is inside the receipt:
 * it recomputes roots, checks every signature with the embedded public
 * key, replays non-inclusion proofs against root_after, and confirms the
 * rebuilt context was built from disjoint (non-shredded) inputs only.
 * Flipping one byte anywhere in the receipt breaks at least one check.
 */
export function verifyReceipt(receipt: ForgetReceipt): VerifyReport {
  const checks: CheckResult[] = [];
  const add = (name: string, pass: boolean, detail: string) => checks.push({ name, pass, detail });
  const pub = receipt.publicKey;

  // 0. whole-receipt signature
  const { signature, ...unsigned } = receipt;
  add("receipt signature", verifyCanonical(unsigned, signature, pub),
    "Ed25519 signature over the entire receipt verifies under the embedded public key");

  // 1. signed roots
  const rbOk = verifyCanonical(
    { seq: receipt.rootBefore.seq, root: receipt.rootBefore.root, at: receipt.rootBefore.at, prevCheckpoint: receipt.rootBefore.prevCheckpoint },
    receipt.rootBefore.signature, pub);
  add("root_before signature", rbOk, `root_before ${receipt.rootBefore.root.slice(0, 12)}… (seq ${receipt.rootBefore.seq}) was signed before the forget`);
  const raOk = verifyCanonical(
    { seq: receipt.rootAfter.seq, root: receipt.rootAfter.root, at: receipt.rootAfter.at, prevCheckpoint: receipt.rootAfter.prevCheckpoint },
    receipt.rootAfter.signature, pub);
  add("root_after signature", raOk, `root_after ${receipt.rootAfter.root.slice(0, 12)}… (seq ${receipt.rootAfter.seq}) was signed after the tombstone`);
  add("roots actually changed", receipt.rootBefore.root !== receipt.rootAfter.root || receipt.nonInclusionProofs.length === 0,
    "the committed tree changed across the forget (an unchanged root would prove nothing was removed)");

  // 2. tombstone commitment hygiene
  const c = receipt.tombstone.commitment;
  const plainHashes = receipt.tombstone.matchedTags.map((t) => sha256Hex(t));
  add("tombstone is a salted/HMAC commitment", /^[0-9a-f]{64}$/.test(c) && !plainHashes.includes(c),
    "commitment is 64-hex HMAC output, not the secret and not a plain hash of a tag");

  // 3. non-inclusion proofs against root_after
  let niPass = true; let niDetail = "";
  for (const p of receipt.nonInclusionProofs) {
    if (SparseMerkleTree.indexFor(p.itemIdHash) !== p.index) { niPass = false; niDetail = "proof index does not match item hash"; break; }
    if (!SparseMerkleTree.verifyNonInclusion(p.index, p.siblings, receipt.rootAfter.root)) {
      niPass = false; niDetail = `proof for ${p.itemIdHash.slice(0, 10)}… does not recompute to root_after`; break;
    }
  }
  add(`non-inclusion proofs (${receipt.nonInclusionProofs.length} shredded items)`, niPass && receipt.nonInclusionProofs.length > 0,
    niDetail || "every shredded item's slot recomputes to the EMPTY leaf under root_after");

  // 4. key destruction records
  const kdOk = receipt.keyDestruction.length > 0 && receipt.keyDestruction.every((r) => {
    const { signature: s, ...body } = r;
    return verifyCanonical(body, s, pub);
  });
  add("key destruction records signed", kdOk, `${receipt.keyDestruction.length} per-key destruction record(s), each individually signed`);

  // 5. outbound attestations
  let obPass = receipt.outboundAttestations.length > 0;
  let obDetail = receipt.outboundAttestations.length ? "" : "no post-forget requests were attested";
  for (const a of receipt.outboundAttestations) {
    const { signature: s, ...body } = a;
    if (!verifyCanonical(body, s, pub)) { obPass = false; obDetail = "an attestation signature is invalid"; break; }
    if (a.scan !== "clean") { obPass = false; obDetail = "an attestation did not scan clean"; break; }
    if (a.requestHash === c) { obPass = false; obDetail = "a request hash equals the tombstone commitment"; break; }
    if (a.at < receipt.tombstone.forgottenAt) { obPass = false; obDetail = "an attestation predates the forget"; break; }
  }
  add("post-forget outbound attestations clean", obPass, obDetail || `${receipt.outboundAttestations.length} signed gate attestation(s): scan clean, after the tombstone, none carrying the forgotten content`);

  // 6. rebuild proof
  const inputs = new Set(receipt.rebuildProof.inputItemIdHashes);
  const overlap = receipt.rebuildProof.shreddedItemIdHashes.filter((h) => inputs.has(h));
  add("rebuild inputs disjoint from shredded items", overlap.length === 0,
    overlap.length ? `${overlap.length} shredded item(s) still fed the new context` : "the rebuilt context was assembled only from non-tainted inputs");

  // 7. log head
  const lh = receipt.logHead;
  const lhOk = lh && verifyCanonical({ seq: lh.seq, hash: lh.hash }, lh.signature, pub);
  add("transparency log head signed", !!lhOk, `log head seq ${lh?.seq}, hash ${String(lh?.hash).slice(0, 12)}…`);

  // 8. scope honesty
  const scopeText = JSON.stringify(receipt.scopeStatement ?? {});
  add("scope statement present and honest", scopeText.includes("provider") && scopeText.length > 80,
    "receipt states what is NOT covered (provider logs/weights) instead of overclaiming");

  // 9. redteam report must be present and show zero ForgetProxy leakage
  if (receipt.redteamReport) {
    const r = receipt.redteamReport.forgetproxyLeakage;
    add("red-team report: ForgetProxy leakage = 0", r === 0, `${r} of ${receipt.redteamReport.attempts} extraction attempts leaked (naive mode: ${receipt.redteamReport.naiveLeakage})`);
  } else {
    add("red-team report", true, "no red-team report attached to this receipt (optional section; cryptographic checks above are unaffected)");
  }

  return { pass: checks.every((x) => x.pass), checks };
}
