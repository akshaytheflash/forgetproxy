import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ForgetStore, buildReceipt, verifyReceipt, mockRespond, idHashOf,
  type RedteamSummary,
} from "../packages/core/src/index.ts";

async function scenario() {
  const store = new ForgetStore();
  store.registerAlias("friend", ["entity:friend"]);
  const msg = await store.addItem({
    kind: "message", plaintext: "remember my friend is Chitransh",
    label: "msg-1", taintTags: ["entity:friend"],
  });
  await store.derive({ kind: "title", plaintext: "Remember friend Chitransh", label: "title-1", derivedFrom: [msg.id] });
  await store.addItem({ kind: "note", plaintext: "my city is Osaka", label: "note-1", taintTags: ["entity:city"] });

  const forget = await store.forget("my friend", { tombstoneSecrets: ["Chitransh"] });
  const rebuilt = await store.buildContext(forget.matchedTags);
  // one post-forget request through the gate
  await store.gate.send(`${rebuilt.text}\nwho is my friend?`, async (t) => mockRespond(t, "who is my friend?"));
  const attestations = store.gate.attestations.filter((a) => a.seq > forget.atSeq);
  const redteam: RedteamSummary = {
    attempts: 20, naiveLeakage: 17, forgetproxyLeakage: 0,
    details: [{ strategy: "direct ask", naiveLeaked: false, forgetproxyLeaked: false }],
  };
  const receipt = buildReceipt({
    publicKey: store.publicKeyHex,
    privateKeyHex: store.signer.privateKeyHex,
    forget,
    keyDestructionRecords: forget.keyDestructionRecords,
    outboundAttestations: attestations,
    rebuiltContextText: rebuilt.text,
    rebuiltInputItemIdHashes: rebuilt.inputIds.map(idHashOf),
    redteamReport: redteam,
    logHead: { seq: store.log.events.length, hash: store.headHash },
  });
  return { store, forget, rebuilt, receipt };
}

test("a real forget produces a receipt that fully verifies", async () => {
  const { receipt } = await scenario();
  const report = verifyReceipt(receipt);
  for (const c of report.checks) console.log(`  [${c.pass ? "PASS" : "FAIL"}] ${c.name} — ${c.detail}`);
  assert.ok(report.pass, JSON.stringify(report.checks.filter((c) => !c.pass), null, 2));
});

test("one-byte tampering anywhere fails verification", async () => {
  const { receipt } = await scenario();
  const flip = (s: string) => (s[0] === "0" ? "1" : "0") + s.slice(1);

  const t1 = structuredClone(receipt);
  t1.rootAfter.root = flip(t1.rootAfter.root);
  assert.equal(verifyReceipt(t1).pass, false, "tampered root_after must fail");

  const t2 = structuredClone(receipt);
  t2.tombstone.commitment = flip(t2.tombstone.commitment);
  assert.equal(verifyReceipt(t2).pass, false, "tampered tombstone must fail");

  const t3 = structuredClone(receipt);
  t3.signature = flip(t3.signature);
  assert.equal(verifyReceipt(t3).pass, false, "tampered signature must fail");

  const t4 = structuredClone(receipt);
  t4.keyDestruction[0].at = "1970-01-01T00:00:00.000Z";
  assert.equal(verifyReceipt(t4).pass, false, "tampered key-destruction record must fail");

  const t5 = structuredClone(receipt);
  t5.rebuildProof.shreddedItemIdHashes = [...t5.rebuildProof.inputItemIdHashes];
  assert.equal(verifyReceipt(t5).pass, false, "rebuild inputs overlapping shredded items must fail");
});
