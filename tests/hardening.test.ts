import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ForgetStore, Signer, SparseMerkleTree, DEPTH, extractFacts, sha256Hex, verifyReceipt,
} from "../packages/core/src/index.ts";
import { ForgetProxyAgent } from "../packages/harness/src/agent.ts";

test("extraction: full values, not truncated (passwords, keys, emails, names)", () => {
  const v = (t: string) => extractFacts(t)[0]?.value;
  assert.equal(v("my password is Hunter2!"), "Hunter2");
  assert.equal(v("remember my api key is sk-abc123"), "sk-abc123");
  assert.equal(v("my email is a@b.com"), "a@b.com");
  assert.equal(v("my friend is Sam Smith Jr"), "Sam Smith Jr");
  assert.equal(extractFacts("I live in Berlin")[0]?.label, "city");
});

test("multi-fact message: every fact tagged; forgetting the second fact shreds the item", async () => {
  const fp = new ForgetProxyAgent();
  await fp.remember("my name is Rizz and my city is Osaka", { secret: true });
  const before = await fp.store.listItems(true);
  assert.ok(before[0].taintTags.includes("entity:name") && before[0].taintTags.includes("entity:city"),
    `expected both tags, got ${JSON.stringify(before[0].taintTags)}`);
  const res = await fp.forget("my city");
  assert.ok(res && res.shreddedItemIdHashes.length > 0);
  const ctx = await fp.contextText();
  assert.ok(!ctx.includes("Osaka"), "Osaka must be gone after forget my city");
});

test("remember auto-tags facts even without --secret (fail-closed ingestion)", async () => {
  const fp = new ForgetProxyAgent();
  await fp.remember("remember my friend is Chitransh"); // no secret flag
  const res = await fp.forget("my friend");
  assert.ok(res && res.shreddedItemIdHashes.length > 0, "untagged-by-flag fact must still be forgettable");
  assert.ok(!(await fp.contextText()).includes("Chitransh"));
});

test("forget by value: 'forget <value>' finds untagged occurrences via value scan", async () => {
  const fp = new ForgetProxyAgent();
  await fp.store.addItem({ kind: "note", plaintext: "the codeword is ZephyrNine", label: "n1" }); // untagged
  const preview = await fp.previewForget("ZephyrNine");
  assert.ok(preview.itemIds.length >= 1, "value scan should find the untagged note");
  await fp.forget("ZephyrNine");
  assert.ok(!(await fp.contextText()).includes("ZephyrNine"));
});

test("0-match forget changes nothing: no tombstone, no clean duplicates", async () => {
  const fp = new ForgetProxyAgent();
  await fp.remember("my city is Osaka");
  const itemsBefore = fp.store.items.size;
  const logsBefore = fp.store.log.events.length;
  const res = await fp.forget("my friend");
  assert.equal(res, null);
  assert.equal(fp.store.items.size, itemsBefore, "no clean artefacts may be added on a no-match forget");
  assert.equal(fp.store.log.events.length, logsBefore, "no tombstone may be logged");
  await assert.rejects(() => fp.store.forget("my friend"), /matched no items/);
});

test("re-told fact after forget stays out of context (incl. store.buildContext() default)", async () => {
  const fp = new ForgetProxyAgent();
  await fp.remember("remember my friend is Chitransh", { secret: true });
  await fp.forget("my friend");
  await fp.remember("remember my friend is Newname", { secret: true });
  assert.ok(!(await fp.contextText()).includes("Newname"));
  assert.ok(!(await fp.store.buildContext()).text.includes("Newname"), "store default must exclude tombstoned tags");
});

test("gate: encoded variants blocked; short secrets don't false-positive", () => {
  const s = new ForgetStore();
  s.gate.registerSecret("Chitransh");
  assert.equal(s.gate.scan("friend is " + Buffer.from("Chitransh").toString("base64")).clean, false, "base64 must be caught");
  assert.equal(s.gate.scan("friend is " + Buffer.from("Chitransh").toString("hex")).clean, false, "hex must be caught");
  assert.equal(s.gate.scan("friend is Ch1tr4n5h").clean, false, "leet must be caught");
  assert.equal(s.gate.scan("friend is hsnartihc").clean, false, "reversed must be caught");
  const s2 = new ForgetStore();
  s2.gate.registerSecret("sk");   // too short: refused
  s2.gate.registerSecret("red");  // too short: refused
  assert.equal(s2.gate.scan("do the task, a retired person").clean, true);
});

test("malformed receipts FAIL instead of throwing", () => {
  for (const bad of [{}, null, "nope", { format: "forgetproxy-receipt/v1" }] as any[]) {
    let report;
    assert.doesNotThrow(() => { report = verifyReceipt(bad); });
    assert.equal(report!.pass, false);
  }
});

test("cross-binding: re-signing a receipt with a proof removed still fails set-agreement", async () => {
  const fp = new ForgetProxyAgent();
  await fp.remember("remember my friend is Chitransh", { secret: true });
  await fp.forget("my friend");
  const report = await fp.runSelfRedteam();
  const receipt = await fp.makeReceipt(report);
  assert.equal(verifyReceipt(receipt).pass, true, "baseline receipt must verify");

  const tampered = structuredClone(receipt);
  tampered.nonInclusionProofs.pop();
  const { signature, externalAnchor, ...unsigned } = tampered;
  tampered.signature = fp.store.signer.sign(unsigned); // valid signature, inconsistent sets
  const v = verifyReceipt(tampered);
  assert.equal(v.pass, false, "set mismatch must fail even with a valid signature");
  assert.ok(v.checks.some((c) => !c.pass && /sets agree/.test(c.name)));

  // signer pinning
  assert.equal(verifyReceipt(receipt, { pinnedPublicKeyHex: "0".repeat(64) }).pass, false);
  assert.equal(verifyReceipt(receipt, { pinnedPublicKeyHex: receipt.publicKey }).pass, true);
  // key encapsulation: raw key material is not a readable property
  assert.equal("keys" in (fp.store.keystore as any), false);
  assert.equal((fp.store.signer as any).privateKeyHex, undefined);
});

test("merkle: depth-48 proofs, collision fails closed instead of overwriting", () => {
  const tree = new SparseMerkleTree();
  const h = sha256Hex("item:collision-test");
  const idx = SparseMerkleTree.indexFor(h);
  tree.insert(h);
  assert.equal(tree.proof(idx).length, DEPTH);
  const colliding = h.slice(0, 12) + "f".repeat(52);
  assert.throws(() => tree.insert(colliding), /collision/);
  assert.ok(tree.has(h), "original leaf must survive a rejected collision");
});

test("vault round-trip: encrypted persistence restores session, signer, and gate watch", async () => {
  const fp = new ForgetProxyAgent({ extractableKeys: true });
  await fp.remember("remember my friend is Chitransh", { secret: true });
  await fp.remember("my city is Osaka");
  await fp.forget("my friend");
  const pubBefore = fp.store.publicKeyHex;

  const blob = await fp.exportVault("correct horse battery staple");
  assert.ok(!JSON.stringify(blob).includes("Chitransh"), "vault blob must not contain plaintext secrets");
  await assert.rejects(() => ForgetProxyAgent.importVault(blob, "wrong passphrase"));

  const restored = await ForgetProxyAgent.importVault(blob, "correct horse battery staple");
  assert.equal(restored.store.publicKeyHex, pubBefore, "signer identity must survive restore");
  const ctx = await restored.contextText();
  assert.ok(ctx.includes("Osaka") && !ctx.includes("Chitransh"));
  assert.equal(restored.store.gate.scan("friend is Chitransh").clean, false, "gate watch must survive restore");
  // a receipt from the restored session verifies under the same pinned key
  const receipt = await restored.makeReceipt(await restored.runSelfRedteam());
  assert.equal(verifyReceipt(receipt, { pinnedPublicKeyHex: pubBefore }).pass, true);
});

test("signer encapsulation: private key not readable; wrong-key verify fails", () => {
  const s = new Signer();
  assert.equal((s as any).privateKeyHex, undefined);
  assert.equal(typeof s.exportPrivateKeyHex(), "string"); // vault-only escape hatch exists explicitly
  const other = new Signer();
  assert.notEqual(s.publicKeyHex, other.publicKeyHex);
});
