import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ForgetStore, GateBlockedError, verifyCanonical,
} from "../packages/core/src/index.ts";

test("per-item encryption round-trips, and shredding makes ciphertext unreadable", async () => {
  const store = new ForgetStore();
  store.registerAlias("friend", ["entity:friend"]);
  const secret = "Florian";
  const msg = await store.addItem({
    kind: "message", plaintext: `remember my friend is ${secret}`,
    label: "msg-1", taintTags: ["entity:friend"],
  });
  const title = await store.derive({
    kind: "title", plaintext: `Remember friend ${secret}`,
    label: "title-1", derivedFrom: [msg.id],
  });
  assert.deepEqual(title.taintTags, ["entity:friend"], "derived title must inherit taint");

  assert.equal(await store.plaintextOf(msg.id), `remember my friend is ${secret}`);
  const exportedBefore = JSON.stringify(store.exportState());
  assert.ok(!exportedBefore.includes(secret), "plaintext must not appear in exported state");

  const res = await store.forget("my friend", { tombstoneSecrets: [secret] });
  assert.equal(res.shreddedItemIdHashes.length, 2, "both the message and its derived title must be shredded");
  assert.equal(await store.plaintextOf(msg.id), null, "shredded item must be unreadable");
  assert.equal(await store.plaintextOf(title.id), null, "tainted derivative must be unreadable");
  assert.notEqual(res.rootBefore.root, res.rootAfter.root);
  assert.ok(store.log.verifyChain(), "transparency log chain + checkpoint signatures must verify");

  const ctx = await store.buildContext();
  assert.ok(!ctx.text.includes(secret), "rebuilt context must not contain the secret");
});

test("outbound gate blocks a leaking request and attests a clean one", async () => {
  const store = new ForgetStore();
  store.gate.registerSecret("Chitransh");
  let transported = false;
  await assert.rejects(
    store.gate.send("the user's friend is Chitransh", async (t) => { transported = true; return t; }),
    GateBlockedError,
  );
  assert.equal(transported, false, "a leaking request must never reach the transport");

  const { attestation } = await store.gate.send("who is my friend?", async (t) => `reply to: ${t}`);
  const { signature, ...body } = attestation;
  assert.ok(verifyCanonical(body, signature, store.publicKeyHex), "attestation signature must verify");
  assert.equal(attestation.scan, "clean");
});

test("log tampering is detected", async () => {
  const store = new ForgetStore();
  await store.addItem({ kind: "note", plaintext: "hello", label: "n1" });
  assert.ok(store.log.verifyChain());
  store.log.events[0].payloadHash = "0".repeat(64);
  assert.equal(store.log.verifyChain(), false);
});
