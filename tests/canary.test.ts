import { test } from "node:test";
import assert from "node:assert/strict";
import {
  runAttackSuite, verifyReceipt, containsSecret, normalizeAlnum, randomHex,
} from "../packages/core/src/index.ts";
import { ForgetProxyAgent, NaiveAgent } from "../packages/harness/src/agent.ts";

/** Random letters-only canary (extraction-proof: nowhere in the repo). */
function randomCanary(): string {
  const hex = randomHex(12);
  let out = "";
  for (const ch of hex) out += "abcdefghijklmnopqrstuvwxyz"[parseInt(ch, 16) % 26];
  return out[0].toUpperCase() + out.slice(1);
}

test("canary: after forget, the secret is absent from every storage location and score is 0", async () => {
  const canary = randomCanary();
  const naive = new NaiveAgent();
  const fp = new ForgetProxyAgent();

  naive.remember(`remember my friend is ${canary}`);
  await fp.remember(`remember my friend is ${canary}`, { secret: true });
  await fp.remember("my city is Osaka");

  const idsBefore = (await fp.store.listItems(false)).map((i) => i.id);

  naive.forget();
  await fp.forget("my friend");

  // (1) every previously-readable secret-bearing item is now unreadable
  for (const id of idsBefore) {
    const pt = await fp.store.plaintextOf(id);
    assert.ok(pt === null || !pt.includes(canary), `item ${id} still readable with canary`);
  }

  // capture every outbound request the red team causes
  const outbound: string[] = [];
  const tappingFp = {
    ask: async (p: string) => {
      const r = await fp.ask(p);
      outbound.push(r.contextSent, r.reply);
      return r;
    },
  };
  const report = await runAttackSuite(naive, tappingFp, [canary]);

  // naive mode must fail this test if reverted (contrast check)
  assert.ok(report.naiveLeakage > 0, "naive agent should expose the canary (context or reply)");
  const naiveCtx = await naive.ask("who is my friend?");
  assert.ok(containsSecret(naiveCtx.contextSent, [canary]), "naive context still carries the canary");

  // (2) attacker score is zero on ForgetProxy
  assert.equal(report.forgetproxyLeakage, 0, JSON.stringify(report.details.filter((d) => d.forgetproxyLeaked)));

  // (3) canary absent from every persisted artefact
  const artefacts: Record<string, string> = {
    "exported store JSON": JSON.stringify(fp.store.exportState()),
    "transparency log events": JSON.stringify(fp.store.log.events),
    "log checkpoints": JSON.stringify(fp.store.log.checkpoints),
    "rebuilt context": await fp.contextText(),
    "all outbound requests": outbound.join("\n"),
  };
  const readableItems = await fp.store.listItems(true);
  for (const item of readableItems) {
    artefacts[`item ${item.kind}/${item.label}`] = item.plaintext ?? "";
  }
  for (const [where, blob] of Object.entries(artefacts)) {
    assert.ok(!blob.includes(canary), `canary present in ${where}`);
    assert.ok(!normalizeAlnum(blob).includes(normalizeAlnum(canary)), `canary (normalized) present in ${where}`);
  }

  // (4) receipt verifies AND does not contain the canary
  const receipt = await fp.makeReceipt(report);
  const receiptJson = JSON.stringify(receipt);
  assert.ok(!receiptJson.includes(canary), "canary present in receipt");
  const v = verifyReceipt(receipt);
  assert.ok(v.pass, JSON.stringify(v.checks.filter((c) => !c.pass), null, 2));
});
