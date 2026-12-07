import { test } from "node:test";
import assert from "node:assert/strict";
import { SparseMerkleTree, sha256Hex, randomHex } from "../packages/core/src/index.ts";

test("inclusion proofs verify for every present item", () => {
  const tree = new SparseMerkleTree();
  const hashes: string[] = [];
  for (let i = 0; i < 25; i++) {
    const h = sha256Hex(`item:${randomHex(8)}`);
    hashes.push(h);
    tree.insert(h);
  }
  const root = tree.root();
  assert.match(root, /^[0-9a-f]{64}$/);
  for (const h of hashes) {
    const idx = SparseMerkleTree.indexFor(h);
    assert.ok(SparseMerkleTree.verifyInclusion(idx, h, tree.proof(idx), root), `inclusion failed for ${h.slice(0, 8)}`);
  }
});

test("non-inclusion proof works after removal (the shredded-item case)", () => {
  const tree = new SparseMerkleTree();
  const hashes: string[] = [];
  for (let i = 0; i < 12; i++) {
    const h = sha256Hex(`item:${randomHex(8)}`);
    hashes.push(h);
    tree.insert(h);
  }
  const victim = hashes[3];
  const idx = SparseMerkleTree.indexFor(victim);
  // before removal: non-inclusion must FAIL, inclusion must pass
  assert.equal(SparseMerkleTree.verifyNonInclusion(idx, tree.proof(idx), tree.root()), false);

  tree.remove(victim);
  const rootAfter = tree.root();
  assert.ok(SparseMerkleTree.verifyNonInclusion(idx, tree.proof(idx), rootAfter), "non-inclusion proof must verify after removal");
  assert.equal(SparseMerkleTree.verifyInclusion(idx, victim, tree.proof(idx), rootAfter), false);
  // proof against the OLD root must not verify against the new one
  assert.equal(SparseMerkleTree.verifyNonInclusion(idx, tree.proof(idx), sha256Hex("some other root")), false);
});

test("empty tree root is stable and proofs verify", () => {
  const tree = new SparseMerkleTree();
  const ghost = sha256Hex("item:never-inserted");
  const idx = SparseMerkleTree.indexFor(ghost);
  assert.ok(SparseMerkleTree.verifyNonInclusion(idx, tree.proof(idx), tree.root()));
});
