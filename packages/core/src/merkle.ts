import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, hexToBytes, concatBytes } from "@noble/hashes/utils";
import { sha256Hex, utf8 } from "./util.js";

/**
 * Sparse Merkle tree over item slots.
 *
 * Slot index = first DEPTH bits of SHA-256(itemID). Item IDs are random
 * 128-bit values, so a slot index reveals nothing about any secret.
 * Empty slots use a precomputed zero-hash chain, which is what makes
 * non-inclusion proofs possible: after an item is removed, the proof for
 * its slot recomputes the root from the *empty* leaf.
 */
export const DEPTH = 20;
const LEAF_DOMAIN = utf8("forgetproxy:leaf:v1:");

export class SparseMerkleTree {
  /** slot index -> itemID hash (hex) currently present */
  leaves = new Map<number, string>();
  private zero: string[];

  constructor(leaves?: Map<number, string>) {
    if (leaves) this.leaves = new Map(leaves);
    this.zero = [sha256Hex("forgetproxy:empty:v1")];
    for (let i = 1; i <= DEPTH; i++) {
      this.zero.push(sha256Hex(concatBytes(hexToBytes(this.zero[i - 1]), hexToBytes(this.zero[i - 1]))));
    }
  }

  static indexFor(itemIdHashHex: string): number {
    // first 20 bits = first 5 hex chars... 5 hex chars = 20 bits exactly
    return parseInt(itemIdHashHex.slice(0, 5), 16);
  }

  leafHash(itemIdHashHex: string | null): string {
    if (itemIdHashHex === null) return this.zero[0];
    return bytesToHex(sha256(concatBytes(LEAF_DOMAIN, hexToBytes(itemIdHashHex))));
  }

  private nodeHash(level: number, start: number): string {
    // Does any present leaf fall in [start, start + 2^level)?
    let any = false;
    for (const idx of this.leaves.keys()) {
      if (idx >= start && idx < start + (1 << level)) { any = true; break; }
    }
    if (!any) return this.zero[level];
    if (level === 0) return this.leafHash(this.leaves.get(start) ?? null);
    const half = 1 << (level - 1);
    const left = this.nodeHash(level - 1, start);
    const right = this.nodeHash(level - 1, start + half);
    return sha256Hex(concatBytes(hexToBytes(left), hexToBytes(right)));
  }

  root(): string {
    return this.nodeHash(DEPTH, 0);
  }

  insert(itemIdHashHex: string): number {
    const idx = SparseMerkleTree.indexFor(itemIdHashHex);
    this.leaves.set(idx, itemIdHashHex);
    return idx;
  }

  remove(itemIdHashHex: string): void {
    this.leaves.delete(SparseMerkleTree.indexFor(itemIdHashHex));
  }

  has(itemIdHashHex: string): boolean {
    return this.leaves.get(SparseMerkleTree.indexFor(itemIdHashHex)) === itemIdHashHex;
  }

  get size(): number { return this.leaves.size; }

  /** Sibling path bottom-up for a slot. Verifies inclusion or non-inclusion. */
  proof(index: number): string[] {
    const siblings: string[] = [];
    for (let level = 0; level < DEPTH; level++) {
      const bit = (index >> level) & 1;
      const parentStart = index & ~((1 << (level + 1)) - 1);
      const siblingStart = parentStart + ((bit ^ 1) << level);
      siblings.push(this.nodeHash(level, siblingStart));
    }
    return siblings;
  }

  static recomputeRoot(index: number, leafHashHex: string, siblings: string[]): string {
    let cur = leafHashHex;
    let idx = index;
    for (let level = 0; level < DEPTH; level++) {
      const sibling = siblings[level];
      cur = idx % 2 === 0
        ? sha256Hex(concatBytes(hexToBytes(cur), hexToBytes(sibling)))
        : sha256Hex(concatBytes(hexToBytes(sibling), hexToBytes(cur)));
      idx = Math.floor(idx / 2);
    }
    return cur;
  }

  /** True iff the proof shows `index` is EMPTY under `root`. */
  static verifyNonInclusion(index: number, siblings: string[], root: string): boolean {
    if (siblings.length !== DEPTH) return false;
    const emptyLeaf = sha256Hex("forgetproxy:empty:v1");
    return SparseMerkleTree.recomputeRoot(index, emptyLeaf, siblings) === root;
  }

  static verifyInclusion(index: number, itemIdHashHex: string, siblings: string[], root: string): boolean {
    if (siblings.length !== DEPTH) return false;
    const leaf = bytesToHex(sha256(concatBytes(LEAF_DOMAIN, hexToBytes(itemIdHashHex))));
    return SparseMerkleTree.recomputeRoot(index, leaf, siblings) === root;
  }

  clone(): SparseMerkleTree { return new SparseMerkleTree(this.leaves); }
}
