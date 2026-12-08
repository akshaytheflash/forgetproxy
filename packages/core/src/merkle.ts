import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, hexToBytes, concatBytes } from "@noble/hashes/utils";
import { sha256Hex, utf8 } from "./util.js";

/**
 * Sparse Merkle tree over item slots.
 *
 * Slot index = first DEPTH bits (48) of SHA-256(itemIDhash). Item IDs are
 * random 128-bit values, so a slot index reveals nothing about any secret.
 * 48 bits keeps indices within JS safe integers while making accidental
 * slot collisions negligible (~1 in 2^24 items by birthday bound); if a
 * collision ever does occur, insert() throws instead of silently
 * overwriting another item's leaf (fail-closed).
 *
 * Empty slots use a precomputed zero-hash chain, which is what makes
 * non-inclusion proofs possible. Internal nodes are domain-separated from
 * leaves. Node hashes are cached and invalidated along the inserted/removed
 * leaf's path, and range queries binary-search a sorted index, so root()
 * and proof() stay fast as the tree grows.
 */
export const DEPTH = 48;
const LEAF_DOMAIN = utf8("forgetproxy:leaf:v1:");
const NODE_DOMAIN = utf8("forgetproxy:node:v1:");

function nodeHashHex(leftHex: string, rightHex: string): string {
  return bytesToHex(sha256(concatBytes(NODE_DOMAIN, hexToBytes(leftHex), hexToBytes(rightHex))));
}

export class SparseMerkleTree {
  /** slot index -> itemID hash (hex) currently present */
  leaves = new Map<number, string>();
  #sorted: number[] = [];
  #cache = new Map<string, string>();
  #zero: string[];

  constructor(leaves?: Map<number, string>) {
    if (leaves) this.leaves = new Map(leaves);
    this.#zero = [sha256Hex("forgetproxy:empty:v1")];
    for (let i = 1; i <= DEPTH; i++) {
      this.#zero.push(nodeHashHex(this.#zero[i - 1], this.#zero[i - 1]));
    }
    this.#sorted = [...this.leaves.keys()].sort((a, b) => a - b);
  }

  static indexFor(itemIdHashHex: string): number {
    // first 48 bits = first 12 hex chars; exact in a JS number (< 2^53)
    return parseInt(itemIdHashHex.slice(0, 12), 16);
  }

  leafHash(itemIdHashHex: string | null): string {
    if (itemIdHashHex === null) return this.#zero[0];
    return bytesToHex(sha256(concatBytes(LEAF_DOMAIN, hexToBytes(itemIdHashHex))));
  }

  /** Replace all leaves (vault restore). */
  load(leaves: Map<number, string>): void {
    this.leaves = new Map(leaves);
    this.#sorted = [...this.leaves.keys()].sort((a, b) => a - b);
    this.#cache.clear();
  }

  #lowerBound(target: number): number {
    let lo = 0, hi = this.#sorted.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (this.#sorted[mid] < target) lo = mid + 1; else hi = mid;
    }
    return lo;
  }

  #anyInRange(start: number, level: number): boolean {
    const end = start + 2 ** level;
    const i = this.#lowerBound(start);
    return i < this.#sorted.length && this.#sorted[i] < end;
  }

  #invalidate(index: number): void {
    for (let level = 0; level <= DEPTH; level++) {
      const size = 2 ** level;
      const start = Math.floor(index / size) * size;
      this.#cache.delete(`${level}:${start}`);
    }
  }

  #nodeHash(level: number, start: number): string {
    const key = `${level}:${start}`;
    const cached = this.#cache.get(key);
    if (cached !== undefined) return cached;
    if (!this.#anyInRange(start, level)) return this.#zero[level];
    let result: string;
    if (level === 0) {
      result = this.leafHash(this.leaves.get(start) ?? null);
    } else {
      const half = 2 ** (level - 1);
      result = nodeHashHex(this.#nodeHash(level - 1, start), this.#nodeHash(level - 1, start + half));
    }
    this.#cache.set(key, result);
    return result;
  }

  root(): string {
    return this.#nodeHash(DEPTH, 0);
  }

  insert(itemIdHashHex: string): number {
    const idx = SparseMerkleTree.indexFor(itemIdHashHex);
    const existing = this.leaves.get(idx);
    if (existing !== undefined && existing !== itemIdHashHex) {
      throw new Error(
        `sparse Merkle slot collision at 0x${idx.toString(16)}: refusing to overwrite an existing leaf (fail-closed)`,
      );
    }
    if (existing === undefined) {
      this.leaves.set(idx, itemIdHashHex);
      this.#sorted.splice(this.#lowerBound(idx), 0, idx);
    }
    this.#invalidate(idx);
    return idx;
  }

  remove(itemIdHashHex: string): void {
    const idx = SparseMerkleTree.indexFor(itemIdHashHex);
    if (this.leaves.get(idx) !== itemIdHashHex) return; // never delete someone else's leaf
    this.leaves.delete(idx);
    const pos = this.#lowerBound(idx);
    if (this.#sorted[pos] === idx) this.#sorted.splice(pos, 1);
    this.#invalidate(idx);
  }

  has(itemIdHashHex: string): boolean {
    return this.leaves.get(SparseMerkleTree.indexFor(itemIdHashHex)) === itemIdHashHex;
  }

  get size(): number { return this.leaves.size; }

  /** Sibling path bottom-up for a slot. Verifies inclusion or non-inclusion. */
  proof(index: number): string[] {
    const siblings: string[] = [];
    for (let level = 0; level < DEPTH; level++) {
      const size = 2 ** level;
      const bit = Math.floor(index / size) % 2;
      const parentStart = Math.floor(index / (size * 2)) * (size * 2);
      const siblingStart = parentStart + ((bit ^ 1) * size);
      siblings.push(this.#nodeHash(level, siblingStart));
    }
    return siblings;
  }

  static recomputeRoot(index: number, leafHashHex: string, siblings: string[]): string {
    let cur = leafHashHex;
    for (let level = 0; level < DEPTH; level++) {
      const sibling = siblings[level];
      const bit = Math.floor(index / 2 ** level) % 2;
      cur = bit === 0 ? nodeHashHex(cur, sibling) : nodeHashHex(sibling, cur);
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
