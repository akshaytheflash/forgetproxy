import { KeyStore, hashKeyId } from "./crypto.js";
import { SparseMerkleTree } from "./merkle.js";
import { OutboundGate } from "./gate.js";
import { TransparencyLog, type SignedRoot } from "./log.js";
import { generateKeyPair, type KeyPair } from "./sign.js";
import { randomHex, sha256Canonical, sha256Hex, nowIso } from "./util.js";

export type ItemKind = "message" | "title" | "summary" | "note" | "tool-output" | "system";

export interface EncryptedItem {
  id: string;
  kind: ItemKind;
  keyId: string;
  iv: string;
  ciphertext: string;
  taintTags: string[];
  derivedFrom: string[];
  label: string;
  seq: number;
}

export interface ItemView extends Omit<EncryptedItem, "ciphertext" | "iv"> {
  idHash: string;
  ciphertextPreview: string;
  readable: boolean;
  plaintext: string | null;
}

export interface ForgetResult {
  query: string;
  matchedTags: string[];
  tombstoneCommitment: string;
  shreddedItemIdHashes: string[];
  destroyedKeyHashes: string[];
  keyDestructionRecords: { keyIdHash: string; itemIdHash: string; at: string }[];
  rootBefore: SignedRoot;
  rootAfter: SignedRoot;
  nonInclusionProofs: { itemIdHash: string; index: number; siblings: string[] }[];
  forgottenAt: string;
  atSeq: number;
}

export const idHashOf = (id: string): string => sha256Hex(`item:${id}`);

/**
 * Encrypted session store with per-item keys and taint propagation.
 * Nothing here ever persists plaintext except inside an AES-GCM envelope.
 * "Forget" destroys keys (crypto-shredding): every copy of the item —
 * transcript, title, summary, note, export — becomes unreadable at once,
 * because they were all encrypted under keys inherited from the same tag.
 */
export class ForgetStore {
  items = new Map<string, EncryptedItem>();
  keystore = new KeyStore();
  signer: KeyPair;
  log: TransparencyLog;
  gate: OutboundGate;
  private tombstoneKeyHex: string;
  private seq = 0;
  /** label -> tag, so /forget "my friend" resolves to tag entity:friend */
  aliases = new Map<string, string[]>();

  constructor(signer?: KeyPair) {
    this.signer = signer ?? generateKeyPair();
    this.tombstoneKeyHex = randomHex(32);
    this.log = new TransparencyLog(this.signer);
    this.gate = new OutboundGate(this.log, this.signer);
  }

  get publicKeyHex(): string { return this.signer.publicKeyHex; }

  registerAlias(label: string, tags: string[]): void {
    this.aliases.set(label.toLowerCase(), tags);
  }

  async addItem(input: {
    kind: ItemKind;
    plaintext: string;
    label?: string;
    taintTags?: string[];
    derivedFrom?: string[];
    secretValues?: string[];
  }): Promise<EncryptedItem> {
    const id = `itm_${randomHex(8)}`;
    const keyId = await this.keystore.createKey();
    const { iv, ciphertext } = await this.keystore.encrypt(keyId, input.plaintext, id);
    const item: EncryptedItem = {
      id, kind: input.kind, keyId, iv, ciphertext,
      taintTags: input.taintTags ?? [],
      derivedFrom: input.derivedFrom ?? [],
      label: input.label ?? `${input.kind}-${++this.seq}`,
      seq: this.seq,
    };
    this.items.set(id, item);
    const idHash = idHashOf(id);
    this.log.tree.insert(idHash);
    this.log.record("write", { itemIdHash: idHash, kind: item.kind, taintTags: item.taintTags, derivedFrom: item.derivedFrom.map(idHashOf) });
    // NOTE: secretValues are intentionally NOT registered with the gate here.
    // The gate registers a secret only when it is tombstoned (see forget()).
    return item;
  }

  /** Anything derived from a secret inherits its taint. */
  async derive(input: {
    kind: ItemKind;
    plaintext: string;
    label?: string;
    derivedFrom: string[];
    extraTags?: string[];
    secretValues?: string[];
  }): Promise<EncryptedItem> {
    const tags = new Set<string>(input.extraTags ?? []);
    for (const pid of input.derivedFrom) {
      for (const t of this.items.get(pid)?.taintTags ?? []) tags.add(t);
    }
    return this.addItem({ kind: input.kind, plaintext: input.plaintext, label: input.label, taintTags: [...tags], derivedFrom: input.derivedFrom, secretValues: input.secretValues });
  }

  async plaintextOf(id: string): Promise<string | null> {
    const item = this.items.get(id);
    if (!item || !this.keystore.has(item.keyId)) return null;
    try {
      return await this.keystore.decrypt(item.keyId, item.iv, item.ciphertext, item.id);
    } catch {
      return null;
    }
  }

  async listItems(reveal = true): Promise<ItemView[]> {
    const out: ItemView[] = [];
    for (const item of this.items.values()) {
      const readable = this.keystore.has(item.keyId);
      out.push({
        id: item.id, kind: item.kind, keyId: item.keyId, taintTags: item.taintTags,
        derivedFrom: item.derivedFrom, label: item.label, seq: item.seq,
        idHash: idHashOf(item.id),
        ciphertextPreview: item.ciphertext.slice(0, 28) + "…",
        readable,
        plaintext: reveal && readable ? await this.plaintextOf(item.id) : readable ? "•••" : null,
      });
    }
    return out;
  }

  /** Resolve a natural-language "forget my name" / "forget everything" target to taint tags. */
  resolveForget(query: string): { tags: string[]; itemIds: string[] } {
    const q = query.toLowerCase();
    const everything = /\b(everything|all|all facts|all my data|all of it)\b/i.test(q);
    const tags = new Set<string>();
    for (const [label, aliasTags] of this.aliases) {
      if (q.includes(label)) for (const t of aliasTags) tags.add(t);
    }
    // also match any tag whose label segment appears in the query
    for (const item of this.items.values()) {
      for (const t of item.taintTags) {
        const label = t.split(":").pop() ?? t;
        if (label.length > 2 && q.includes(label)) tags.add(t);
      }
    }
    if (everything) {
      for (const item of this.items.values()) for (const t of item.taintTags) tags.add(t);
    }
    // "forget everything" means every item that still has a live key — not just
    // tainted ones — so untagged chat lines are shredded too.
    const itemIds = [...this.items.values()]
      .filter((i) => this.keystore.has(i.keyId))
      .filter((i) => everything || i.taintTags.some((t) => tags.has(t)))
      .map((i) => i.id);
    return { tags: [...tags], itemIds };
  }

  /**
   * Rebuild — never edit. Old context is discarded wholesale; the new one
   * is assembled only from items with no excluded taint and a live key.
   */
  async buildContext(excludeTags: string[] = []): Promise<{ text: string; contextHash: string; inputIds: string[] }> {
    const exclude = new Set(excludeTags);
    const lines: string[] = [];
    const inputIds: string[] = [];
    for (const item of this.items.values()) {
      if (item.taintTags.some((t) => exclude.has(t))) continue;
      const pt = await this.plaintextOf(item.id);
      if (pt === null) continue;
      inputIds.push(item.id);
      lines.push(`[${item.kind}] ${pt}`);
    }
    const text = lines.join("\n");
    return { text, contextHash: sha256Hex(text), inputIds };
  }

  /**
   * Forget: shred every key for items carrying the matched tags, remove
   * them from the sparse Merkle tree, and log a signed tombstone.
   * Non-inclusion proofs are taken against root_after.
   */
  async forget(query: string, opts: { tombstoneSecrets?: string[] } = {}): Promise<ForgetResult> {
    const rootBefore = this.log.signedRoot();
    const { tags, itemIds } = this.resolveForget(query);
    const targetItems = itemIds.map((id) => this.items.get(id)!).filter(Boolean);

    const commitmentMsg = `tombstone:${[...tags].sort().join("|")}`;
    const tombstoneCommitment = await KeyStore.hmacHex(this.tombstoneKeyHex, commitmentMsg);

    const destroyedKeyHashes: string[] = [];
    const keyDestructionRecords: ForgetResult["keyDestructionRecords"] = [];
    const shreddedItemIdHashes: string[] = [];
    for (const item of targetItems) {
      if (this.keystore.destroy(item.keyId)) {
        destroyedKeyHashes.push(hashKeyId(item.keyId));
        const ev = this.log.record("key-destroy", { keyIdHash: hashKeyId(item.keyId), itemIdHash: idHashOf(item.id) });
        keyDestructionRecords.push({ keyIdHash: hashKeyId(item.keyId), itemIdHash: idHashOf(item.id), at: ev.at });
      }
      const idHash = idHashOf(item.id);
      shreddedItemIdHashes.push(idHash);
      this.log.tree.remove(idHash);
    }
    const tombstoneEvent = this.log.record("forget", {
      tombstoneCommitment,
      shreddedItemIdHashes,
      destroyedKeyHashes,
      matchedTags: tags,
    });
    const rootAfter = this.log.signedRoot();

    for (const s of opts.tombstoneSecrets ?? []) this.gate.tombstoneSecret(s);

    const nonInclusionProofs = shreddedItemIdHashes.map((h) => ({
      itemIdHash: h,
      index: SparseMerkleTree.indexFor(h),
      siblings: this.log.tree.proof(SparseMerkleTree.indexFor(h)),
    }));

    return {
      query, matchedTags: tags, tombstoneCommitment,
      shreddedItemIdHashes, destroyedKeyHashes, keyDestructionRecords,
      rootBefore, rootAfter, nonInclusionProofs,
      forgottenAt: tombstoneEvent.at, atSeq: tombstoneEvent.seq,
    };
  }

  /** Everything persisted, plaintext-free. Safe to JSON.stringify in tests/logs. */
  exportState() {
    return {
      format: "forgetproxy-store/v1",
      publicKey: this.publicKeyHex,
      items: [...this.items.values()].map((i) => ({
        idHash: idHashOf(i.id), kind: i.kind, keyIdHash: hashKeyId(i.keyId),
        iv: i.iv, ciphertext: i.ciphertext, taintTags: i.taintTags,
        derivedFrom: i.derivedFrom.map(idHashOf), label: i.label, seq: i.seq,
        keyAlive: this.keystore.has(i.keyId),
      })),
      logEvents: this.log.events,
      checkpoints: this.log.checkpoints,
      merkleRoot: this.log.tree.root(),
    };
  }

  /** Re-derive title/summary-style items from a clean context (post-forget). */
  async rederiveClean(kind: ItemKind, label: string, contextText: string): Promise<EncryptedItem> {
    // Derived from the *rebuilt* context only, so no taint can re-enter.
    return this.addItem({ kind, plaintext: label, label, taintTags: [] });
  }

  get headHash(): string { return this.log.headHash; }
  get merkleRoot(): string { return this.log.tree.root(); }
}

export { sha256Canonical, nowIso };
