import { KeyStore, decryptVault, encryptVault, hashKeyId, type VaultBlob } from "./crypto.js";
import { SparseMerkleTree } from "./merkle.js";
import { OutboundGate } from "./gate.js";
import { TransparencyLog, type SignedRoot } from "./log.js";
import { Signer, signerFromKeyPair, type KeyPair } from "./sign.js";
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
  /** Signed checkpoints with seq in (rootBefore.seq, rootAfter.seq], in order. */
  checkpoints: SignedRoot[];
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
  keystore: KeyStore;
  signer: Signer;
  log: TransparencyLog;
  gate: OutboundGate;
  private tombstoneKeyHex: string;
  private seq = 0;
  /** label -> tag, so /forget "my friend" resolves to tag entity:friend */
  aliases = new Map<string, string[]>();
  /** Tags tombstoned by any forget in this store's lifetime. buildContext() always excludes these. */
  tombstonedTags = new Set<string>();

  constructor(
    signer?: Signer | KeyPair,
    opts: { tombstoneKeyHex?: string; extractableKeys?: boolean } = {},
  ) {
    this.signer = signer instanceof Signer ? signer : signer ? signerFromKeyPair(signer) : new Signer();
    this.keystore = new KeyStore({ extractable: opts.extractableKeys ?? false });
    this.tombstoneKeyHex = opts.tombstoneKeyHex ?? randomHex(32);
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
    const seq = ++this.seq;
    const item: EncryptedItem = {
      id, kind: input.kind, keyId, iv, ciphertext,
      taintTags: input.taintTags ?? [],
      derivedFrom: input.derivedFrom ?? [],
      label: input.label ?? `${input.kind}-${seq}`,
      seq,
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
      const parent = this.items.get(pid);
      if (!parent) throw new Error(`derive(): source item ${pid} does not exist — refusing silent taint loss`);
      for (const t of parent.taintTags) tags.add(t);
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
    // Always exclude this store's tombstoned tags, even if the caller
    // passes its own list (or none): a re-told secret must not resurrect.
    const exclude = new Set([...excludeTags, ...this.tombstonedTags]);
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
  async forget(query: string, opts: { tombstoneSecrets?: string[]; extraItemIds?: string[] } = {}): Promise<ForgetResult> {
    const rootBefore = this.log.signedRoot();
    const { tags, itemIds } = this.resolveForget(query);
    // extraItemIds: items found by the caller's value-scan (secret text present
    // even where taint tags missed it). Their tags join the matched set.
    const targetIds = new Set(itemIds);
    for (const id of opts.extraItemIds ?? []) if (this.keystore.has(this.items.get(id)?.keyId ?? "")) targetIds.add(id);
    const targetItems = [...targetIds].map((id) => this.items.get(id)!).filter(Boolean);
    if (targetItems.length === 0) {
      // Fail closed: a forget that matched nothing must not mint a tombstone,
      // bump generations, or (in the harness) re-derive "clean" artefacts
      // from a context that may still contain the secret.
      throw new Error(`forget matched no items for "${query}" — nothing shredded (check previewForget / tags)`);
    }
    // Reported/tombstoned tags = query tags + tags of value-scanned extras.
    // (Not every tag on every target: a summary derived from name+city must
    // not tombstone `city` itself when only `name` was asked to be forgotten.)
    const extraSet = new Set(opts.extraItemIds ?? []);
    for (const item of targetItems) if (extraSet.has(item.id)) for (const t of item.taintTags) tags.push(t);
    const matchedTags = [...new Set(tags)];

    // Commitment binds the matched tags AND the shredded item set (HMAC key
    // never leaves the store; verifiers check format + signature binding).
    const commitmentMsg = `tombstone:v2:${matchedTags.sort().join("|")}#${targetItems.map((i) => idHashOf(i.id)).sort().join("|")}`;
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
      matchedTags,
    });
    const rootAfter = this.log.signedRoot();
    for (const t of matchedTags) this.tombstonedTags.add(t);
    // Checkpoints rootBefore.seq+1 .. rootAfter.seq (index = seq-1).
    const checkpoints = this.log.checkpoints.slice(rootBefore.seq, rootAfter.seq);

    for (const s of opts.tombstoneSecrets ?? []) this.gate.tombstoneSecret(s);

    const nonInclusionProofs = shreddedItemIdHashes.map((h) => ({
      itemIdHash: h,
      index: SparseMerkleTree.indexFor(h),
      siblings: this.log.tree.proof(SparseMerkleTree.indexFor(h)),
    }));

    return {
      query, matchedTags, tombstoneCommitment,
      shreddedItemIdHashes, destroyedKeyHashes, keyDestructionRecords,
      rootBefore, rootAfter, checkpoints, nonInclusionProofs,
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

  /**
   * Re-derive a title/summary-style item from a rebuilt (post-forget) context.
   * The new item is derived from exactly the rebuilt context's input items,
   * so it inherits *their* (non-tombstoned) taint — never a hard-coded [].
   */
  async rederiveClean(kind: ItemKind, label: string, plaintext: string, sourceItemIds: string[]): Promise<EncryptedItem> {
    return this.derive({ kind, plaintext, label, derivedFrom: sourceItemIds });
  }

  /* ---------------- vault persistence (encrypted at rest) ---------------- */

  /**
   * Full session state INCLUDING secrets (signer key, data keys, gate watch).
   * Only ever safe inside the passphrase-encrypted vault blob — never export
   * this object anywhere else. Requires an extractable keystore.
   */
  async serializeVaultState(): Promise<unknown> {
    return {
      format: "forgetproxy-session/v1",
      signerPrivateKeyHex: this.signer.exportPrivateKeyHex(),
      tombstoneKeyHex: this.tombstoneKeyHex,
      seq: this.seq,
      items: [...this.items.values()],
      keystore: await this.keystore.serialize(),
      logEvents: this.log.events,
      checkpoints: this.log.checkpoints,
      treeLeaves: [...this.log.tree.leaves.entries()],
      aliases: [...this.aliases.entries()],
      tombstonedTags: [...this.tombstonedTags],
      gateWatch: this.gate.exportWatch(),
    };
  }

  static async fromVaultState(state: any): Promise<ForgetStore> {
    if (!state || state.format !== "forgetproxy-session/v1") throw new Error("not a forgetproxy-session/v1 state");
    const store = new ForgetStore(new Signer(state.signerPrivateKeyHex), {
      tombstoneKeyHex: state.tombstoneKeyHex,
      extractableKeys: true,
    });
    store.seq = state.seq ?? 0;
    store.items = new Map((state.items as EncryptedItem[]).map((i) => [i.id, i]));
    store.keystore = await KeyStore.fromSerialized(state.keystore);
    store.log.events = state.logEvents;
    store.log.checkpoints = state.checkpoints;
    store.log.tree.load(new Map(state.treeLeaves));
    store.aliases = new Map(state.aliases);
    store.tombstonedTags = new Set(state.tombstonedTags ?? []);
    store.gate.importWatch(state.gateWatch ?? []);
    return store;
  }

  /** Encrypt the full session under `passphrase` for safe persistence. */
  async exportVault(passphrase: string): Promise<VaultBlob> {
    return encryptVault(passphrase, JSON.stringify(await this.serializeVaultState()));
  }

  static async importVault(blob: VaultBlob | string, passphrase: string): Promise<ForgetStore> {
    const json = await decryptVault(passphrase, blob);
    return ForgetStore.fromVaultState(JSON.parse(json));
  }

  get headHash(): string { return this.log.headHash; }
  get merkleRoot(): string { return this.log.tree.root(); }
}

export { sha256Canonical, nowIso };
