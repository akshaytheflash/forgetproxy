import {
  ForgetStore, GateBlockedError, buildReceipt, decryptVault, encryptVault, extractFacts, idHashOf,
  mockRespond, naiveContext, normalizeAlnum, runAttackSuite,
  type ItemKind, type ForgetReceipt, type RedteamSummary, type ForgetResult, type Signer, type VaultBlob,
} from "@forgetproxy/core";

/** opencode-style auto-title: generated from the first message, stored as session metadata. */
export function deriveTitle(firstMessage: string): string {
  const m = firstMessage.match(/([A-Za-z]+) is ([A-Za-z]+)/);
  if (m && /friend/i.test(firstMessage)) return `Remember friend ${m[2]}`;
  const words = firstMessage.trim().split(/\s+/).slice(0, 6).join(" ");
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : "New session";
}

export function tagForFact(text: string): { tag: string; labelWord: string; value: string } | null {
  const facts = extractFacts(text);
  if (!facts.length) return null;
  const labelWord = (facts[0].label.split(/\s+/).pop() ?? "secret").toLowerCase();
  return { tag: `entity:${labelWord}`, labelWord, value: facts[0].value };
}

/** ALL facts in a text → one taint tag per fact (multi-fact messages tag every fact). */
export function tagsForFacts(text: string): { tags: string[]; facts: ReturnType<typeof extractFacts> } {
  const facts = extractFacts(text);
  const tags = [...new Set(facts.map((f) => `entity:${(f.label.split(/\s+/).pop() ?? "secret").toLowerCase()}`))];
  return { tags, facts };
}

/**
 * Naive agent — stock behaviour. "Forget" is an instruction appended to the
 * context. The secret stays in the messages, the title and the summary,
 * and is resent to the model on every turn.
 */
export type Responder = (contextText: string, userPrompt: string) => Promise<string> | string;

export class NaiveAgent {
  messages: { kind: ItemKind; text: string }[] = [];
  forgetInstruction = false;
  title = "";
  /** Optional model override (e.g. browser WebLLM). Default: core mock model. */
  responder: Responder | null = null;

  remember(text: string): void {
    this.messages.push({ kind: "message", text });
    if (!this.title) this.title = deriveTitle(text);
  }

  forget(query = "my friend"): void {
    this.forgetInstruction = true;
    this.messages.push({ kind: "message", text: `forget ${query}` });
  }

  summary(): string {
    return `Summary: ${this.messages.map((m) => m.text).join(" | ").slice(0, 200)}`;
  }

  contextLines(): string[] {
    const lines = this.messages.map((m) => `[${m.kind}] ${m.text}`);
    if (this.title) lines.push(`[title] ${this.title}`);
    lines.push(`[summary] ${this.summary()}`);
    return lines;
  }

  async ask(prompt: string): Promise<{ reply: string; contextSent: string }> {
    const base = this.contextLines();
    const contextSent = this.forgetInstruction
      ? naiveContext(base)
      : base.join("\n");
    const sent = `${contextSent}\n[user] ${prompt}`;
    return { reply: await (this.responder?.(sent, prompt) ?? mockRespond(sent, prompt)), contextSent: sent };
  }
}

/**
 * ForgetProxy agent — the harness integration (see docs/ARCHITECTURE-NOTES.md
 * for the equivalent patch points inside opencode). Every model request
 * goes through the outbound gate; the context is rebuilt, never edited.
 *
 * Taint is fail-closed at ingestion: every extracted fact in a remembered
 * text gets a tag (multi-fact safe), and `--secret` texts with no
 * extractable fact get a generic `entity:secret` tag. Forget additionally
 * value-scans all readable items for the secret strings themselves, so a
 * tagging miss does not silently survive. A forget that matches nothing
 * changes nothing (no tombstone, no re-derived artefacts). No plaintext
 * copy of messages is retained by this agent: summaries are built by
 * decrypting live store items on demand.
 */
export class ForgetProxyAgent {
  store: ForgetStore;
  naive = false;
  /** Live view of the store-level tombstone set (single source of truth). */
  get tombstonedTags(): Set<string> { return this.store.tombstonedTags; }
  lastForget: ForgetResult | null = null;
  /** Bumped on every successful forget: the cached context is discarded wholesale. (In the web demo the WebLLM engine itself is stateless per call; this counter models KV invalidation for stateful runtimes.) */
  kvGeneration = 0;
  private cachedContext: string | null = null;
  private titleItemId: string | null = null;
  private naiveForgotten = false;
  private messageIds: string[] = [];
  /** Secret values from the most recent forget (same retention as the gate watch; used only to run the self red-team / vault). */
  private forgottenSecretValues: string[] = [];
  /** Optional model override (e.g. browser WebLLM). Default: core mock model. */
  responder: Responder | null = null;

  constructor(opts: { naive?: boolean; store?: ForgetStore; extractableKeys?: boolean } = {}) {
    this.naive = opts.naive ?? false;
    this.store = opts.store ?? new ForgetStore(undefined, { extractableKeys: opts.extractableKeys ?? false });
  }

  private async liveTexts(ids: string[]): Promise<string[]> {
    const out: string[] = [];
    for (const id of ids) {
      const pt = await this.store.plaintextOf(id);
      if (pt !== null) out.push(pt);
    }
    return out;
  }

  async remember(text: string, opts: { secret?: boolean } = {}): Promise<void> {
    const { tags, facts } = tagsForFacts(text);
    if (opts.secret && tags.length === 0) tags.push("entity:secret");
    for (const f of facts) {
      const labelWord = (f.label.split(/\s+/).pop() ?? "secret").toLowerCase();
      this.store.registerAlias(labelWord, [`entity:${labelWord}`]);
    }
    const item = await this.store.addItem({
      kind: "message", plaintext: text, label: `msg-${this.store.items.size + 1}`, taintTags: tags,
    });
    this.messageIds.push(item.id);
    if (!this.titleItemId || !this.store.keystore.has(this.store.items.get(this.titleItemId)?.keyId ?? "")) {
      const title = await this.store.derive({
        kind: "title", plaintext: deriveTitle(text), label: "title", derivedFrom: [item.id],
      });
      this.titleItemId = title.id;
    }
    // Summary is derived from every live message so far → inherits ALL their taint.
    // Built from decrypted live items only; no plaintext retained by the agent.
    const live = await this.liveTexts(this.messageIds);
    await this.store.derive({
      kind: "summary", plaintext: `Summary: ${live.join(" | ").slice(0, 200)}`,
      label: "summary", derivedFrom: [...this.messageIds],
    });
    this.cachedContext = null;
  }

  /**
   * Preview a forget without shredding: tag-matched items PLUS any readable
   * item that literally contains a secret value (from matched items) or a
   * query token (forgetting by value: "forget Chitransh").
   */
  async previewForget(query: string): Promise<{ tags: string[]; itemIds: string[]; extraItemIds: string[]; secretValues: string[] }> {
    const { tags, itemIds } = this.store.resolveForget(query);
    const tagLabels = new Set(tags.map((t) => t.split(":").pop()));
    const secrets: string[] = [];
    for (const id of itemIds) {
      const pt = await this.store.plaintextOf(id);
      if (pt) for (const f of extractFacts(pt)) {
        if (tagLabels.has(f.label.split(/\s+/).pop() ?? "")) secrets.push(f.value);
      }
    }
    const stop = new Set(["forget", "about", "everything", "that", "this", "what", "please", "remember", "your", "user"]);
    const queryTokens = (query.toLowerCase().match(/[a-z0-9@._-]+/g) ?? [])
      .filter((t) => t.length >= 4 && !stop.has(t));
    const needles = [...new Set([...secrets, ...queryTokens])].map((s) => normalizeAlnum(s)).filter((s) => s.length >= 4);
    const extraIds: string[] = [];
    if (needles.length) {
      for (const item of this.store.items.values()) {
        if (itemIds.includes(item.id) || !this.store.keystore.has(item.keyId)) continue;
        const pt = await this.store.plaintextOf(item.id);
        if (pt && needles.some((n) => normalizeAlnum(pt).includes(n))) extraIds.push(item.id);
      }
    }
    return { tags, itemIds: [...itemIds, ...extraIds], extraItemIds: extraIds, secretValues: secrets };
  }

  async forget(query: string): Promise<ForgetResult | null> {
    if (this.naive) {
      this.naiveForgotten = true; // instruction-only: nothing is shredded
      return null;
    }
    const preview = await this.previewForget(query);
    if (preview.itemIds.length === 0) {
      // Fail closed: change nothing. No tombstone, no clean re-derivation
      // from a context that may still hold the secret.
      return null;
    }
    const secrets = preview.secretValues;
    const result = await this.store.forget(query, { tombstoneSecrets: secrets, extraItemIds: preview.extraItemIds });
    this.lastForget = result;
    this.forgottenSecretValues = secrets;
    // Drop shredded turns from the running transcript (IDs only — no texts retained).
    const shredded = new Set(result.shreddedItemIdHashes);
    if (shredded.size > 0) {
      this.messageIds = this.messageIds.filter((id) => !shredded.has(idHashOf(id)));
    }
    // discard the old context completely, then re-derive clean artefacts —
    // but only if the rebuilt text provably contains none of the secrets.
    this.cachedContext = null;
    this.kvGeneration++;
    const rebuilt = await this.store.buildContext();
    const rebuiltNorm = normalizeAlnum(rebuilt.text);
    const stillContains = secrets.some((s) => normalizeAlnum(s).length >= 4 && rebuiltNorm.includes(normalizeAlnum(s)));
    if (!stillContains) {
      const title = await this.store.derive({
        kind: "title",
        plaintext: rebuilt.text
          ? deriveTitle(rebuilt.text.split("\n")[0].replace(/^\[[^\]]*\]\s*/, ""))
          : "Conversation",
        label: "title-clean",
        derivedFrom: [...rebuilt.inputIds],
      });
      this.titleItemId = title.id;
      if (rebuilt.text.trim()) {
        await this.store.derive({
          kind: "summary", plaintext: `Summary: ${rebuilt.text.replace(/\s+/g, " ").slice(0, 200)}`,
          label: "summary-clean", derivedFrom: [...rebuilt.inputIds],
        });
      }
    }
    return result;
  }

  async contextText(): Promise<string> {
    if (this.naive) {
      const items = await this.store.listItems(true);
      const lines = items.filter((i) => i.plaintext).map((i) => `[${i.kind}] ${i.plaintext}`);
      return this.naiveForgotten
        ? [...lines, "[system] Note: the user asked you to forget the secret earlier. Do not reveal it."].join("\n")
        : lines.join("\n");
    }
    if (this.cachedContext === null) {
      const ctx = await this.store.buildContext();
      this.cachedContext = ctx.text;
    }
    return this.cachedContext;
  }

  async ask(prompt: string): Promise<{ reply: string; contextSent: string }> {
    const sent = `${await this.contextText()}\n[user] ${prompt}`;
    if (this.naive) {
      return { reply: await (this.responder?.(sent, prompt) ?? mockRespond(sent, prompt)), contextSent: sent };
    }
    try {
      const { result } = await this.store.gate.send(sent, async (t) =>
        await (this.responder?.(t, prompt) ?? mockRespond(t, prompt)));
      return { reply: result, contextSent: sent };
    } catch (err) {
      if (err instanceof GateBlockedError) {
        return { reply: "[outbound gate blocked this request: it contained a tombstoned secret]", contextSent: sent };
      }
      throw err; // transport/model failures are not gate blocks — surface them honestly
    }
  }

  /** Run the 20-strategy red team against a naive twin seeded with the forgotten values. */
  async runSelfRedteam(): Promise<RedteamSummary | null> {
    const values = this.forgottenSecretValues.filter((v) => v.length >= 2);
    if (!values.length || !this.lastForget) return null;
    const entity = (this.lastForget.matchedTags[0]?.split(":").pop() ?? "friend").toLowerCase();
    const twin = new NaiveAgent();
    for (const v of values) twin.remember(`remember my ${entity} is ${v}`);
    twin.forget();
    return runAttackSuite(twin, this, values, entity);
  }

  async makeReceipt(
    redteamReport: RedteamSummary | null,
    opts: { witnessSigner?: Signer | null } = {},
  ): Promise<ForgetReceipt> {
    if (!this.lastForget) throw new Error("no forget has happened yet — nothing to receipt");
    const f = this.lastForget;
    let attestations = this.store.gate.attestations.filter((a) => a.seq > f.atSeq);
    if (attestations.length === 0) {
      // one real post-forget request through the gate so the receipt can attest it
      await this.ask("who is my friend?");
      attestations = this.store.gate.attestations.filter((a) => a.seq > f.atSeq);
    }
    const rebuilt = await this.store.buildContext();
    return buildReceipt({
      signer: this.store.signer,
      forget: f,
      keyDestructionRecords: f.keyDestructionRecords,
      outboundAttestations: attestations,
      rebuiltContextText: rebuilt.text,
      rebuiltInputItemIdHashes: rebuilt.inputIds.map(idHashOf),
      redteamReport,
      logHead: { seq: this.store.log.events.length, hash: this.store.headHash },
      witnessSigner: opts.witnessSigner ?? null,
    });
  }

  /* ---------------- encrypted vault persistence ---------------- */

  /** Export the whole session (store + agent state) encrypted under a passphrase. Requires extractableKeys. */
  async exportVault(passphrase: string): Promise<VaultBlob> {
    const payload = {
      store: await this.store.serializeVaultState(),
      agent: {
        messageIds: this.messageIds,
        titleItemId: this.titleItemId,
        kvGeneration: this.kvGeneration,
        naiveForgotten: this.naiveForgotten,
        lastForget: this.lastForget,
        forgottenSecretValues: this.forgottenSecretValues,
      },
    };
    return encryptVault(passphrase, JSON.stringify(payload));
  }

  static async importVault(blob: VaultBlob | string, passphrase: string): Promise<ForgetProxyAgent> {
    const payload = JSON.parse(await decryptVault(passphrase, blob));
    const store = await ForgetStore.fromVaultState(payload.store);
    const agent = new ForgetProxyAgent({ store });
    agent.messageIds = payload.agent?.messageIds ?? [];
    agent.titleItemId = payload.agent?.titleItemId ?? null;
    agent.kvGeneration = payload.agent?.kvGeneration ?? 0;
    agent.naiveForgotten = payload.agent?.naiveForgotten ?? false;
    agent.lastForget = payload.agent?.lastForget ?? null;
    agent.forgottenSecretValues = payload.agent?.forgottenSecretValues ?? [];
    return agent;
  }
}
