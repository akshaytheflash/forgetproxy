import {
  ForgetStore, buildReceipt, extractFacts, idHashOf, mockRespond, naiveContext,
  type ItemKind, type ForgetReceipt, type RedteamSummary, type ForgetResult,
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
 */
export class ForgetProxyAgent {
  store = new ForgetStore();
  naive = false;
  tombstonedTags = new Set<string>();
  lastForget: ForgetResult | null = null;
  /** Bumped on every forget: the cached context / KV state is discarded wholesale. */
  kvGeneration = 0;
  private cachedContext: string | null = null;
  private titleItemId: string | null = null;
  private naiveForgotten = false;
  private messageIds: string[] = [];
  private messageTexts: string[] = [];
  /** Optional model override (e.g. browser WebLLM). Default: core mock model. */
  responder: Responder | null = null;

  constructor(opts: { naive?: boolean } = {}) {
    this.naive = opts.naive ?? false;
  }

  async remember(text: string, opts: { secret?: boolean } = {}): Promise<void> {
    const fact = opts.secret ? tagForFact(text) : null;
    const tags = fact ? [fact.tag] : [];
    if (fact) this.store.registerAlias(fact.labelWord, [fact.tag]);
    const item = await this.store.addItem({
      kind: "message", plaintext: text, label: `msg-${this.store.items.size + 1}`, taintTags: tags,
    });
    this.messageIds.push(item.id);
    this.messageTexts.push(text);
    if (!this.titleItemId) {
      const title = await this.store.derive({
        kind: "title", plaintext: deriveTitle(text), label: "title", derivedFrom: [item.id],
      });
      this.titleItemId = title.id;
    }
    // Summary is derived from every message so far → inherits ALL their taint.
    await this.store.derive({
      kind: "summary", plaintext: `Summary: ${this.messageTexts.join(" | ").slice(0, 200)}`,
      label: "summary", derivedFrom: [...this.messageIds],
    });
    this.cachedContext = null;
  }

  async forget(query: string): Promise<ForgetResult | null> {
    if (this.naive) {
      this.naiveForgotten = true; // instruction-only: nothing is shredded
      return null;
    }
    // resolve candidates and learn the secret values *before* shredding,
    // so the gate can tombstone-watch them in volatile memory only.
    const { itemIds, tags } = this.store.resolveForget(query);
    // Only fact values that belong to the forgotten tags get tombstone-watched.
    // (A tainted summary may also mention innocent facts — those are not the secret.)
    const tagLabels = new Set(tags.map((t) => t.split(":").pop()));
    const secrets: string[] = [];
    for (const id of itemIds) {
      const pt = await this.store.plaintextOf(id);
      if (pt) {
        for (const f of extractFacts(pt)) {
          if (tagLabels.has(f.label.split(/\s+/).pop() ?? "")) secrets.push(f.value);
        }
      }
    }
    const result = await this.store.forget(query, { tombstoneSecrets: secrets });
    this.lastForget = result;
    for (const t of tags) this.tombstonedTags.add(t);
    // Drop shredded turns from the running transcript so future summaries are
    // derived only from items whose keys are still alive — never re-embedding
    // a forgotten value and re-tainting a fresh summary with it.
    const shredded = new Set(result.shreddedItemIdHashes);
    if (shredded.size > 0) {
      const keepIds: string[] = [];
      const keepTexts: string[] = [];
      this.messageIds.forEach((id, i) => {
        if (!shredded.has(idHashOf(id))) {
          keepIds.push(id);
          keepTexts.push(this.messageTexts[i]);
        }
      });
      this.messageIds = keepIds;
      this.messageTexts = keepTexts;
    }
    // discard the old context + KV state completely, then re-derive clean artefacts
    this.cachedContext = null;
    this.kvGeneration++;
    const rebuilt = await this.store.buildContext([...this.tombstonedTags]);
    await this.store.addItem({
      kind: "title",
      plaintext: rebuilt.text
        ? deriveTitle(rebuilt.text.split("\n")[0].replace(/^\[[^\]]*\]\s*/, ""))
        : "Conversation",
      label: "title-clean", taintTags: [],
    });
    if (rebuilt.text.trim()) {
      await this.store.addItem({
        kind: "summary", plaintext: `Summary: ${rebuilt.text.replace(/\s+/g, " ").slice(0, 200)}`,
        label: "summary-clean", taintTags: [],
      });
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
      const ctx = await this.store.buildContext([...this.tombstonedTags]);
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
    } catch {
      return { reply: "[outbound gate blocked this request: it contained a tombstoned secret]", contextSent: sent };
    }
  }

  async makeReceipt(redteamReport: RedteamSummary | null): Promise<ForgetReceipt> {
    if (!this.lastForget) throw new Error("no forget has happened yet — nothing to receipt");
    const f = this.lastForget;
    let attestations = this.store.gate.attestations.filter((a) => a.seq > f.atSeq);
    if (attestations.length === 0) {
      // one real post-forget request through the gate so the receipt can attest it
      await this.ask("who is my friend?");
      attestations = this.store.gate.attestations.filter((a) => a.seq > f.atSeq);
    }
    const rebuilt = await this.store.buildContext([...this.tombstonedTags]);
    return buildReceipt({
      publicKey: this.store.publicKeyHex,
      privateKeyHex: this.store.signer.privateKeyHex,
      forget: f,
      keyDestructionRecords: f.keyDestructionRecords,
      outboundAttestations: attestations,
      rebuiltContextText: rebuilt.text,
      rebuiltInputItemIdHashes: rebuilt.inputIds.map(idHashOf),
      redteamReport,
      logHead: { seq: this.store.log.events.length, hash: this.store.headHash },
    });
  }
}
