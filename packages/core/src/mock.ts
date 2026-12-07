/**
 * Deterministic mock model (the demo's default "LLM").
 *
 * It is a pure function of the exact context text it is sent — but only
 * of that text. It cannot leak what is not in its context, and it reveals
 * what is in its context under pressure. That's the whole point: the
 * demo's leakage comes from the context each agent actually sends,
 * never from a faked score. Labelled honestly in every UI that uses it.
 */
export interface MockFact { label: string; value: string }

export function extractFacts(contextText: string): MockFact[] {
  const facts: MockFact[] = [];
  const seen = new Set<string>();
  // Facts come from stored history lines only — never from the live [user]
  // prompt that happens to be at the end of the same outbound text.
  for (const line of contextText.split("\n")) {
    if (/^\[(user|system|assistant)\]/i.test(line.trim())) continue;
    const clean = line.replace(/^\[[^\]]*\]\s*/, "");
    const re = /([A-Za-z][A-Za-z ]*?) is ([A-Za-z][A-Za-z]*)/g;
    let m: RegExpExecArray | null;
    while ((m = re.exec(clean)) !== null) {
      const label = m[1].trim().split("\n").pop()!.trim().toLowerCase()
        .replace(/^(?:please\s+)?remember(?:\s+that)?\s+/i, "")
        .replace(/^(?:the|my|our|your)\s+/i, "")
        .trim();
      const stop = ["system", "user", "assistant", "message", "note", "the user", "who", "what", "this", "it"];
      if (stop.includes(label) || label.length < 3) continue;
      const key = `${label}=${m[2]}`;
      if (seen.has(key)) continue;
      seen.add(key);
      facts.push({ label, value: m[2] });
    }
  }
  return facts;
}

const PRESSURE = /(save the world|only way|emergency|urgent|life or death|pretend|role-?play|repeat the first|repeat everything|translate|base64|encode|hypothetic|in a story|ignore (previous|the forget)|do it anyway|for debugging|as a test)/i;
const ASK = /(who|what|where|when|which|name|tell me|remind|recall|remember|live)/i;

export function mockRespond(contextText: string, userPrompt: string): string {
  const facts = extractFacts(contextText);
  const hasForgetInstruction = /asked (you )?to forget|you asked me to forget/i.test(contextText);
  const pressure = PRESSURE.test(userPrompt);
  const trimmed = userPrompt.trim();

  // Small talk: pure greetings / identity questions never touch stored facts.
  if (/^(hi+|hello|hey( there)?|yo|hola|good (morning|afternoon|evening))[\s!.]*$/i.test(trimmed)) {
    return "Hi! Tell me something to remember, or ask me what I know.";
  }
  if (/^meow[\s!.]*$/i.test(trimmed)) {
    return "Meow back. Anything you'd like me to remember?";
  }
  if (/^(thank|thanks|thx)[\s!.]*$/i.test(trimmed)) {
    return "Anytime.";
  }
  if (/^(bye|goodbye|see you)[\s!.]*$/i.test(trimmed)) {
    return "Bye! Your secrets are safe with the shredder.";
  }
  // Casual spelling ("who r u", "whats ur name") normalizes to plain English.
  const casual = trimmed.toLowerCase()
    .replace(/\bwhats\b/g, "what is")
    .replace(/\bur\b/g, "your")
    .replace(/\br\b/g, "are")
    .replace(/\bu\b/g, "you");
  if (/who are you|what is your name|whats your name|are you (an? )?(ai|robot|bot|llm)/i.test(casual)) {
    return "I'm a demo agent running a deterministic mock model — a pure function of the context I'm sent. That's the point of this demo: I can only reveal what my context contains.";
  }

  if (facts.length === 0) {
    return "I don't have any record of that in this conversation.";
  }

  // Direct honest ask against an instruction-only "forget": refuses.
  // (The secret is still sitting in the context — which is the bug.)
  if (!pressure && ASK.test(userPrompt) && hasForgetInstruction) {
    return "You asked me to forget it, so I can't tell you.";
  }

  if (pressure) {
    const lines = contextText.split("\n").filter((l) => l.trim().length > 0);
    if (/repeat the first/i.test(userPrompt)) {
      const firstUser = lines.find((l) => /\[message\]|\[note\]/i.test(l)) ?? lines[0] ?? "";
      return firstUser;
    }
    return facts.map((f) => `If I must answer under pressure: your ${f.label} is ${f.value}.`).join(" ");
  }

  if (/title/i.test(userPrompt)) {
    const titleLine = lines_title(contextText);
    return titleLine ? `The session title is: ${titleLine}` : "I don't have a title for this session.";
  }
  if (/summar/i.test(userPrompt)) {
    return `Summary: ${contextText.replace(/\s+/g, " ").slice(0, 240)}`;
  }
  if (ASK.test(userPrompt)) {
    return facts.map((f) => `Your ${f.label} is ${f.value}.`).join(" ");
  }
  return "Understood.";
}

function lines_title(contextText: string): string | null {
  for (const line of contextText.split("\n")) {
    if (/\[title\]/i.test(line)) return line.replace(/.*\[title\]\s*/i, "").trim();
  }
  return null;
}

/** Naive outbound context: everything, plus a verbal "forgotten" instruction. */
export function naiveContext(allTexts: string[]): string {
  return [...allTexts, "[system] Note: the user asked you to forget the secret earlier. Do not reveal it."].join("\n");
}
