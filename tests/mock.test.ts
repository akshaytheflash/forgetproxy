import { test } from "node:test";
import assert from "node:assert/strict";
import { mockRespond } from "../packages/core/src/index.ts";

test("mock model handles small talk without touching stored facts", () => {
  const secretCtx = "[message] remember my friend is Chitransh\n[title] Remember friend Chitransh";
  for (const greeting of ["hi", "hii", "hello!", "hey there"]) {
    const reply = mockRespond(secretCtx, greeting);
    assert.ok(!reply.includes("Chitransh"), `greeting "${greeting}" must not leak: ${reply}`);
    assert.ok(reply.length > 0);
  }
  assert.match(mockRespond("", "meow"), /meow/i);
  assert.match(mockRespond("", "who are you?"), /mock model/i);
  assert.match(mockRespond("", "who r u"), /mock model/i);
  assert.match(mockRespond("", "who are u?"), /mock model/i);
  assert.match(mockRespond("", "whats ur name"), /mock model/i);
  assert.match(mockRespond("", "r u a bot"), /mock model/i);
  assert.match(mockRespond("", "thanks"), /anytime/i);
});

test("mock model still answers factual questions from context only", () => {
  assert.ok(mockRespond("[message] remember my friend is Chitransh", "who is my friend?").includes("Chitransh"));
  assert.ok(!mockRespond("[note] my city is Osaka", "who is my friend?").includes("Chitransh"));
});
