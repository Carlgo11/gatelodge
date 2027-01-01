import { expect, test } from "bun:test";
import { asking, MISTAKES } from "../src/questions.ts";
import { Refused } from "../src/runtime.ts";

/** Someone at the terminal who gives these answers, and what they are told. */
function terminal(...answers: (string | null)[]) {
  const said: string[] = [];
  const ask = asking(
    () => answers.shift() ?? null,
    (line) => said.push(line),
  );
  return { ask, said, left: answers };
}

test("I05 a wrong answer is asked for again at once, and says what is wrong", () => {
  const { ask, said, left } = terminal("short", " ".repeat(20), "Lost both keys ", "next");
  expect(ask("Reason:", MISTAKES.reason)).toBe("Lost both keys");
  expect(said).toEqual([
    "That has 5 characters. It needs 10 to 500.",
    "That has 0 characters. It needs 10 to 500.",
  ]);
  expect(left).toEqual(["next"]);
});

test("I05 addresses and names follow the rules of the account", () => {
  const { ask, said } = terminal("nobody", "a@example.test", "", "x".repeat(201), "Ann");
  expect(ask("Address:", MISTAKES.email)).toBe("a@example.test");
  expect(ask("Name:", MISTAKES.name)).toBe("Ann");
  expect(said).toEqual([
    "That is not an email address.",
    "That has 0 characters. It needs 1 to 200.",
    "That has 201 characters. It needs 1 to 200.",
  ]);
});

test("I05 Enter alone is told what is missing, and the end of the input does not ask forever", () => {
  // Bun's prompt gives null for both.
  const first = terminal(null, null, "short", null, "Lost both keys");
  expect(first.ask("Reason:", MISTAKES.reason)).toBe("Lost both keys");
  expect(first.said[0]).toBe("That has 0 characters. It needs 10 to 500.");
  const { ask, said } = terminal("short");
  expect(() => ask("Reason:", MISTAKES.reason)).toThrow(Refused);
  expect(said).toHaveLength(4);
});
