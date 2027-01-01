import { expect, test } from "bun:test";
import { base32, codeAt, matchingStep, stepOf } from "../src/totp.ts";

const secret = Buffer.from("12345678901234567890");

// RFC 6238, appendix B. The last six of its eight digits.
test.each([
  [59, "287082"],
  [1111111109, "081804"],
  [1111111111, "050471"],
  [1234567890, "005924"],
  [2000000000, "279037"],
  [20000000000, "353130"],
])("the code at %d seconds", (seconds, code) => {
  expect(codeAt(secret, stepOf(new Date(seconds * 1000)))).toBe(code);
});

test("accepts one step of clock drift and nothing else", () => {
  const at = new Date(1111111111_000);
  const now = stepOf(at);
  for (const step of [now - 1, now, now + 1])
    expect(matchingStep(secret, codeAt(secret, step), at)).toBe(step);
  for (const step of [now - 2, now + 2])
    expect(matchingStep(secret, codeAt(secret, step), at)).toBeNull();
  for (const code of ["", "12345", "1234567", "abcdef", "２８７０８２"])
    expect(matchingStep(secret, code, at)).toBeNull();
});

test("RFC 4648 base32 without padding", () => {
  expect(base32(Buffer.from("foobar"))).toBe("MZXW6YTBOI");
});
