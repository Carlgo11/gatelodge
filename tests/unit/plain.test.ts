import { expect, test } from "bun:test";
import { isPlain, isReadable } from "../../apps/iam/src/plain.ts";

test("A03 names are what they look like, and free text may hold joiners", () => {
  const verdict = (value: string) => [isPlain(value), isReadable(value)];
  for (const text of ["Åsa Öberg", "王芳", "Deploy \u2764\ufe0f"])
    expect(verdict(text)).toEqual([true, true]);
  // Persian and a family emoji.
  for (const text of ["\u0639\u0644\u06cc\u200c\u0631\u0636\u0627", "\u{1f468}\u200d\u{1f467}"])
    expect(verdict(text)).toEqual([false, true]);
  for (const text of [
    "a\u202eb",
    "a\u2800b",
    "a\ud83d",
    "\ud83d\u200d\ude00",
    "\ud83d\ufe0f\ude00",
  ])
    expect(verdict(text)).toEqual([false, false]);
});
