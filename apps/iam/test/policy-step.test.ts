import { expect, test } from "bun:test";
import type { PolicyInput } from "../src/policy.ts";
import { askWithStep, betterEvidence } from "../src/policy-step.ts";

const now = "2030-01-02T12:00:00.000Z";
const signals = (time: string, method: "passkey" | "password" = "passkey") => ({
  now,
  local: { weekday: 3, hour: 12, minute: 0, zone: "UTC" },
  signIn: { method, time: `2030-01-02T${time}.000Z` },
});
const input = (kind: string): PolicyInput => ({
  resource: { kind, application: "demo", key: "self" },
  action: "open",
  actionsHere: ["open"],
  boundProof: false,
  signals: signals("11:00:00"),
});

test("P2-6 a new passkey check is better evidence, unless there was one just now", () => {
  const better = { signals: { ...signals("12:00:00") } };
  expect(betterEvidence("application", signals("11:59:00"))).toEqual(better);
  expect(betterEvidence("application", signals("11:59:30", "password"))).toEqual(better);
  expect(betterEvidence("application", signals("11:59:01"))).toBeNull();
  // For an operation it is the check of exactly that one, however new the sign-in is.
  expect(betterEvidence("project", signals("12:00:00"))).toEqual({ boundProof: true });
});

test("P2-6 what better evidence would allow is asked for, never allowed", async () => {
  const proof = { boundProof: true };
  const ask = (answer: (one: PolicyInput) => boolean, better: typeof proof | null = proof) =>
    askWithStep(async (one) => (answer(one) ? "allow" : "deny"), input("project"), better);
  expect(await ask(() => true)).toBe("allow");
  expect(await ask(({ boundProof }) => boundProof)).toBe("step_up");
  expect(await ask(({ boundProof }) => boundProof, null)).toBe("deny");
  expect(await ask(() => false)).toBe("deny");
  const silent = askWithStep(() => Promise.reject(new Error("no answer")), input("project"), proof);
  expect(silent).rejects.toThrow("no answer");
});
