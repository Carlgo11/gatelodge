import { afterEach, expect, test } from "bun:test";
import { type PolicyInput, PolicyUnavailable } from "../src/policy.ts";
import { type Answer, askAtStart, askUntilAnswered, judge } from "../src/policy-questions.ts";

const unavailable = () => Promise.reject(new PolicyUnavailable("down"));
/** Decides like a policy that only looks at the grant. */
const byGrant = async ({ action, actionsHere }: PolicyInput) =>
  actionsHere.includes(action) ? ("allow" as const) : ("deny" as const);
const GOOD = { portal: "allow", granted: "allow", refused: "deny" } as const;
const asking = (evaluator: (input: PolicyInput) => Promise<"allow" | "deny">) => ({
  evaluator,
  clientIds: ["admin", "demo", "other"],
  timeZone: "Europe/Stockholm",
});
const quick = { wait: 40, pause: 1 };
let stop = new AbortController();
afterEach(() => {
  stop.abort();
  stop = new AbortController();
});

test("PV8 three questions are asked, about nobody, with a sign-in of this moment", async () => {
  const asked: PolicyInput[] = [];
  const answers = await askUntilAnswered(
    asking(async (input) => {
      asked.push(input);
      return byGrant(input);
    }),
    quick,
  );
  expect(answers).toEqual(GOOD);
  expect(asked.map(({ resource, actionsHere }) => [resource, actionsHere])).toEqual([
    [{ kind: "application", application: "admin", key: "self" }, ["open"]],
    [{ kind: "application", application: "demo", key: "self" }, ["open"]],
    [{ kind: "application", application: "demo", key: "self" }, []],
  ]);
  for (const { action, boundProof, signals } of asked) {
    expect({ action, boundProof }).toEqual({ action: "open", boundProof: false });
    expect(signals.signIn).toEqual({ method: "passkey", time: signals.now });
    expect(signals.local.zone).toBe("Europe/Stockholm");
    expect(Math.abs(Date.now() - Date.parse(signals.now))).toBeLessThan(5000);
  }
});

test("PV8 without an application but the portal, one question is left out", async () => {
  const answers = await askUntilAnswered({ ...asking(byGrant), clientIds: ["admin"] }, quick);
  expect(answers).toEqual({ portal: "allow", refused: "deny" });
  expect(judge(answers)).toEqual({ problems: [], warnings: [] });
});

test("PV8 only what must hold is a problem, and no answer is never a right one", () => {
  const found = (change: Partial<Record<keyof typeof GOOD, Answer>>) => {
    const { problems, warnings } = judge({ ...GOOD, ...change });
    return [problems.length, warnings.length];
  };
  expect(found({})).toEqual([0, 0]);
  expect(found({ portal: "deny" })).toEqual([1, 0]);
  expect(found({ granted: "deny" })).toEqual([0, 1]);
  expect(found({ refused: "allow" })).toEqual([1, 0]);
  for (const name of ["portal", "granted", "refused"])
    expect(found({ [name]: "unavailable" })[0], name).toBe(1);
});

test("PV8 it asks again until the service is up, but not for ever", async () => {
  let calls = 0;
  const late = asking((input) => (++calls > 9 ? byGrant(input) : unavailable()));
  expect(await askUntilAnswered(late, { wait: 5000, pause: 1 })).toEqual(GOOD);
  const never = await askUntilAnswered(asking(unavailable), quick);
  expect(never).toEqual({ portal: "unavailable", granted: "unavailable", refused: "unavailable" });
});

test("PV8 at the start the log says once that nothing answers, and the answers when they come", async () => {
  const lines: object[] = [];
  let up = false;
  const service = asking((input) => (up ? byGrant(input) : unavailable()));
  const done = askAtStart(service, (line) => lines.push(line), stop.signal, { wait: 5, pause: 1 });
  while (lines.length === 0) await Bun.sleep(1);
  await Bun.sleep(30);
  expect(lines).toHaveLength(1);
  expect(lines[0]).toMatchObject({
    policyAnswers: { portal: "unavailable" },
    problems: [expect.stringContaining("no answer")],
  });
  up = true;
  await done;
  expect(lines.slice(1)).toEqual([{ policyAnswers: GOOD }]);
});

test("PV8 stopping the service ends the questions without a line", async () => {
  const lines: object[] = [];
  const done = askAtStart(asking(unavailable), (line) => lines.push(line), stop.signal);
  await Bun.sleep(5);
  stop.abort();
  await done;
  expect(lines).toEqual([]);
});

test("PV8 an unexpected fault is no answer, and stops nothing", async () => {
  const lines: object[] = [];
  const faulty = asking(() => {
    throw new TypeError("canary");
  });
  const done = askAtStart(faulty, (line) => lines.push(line), stop.signal, quick);
  while (lines.length === 0) await Bun.sleep(1);
  stop.abort();
  await done;
  expect(lines).toMatchObject([{ policyAnswers: { portal: "unavailable" } }]);
  expect(JSON.stringify(lines)).not.toContain("canary");
});
