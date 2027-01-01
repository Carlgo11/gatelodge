import { afterAll, beforeEach, expect, test } from "bun:test";
import { cerbosEvaluator, noticing, type PolicyInput, PolicyUnavailable } from "../src/policy.ts";

type Answer = ReturnType<typeof honest>;
const honest = (question: { requestId: string }, effect = "EFFECT_ALLOW") => ({
  requestId: question.requestId,
  cerbosCallId: "call",
  results: [
    {
      resource: { id: "resource", kind: "project", policyVersion: "r1" },
      actions: { read: effect },
      meta: { actions: { read: { matchedPolicy: "resource.project.vr1" } } },
    },
  ],
});
let respond: (question: { requestId: string }) => Response | Promise<Response>;
let questions: unknown[] = [];
const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch: async (request) => {
    const question = await request.json();
    questions.push(question);
    return respond(question);
  },
});
afterAll(() => server.stop(true));
beforeEach(() => {
  questions = [];
});

const input: PolicyInput = {
  resource: { kind: "project", application: "demo", key: "staging" },
  action: "read",
  actionsHere: ["read"],
  boundProof: false,
  signals: {
    now: "2030-01-01T00:00:00.000Z",
    local: { weekday: 2, hour: 0, minute: 0, zone: "UTC" },
    signIn: { method: "passkey", time: "2030-01-01T00:00:00.000Z" },
  },
};
const origin = `http://127.0.0.1:${server.port}`;
const evaluate = cerbosEvaluator({ origin, revision: "r1", timeout: 200 });

test("returns the effect for the exact question", async () => {
  respond = (question) => Response.json(honest(question));
  expect(await evaluate(input)).toBe("allow");
  respond = (question) => Response.json(honest(question, "EFFECT_DENY"));
  expect(await evaluate(input)).toBe("deny");
});

test("PV5 the policy service learns named facts, and no ID of a person or resource", async () => {
  respond = (question) => Response.json(honest(question));
  await evaluate(input);
  expect(questions).toEqual([
    {
      requestId: expect.any(String),
      includeMeta: true,
      principal: {
        id: "person",
        roles: ["authenticated"],
        attr: { actionsHere: ["read"], boundProof: false, signals: input.signals },
      },
      resources: [
        {
          actions: ["read"],
          resource: {
            id: "resource",
            kind: "project",
            policyVersion: "r1",
            attr: { application: "demo", key: "staging" },
          },
        },
      ],
    },
  ]);
});

type Result = Answer["results"][number];
const altered = (change: (result: Result) => object) => (answer: Answer) => ({
  ...answer,
  results: answer.results.map((result) => ({ ...result, ...change(result) })),
});
const resource = (change: object) =>
  altered(({ resource }) => ({ resource: { ...resource, ...change } }));
const broken: Record<string, (answer: Answer) => unknown> = {
  "another request": (a) => ({ ...a, requestId: "other" }),
  "no results": (a) => ({ ...a, results: [] }),
  "two results": (a) => ({ ...a, results: [...a.results, ...a.results] }),
  "another resource": resource({ id: "other" }),
  "another kind": resource({ kind: "other" }),
  "another revision": resource({ policyVersion: "r2" }),
  "no matching policy": altered(() => ({
    meta: { actions: { read: { matchedPolicy: "NO_MATCH" } } },
  })),
  "no source": altered(() => ({ meta: undefined })),
  "another action": altered(() => ({ actions: { deploy: "EFFECT_ALLOW" } })),
  "an extra action": altered(({ actions }) => ({
    actions: { ...actions, deploy: "EFFECT_ALLOW" },
  })),
  "an unknown effect": altered(() => ({ actions: { read: "allow" } })),
  "an empty object": () => ({}),
};
for (const [name, damage] of Object.entries(broken))
  test(`P04 an answer with ${name} is unavailable, not a decision`, async () => {
    respond = (question) => Response.json(damage(honest(question)));
    await expect(evaluate(input)).rejects.toThrow(PolicyUnavailable);
  });

const failures: Record<string, () => Response | Promise<Response>> = {
  "an error status": () => new Response("{}", { status: 500 }),
  "text that is not JSON": () => new Response("allow"),
  "a redirect": () => Response.redirect(`${origin}/elsewhere`, 307),
  "an oversized body": () => new Response("x".repeat(20_000)),
  silence: () => Bun.sleep(1000).then(() => new Response("{}")),
};
for (const [name, answer] of Object.entries(failures))
  test(`P04 ${name} is unavailable, not a decision`, async () => {
    respond = answer;
    await expect(evaluate(input)).rejects.toThrow(PolicyUnavailable);
  });

test("P04 a service that is not there is unavailable", async () => {
  const nowhere = cerbosEvaluator({ origin: "http://127.0.0.1:1", revision: "r1", timeout: 200 });
  await expect(nowhere(input)).rejects.toThrow(PolicyUnavailable);
});

test("PV1 only an answer with the expected revision counts as one", async () => {
  const answers: (() => Promise<"allow" | "deny">)[] = [
    () => Promise.reject(new PolicyUnavailable("down")),
    async () => "deny",
    () => Promise.reject(new PolicyUnavailable("down")),
  ];
  let time = 0;
  const noticed = noticing(
    () => answers.shift()?.() ?? Promise.reject(),
    () => new Date(++time),
  );
  await expect(noticed.evaluator(input)).rejects.toThrow(PolicyUnavailable);
  expect(noticed.answeredAt()).toBeNull();
  expect(noticed.failedAt()).toEqual(new Date(1));
  expect(await noticed.evaluator(input)).toBe("deny");
  expect(noticed.answeredAt()).toEqual(new Date(2));
  await expect(noticed.evaluator(input)).rejects.toThrow(PolicyUnavailable);
  expect(noticed.answeredAt()).toEqual(new Date(2));
  expect(noticed.failedAt()).toEqual(new Date(3));
});
