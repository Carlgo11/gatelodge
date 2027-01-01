import { expect, test } from "bun:test";
import { readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SignInFailed } from "../../demo/src/relying-party.ts";
import { brandingSchema, loadBrand } from "../../iam/src/web/branding.ts";
import { createWorkspace } from "../src/app.ts";
import { catalog } from "./made-up.ts";

const example = await Bun.file(
  join(import.meta.dir, "../../../examples/policies/application.yaml"),
).text();
const files = [{ name: "application.yaml", text: example }];
const brand = await loadBrand(brandingSchema.parse({}));

function start({ hangs = false, milliseconds = 0 } = {}) {
  let now = Date.parse("2030-01-02T12:00:00Z");
  const lines: object[] = [];
  const app = createWorkspace({
    brand,
    origin: "https://policies.example.test",
    catalog,
    script: "",
    clock: () => now,
    log: (line) => lines.push(line),
    limits: {
      command: hangs ? ["sh", "-c", "exec sleep 30"] : ["/nonexistent"],
      milliseconds: 200,
    },
    ...(milliseconds ? { milliseconds } : {}),
    party: {
      begin: async () => ({ url: "https://issuer.example.test/", transaction: {} }),
      finish: async (query: string) => {
        if (new URLSearchParams(query).has("bad")) throw new SignInFailed("access_denied");
        const subject = new URLSearchParams(query).get("who") ?? "someone";
        return { subject, reference: "r".repeat(43), about: {} };
      },
    } as never,
  });
  const cookieOf = (response: Response, name: string) =>
    response.headers
      .getSetCookie()
      .find((one) => one.startsWith(`${name}=`))
      ?.split(";")[0] ?? "";
  const signIn = async (who: string = crypto.randomUUID()) => {
    const begun = await app.request("/auth/login");
    const transaction = cookieOf(begun, "__Host-workspace-sign-in");
    const done = await app.request(`/auth/callback?code=x&who=${who}`, {
      headers: { cookie: transaction },
    });
    const cookie = cookieOf(done, "__Host-workspace-session");
    const page = await (await app.request("/", { headers: { cookie } })).text();
    return {
      cookie,
      csrf: /name="csrf" content="([^"]+)"/.exec(page)?.[1] ?? "",
      page,
      transaction,
    };
  };
  const post = (
    path: string,
    body: unknown,
    { cookie = "", csrf = "" } = {},
    origin = "https://policies.example.test",
  ) =>
    app.request(path, {
      method: "POST",
      headers: { cookie, origin, "x-csrf-token": csrf, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  return { app, signIn, post, lines, pass: (ms: number) => (now += ms) };
}
const HOUR = 60 * 60_000;
const PATHS = ["read", "change", "check", "try", "compare", "pack", "cases"].map(
  (one) => `/api/${one}`,
);

test("P3-1 without a session there is only the sign-in", async () => {
  const { app, post } = start();
  const page = await (await app.request("/")).text();
  expect(page).toContain("/auth/login");
  expect(page).not.toContain("wiki");
  for (const path of PATHS) expect((await post(path, { files })).status, path).toBe(401);
  expect((await app.request("/api/read")).status).toBe(404);
});

test("P3-1 a request needs the token of the page, and a session ends after an hour", async () => {
  const { app, signIn, post, pass } = start();
  const session = await signIn();
  expect((await post("/api/read", { files }, session)).status).toBe(200);
  expect((await post("/api/read", { files }, { ...session, csrf: "x" })).status).toBe(403);
  expect((await post("/auth/logout", {}, { ...session, csrf: "" })).status).toBe(403);
  // Using it does not make it longer, because nobody asks whether the grant still holds.
  pass(HOUR - 1000);
  expect((await post("/api/read", { files }, session)).status).toBe(200);
  pass(1000);
  expect((await post("/api/read", { files }, session)).status).toBe(401);
  expect(await (await app.request("/", { headers: { cookie: session.cookie } })).text()).toContain(
    "/auth/login",
  );
});

test("P3-1 an answer of the issuer works once, and a refusal starts nothing", async () => {
  const { app, signIn } = start();
  await signIn();
  // The browser no longer has it, and the code works once at the issuer.
  expect((await app.request("/auth/callback?code=x")).status).toBe(400);
  const begun = await app.request("/auth/login");
  const cookie = begun.headers.getSetCookie()[0]?.split(";")[0] ?? "";
  const refused = await app.request("/auth/callback?bad", { headers: { cookie } });
  expect(refused.status).toBe(400);
  expect(refused.headers.getSetCookie().join()).not.toContain("workspace-session");
});

test("P3-1 signing out ends the session", async () => {
  const { signIn, post } = start();
  const session = await signIn();
  expect((await post("/auth/logout", {}, session)).status).toBe(200);
  expect((await post("/api/read", { files }, session)).status).toBe(401);
});

test("P3-4 what was not changed comes back as it was, and a change is seen", async () => {
  const { signIn, post } = start();
  const session = await signIn();
  const { page } = await (await post("/api/read", { files }, session)).json();
  const [{ rules, kind, actions }] = page.blocks;
  const ask = async (rules: unknown) =>
    (
      await post(
        "/api/change",
        { files, change: { type: "rules", kind, action: actions[0], rules } },
        session,
      )
    ).json();
  expect((await ask(rules)).files).toEqual(files);
  const more = structuredClone(rules);
  more[0].when[0].condition.values = ["SE"];
  const changed = await ask(more);
  expect(changed.files[0].text).toContain('"SE"');
  expect(changed.page.blocks[0].rules[0].when[0].condition.values).toEqual(["SE"]);
  more[0].when[0].condition.values = ['"'];
  const refused = await ask(more);
  expect(refused).toEqual({ refused: expect.stringContaining("A text can have") });
});

test("P3-5 too much is refused, and what cannot be simulated is no decision", async () => {
  const { signIn, post } = start();
  const session = await signIn();
  const status = async (files: unknown) => (await post("/api/read", { files }, session)).status;
  const named = (count: number) =>
    Array.from({ length: count }, (_, at) => ({ name: `${"a".repeat(at + 1)}.yaml`, text: "" }));
  expect(await status(named(60))).toBe(200);
  expect(await status(named(61))).toBe(400);
  expect(await status([{ name: "a.yaml", text: "x".repeat(200_001) }])).toBe(400);
  expect(await status([{ name: "../a.yaml", text: "" }])).toBe(400);
  expect(await status([...files, ...files])).toBe(400);
  expect((await post("/api/read", { files, more: "x".repeat(2_100_000) }, session)).status).toBe(
    413,
  );
  const { problems, ran } = await (await post("/api/check", { files }, session)).json();
  expect(problems.join()).toContain("can't be started");
  expect(ran).toEqual({ made: 0, own: 0 });
});

test("P3-5 only some simulations run at once, and the others are told to wait", async () => {
  const { signIn, post } = start({ hangs: true });
  const people = await Promise.all(Array.from({ length: 6 }, () => signIn()));
  const all = await Promise.all(
    people.flatMap((one) => [1, 2, 3].map(() => post("/api/check", { files }, one))),
  );
  const states = all.map(({ status }) => status);
  // Two for each person, and eight for all of them.
  expect(states.slice(0, 3)).toEqual([200, 200, 503]);
  expect(states.filter((one) => one === 200)).toHaveLength(8);
});

const temporary = async () =>
  (await readdir(tmpdir())).filter((name) => /^(workspace|workbench)-/.test(name)).sort();
test("P3-5 and P3-6 work that takes too long ends with all it started, and leaves nothing", async () => {
  const { signIn, post } = start({ hangs: true, milliseconds: 300 });
  const before = await temporary();
  const session = await signIn();
  const begun = performance.now();
  const answer = await (await post("/api/read", { files: slow() }, session)).json();
  expect(answer).toEqual({ refused: expect.stringContaining("was stopped") });
  expect(performance.now() - begun).toBeLessThan(3000);
  expect(await temporary()).toEqual(before);
});
/** Files that take long to read: many parts that could belong together. */
const slow = () =>
  Array.from({ length: 10 }, (_, at) => ({
    name: `slow${at}.yaml`,
    text: `apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: a_1
  resource: kind${at}
  rules:
${`    - actions: [open]
      effect: EFFECT_ALLOW
      roles: [authenticated]
      condition: { match: { expr: '${Array(400).fill("a").join("||")}' } }
`.repeat(40)}`,
  }));

test("P3-5 while one person's files are read, the service answers others", async () => {
  const { app, signIn, post } = start({ milliseconds: 2000 });
  const session = await signIn();
  const reading = post("/api/read", { files: slow() }, session);
  let longest = 0;
  for (let n = 0; n < 20; n++) {
    const begun = performance.now();
    expect((await app.request("/health")).status).toBe(200);
    longest = Math.max(longest, performance.now() - begun);
    await Bun.sleep(25);
  }
  expect(longest).toBeLessThan(500);
  await reading;
});

test("P3-5 conditions deep inside each other need no more than others", async () => {
  const { signIn, post } = start();
  const session = await signIn();
  const { page } = await (await post("/api/read", { files }, session)).json();
  const [{ rules, kind, actions }] = page.blocks;
  let deep: object = rules[0].when[0];
  for (let n = 0; n < 30; n++) deep = { type: n % 2 ? "any" : "all", of: [deep, rules[0].when[0]] };
  const wanted = [{ ...rules[0], when: [...rules[0].when, deep] }];
  const change = { type: "rules", kind, action: actions[0], rules: wanted };
  const answer = await (await post("/api/change", { files, change }, session)).json();
  expect(JSON.stringify(answer)).not.toContain("was stopped");
});

test("P3-1 others can begin any number of sign-ins, and a request needs the page's own origin", async () => {
  const { app, signIn, post } = start();
  const begun = await app.request("/auth/login");
  const cookie = begun.headers.getSetCookie()[0]?.split(";")[0] ?? "";
  for (let n = 0; n < 1100; n++) await app.request("/auth/login");
  const done = await app.request("/auth/callback?code=x", { headers: { cookie } });
  expect(done.status).toBe(302);
  const forged = cookie.slice(0, -4) + (cookie.endsWith("AAAA") ? "BBBB" : "AAAA");
  const refused = await app.request("/auth/callback?code=x", { headers: { cookie: forged } });
  expect(refused.status).toBe(400);
  const session = await signIn();
  for (const origin of ["https://evil.example", ""])
    expect((await post("/api/read", { files }, session, origin)).status, origin).toBe(403);
});

test("P3-5 the limits are those of a person, however often they sign in", async () => {
  const { signIn, post } = start({ hangs: true });
  const mine = await Promise.all([1, 2, 3].map(() => signIn("robin")));
  const states = await Promise.all(
    mine.map(async (one) => (await post("/api/check", { files }, one)).status),
  );
  expect(states.toSorted()).toEqual([200, 200, 503]);
  const other = await signIn("kim");
  for (let n = 0; n < 5; n++) await signIn("robin");
  // Robin's oldest have ended, and nobody else's.
  const reads = async (who: { cookie: string; csrf: string }) =>
    (await post("/api/read", { files }, who)).status;
  expect([await reads(mine[0] ?? other), await reads(other)]).toEqual([401, 200]);
});

test("P3-5 a request holds a place while it arrives and until its answer is taken", async () => {
  const { app, signIn, post } = start();
  const session = await signIn();
  const slowly = () => {
    let end = () => {};
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("{"));
        end = () => controller.close();
      },
    });
    const headers = {
      cookie: session.cookie,
      "x-csrf-token": session.csrf,
      origin: "https://policies.example.test",
    };
    return { answer: app.request("/api/read", { method: "POST", headers, body }), end };
  };
  const two = [slowly(), slowly()];
  await Bun.sleep(200);
  expect((await post("/api/read", { files }, session)).status).toBe(503);
  for (const { answer, end } of two) {
    end();
    expect((await answer).status).toBe(400);
  }
  const read = () => post("/api/read", { files }, session);
  const [taken, left] = [await read(), await read()];
  expect((await read()).status).toBe(503);
  expect((await taken.json()).files).toEqual(files);
  await left.body?.cancel();
  expect((await read()).status).toBe(200);
});

test("P3-5 whoever leaves the queue gives up the place in it", async () => {
  const { app, signIn, post } = start({ hangs: true, milliseconds: 1500 });
  const people = await Promise.all(Array.from({ length: 5 }, () => signIn()));
  const leave = new AbortController();
  const ask = ({ cookie, csrf }: { cookie: string; csrf: string }, signal?: AbortSignal) =>
    app.request("/api/check", {
      method: "POST",
      headers: { cookie, "x-csrf-token": csrf, origin: "https://policies.example.test" },
      body: JSON.stringify({ files }),
      ...(signal ? { signal } : {}),
    });
  const [first, ...others] = people as [(typeof people)[0], ...typeof people];
  const running = [ask(first), ask(first)];
  await Bun.sleep(50);
  const waiting = others.slice(0, 3).flatMap((one) => [1, 2].map(() => ask(one, leave.signal)));
  await Bun.sleep(50);
  const last = others[3] ?? first;
  expect((await post("/api/check", { files }, last)).status).toBe(503);
  leave.abort();
  await Promise.allSettled(waiting);
  expect((await ask(last)).status).toBe(200);
  await Promise.all(running);
});

test("P3-6 the log names routes, and nothing of a draft", async () => {
  const { signIn, post, lines } = start();
  const session = await signIn();
  await post(
    "/api/read",
    { files: [{ name: "secretname.yaml", text: "a: secret-text" }] },
    session,
  );
  await post("/api/change", { files, change: "secret-change" }, session);
  const log = JSON.stringify(lines);
  expect(log).toContain("/api/read");
  expect(log).not.toContain("secret");
  expect(log).not.toContain("someone");
});

test("P3-3 cases of one's own are kept in the files", async () => {
  const { signIn, post } = start();
  const session = await signIn();
  const question = {
    resource: { kind: "application", application: "wiki", key: "self" },
    action: "open",
    actionsHere: ["open"],
    boundProof: false,
    signals: {
      now: "2030-01-02T12:00:00.000Z",
      local: { weekday: 3, hour: 12, minute: 0, zone: "UTC" },
      signIn: { method: "passkey", time: "2030-01-02T11:59:00.000Z" },
    },
  };
  const own = [{ name: "mine", question, expected: "deny" }];
  const ask = async (body: object) => (await post("/api/cases", body, session)).json();
  expect(await ask({ files })).toMatchObject({ own: [], other: [] });
  const kept = await ask({ files, own });
  expect(kept.files.map(({ name }: { name: string }) => name)).toEqual([
    "application.yaml",
    "cases_test.yaml",
  ]);
  expect((await ask({ files: kept.files })).own).toEqual(own);
  expect((await ask({ files: kept.files, own: [] })).files).toEqual(files);
  const other = [...files, { name: "cases_test.yaml", text: "name: theirs" }];
  expect(await ask({ files: other, own })).toEqual({ refused: expect.any(String) });
});

test("P3-5 a small request that is hard to check takes no memory of the server", async () => {
  const { signIn, post } = start();
  const session = await signIn();
  const group = (of: unknown[]) => ({ type: "all", of });
  let when = Array(50).fill(group(Array(50).fill(0)));
  for (let n = 0; n < 130; n++) when = [group(when)];
  const rules = [{ place: {}, when }];
  const change = { type: "rules", kind: "application", action: "open", rules };
  // The most this process has ever had, from now on.
  await Bun.write("/proc/self/clear_refs", "5");
  const most = async () =>
    Number(/VmHWM:\s+(\d+)/.exec(await Bun.file("/proc/self/status").text())?.[1]) / 1024;
  const before = await most();
  const refused = await post("/api/change", { files, change }, session);
  expect([refused.status, (await refused.json()).error]).toEqual([400, "invalid_request"]);
  expect((await most()) - before).toBeLessThan(200);
});
