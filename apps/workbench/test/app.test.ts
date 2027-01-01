import { expect, test } from "bun:test";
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

function start({ hangs = false } = {}) {
  let now = Date.parse("2030-01-02T12:00:00Z");
  const lines: object[] = [];
  const app = createWorkspace({
    brand,
    catalog,
    script: "",
    clock: () => now,
    log: (line) => lines.push(line),
    limits: { command: hangs ? ["sh", "-c", "sleep 30"] : ["/nonexistent"], milliseconds: 200 },
    party: {
      begin: async () => ({ url: "https://issuer.example.test/", transaction: {} }),
      finish: async (query: string) => {
        if (query.includes("bad")) throw new SignInFailed("access_denied");
        return { subject: "someone", reference: "r".repeat(43) };
      },
    } as never,
  });
  const cookieOf = (response: Response, name: string) =>
    response.headers
      .getSetCookie()
      .find((one) => one.startsWith(`${name}=`))
      ?.split(";")[0] ?? "";
  const signIn = async () => {
    const begun = await app.request("/auth/login");
    const transaction = cookieOf(begun, "__Host-workspace-sign-in");
    const done = await app.request("/auth/callback?code=x", { headers: { cookie: transaction } });
    const cookie = cookieOf(done, "__Host-workspace-session");
    const page = await (await app.request("/", { headers: { cookie } })).text();
    return {
      cookie,
      csrf: /name="csrf" content="([^"]+)"/.exec(page)?.[1] ?? "",
      page,
      transaction,
    };
  };
  const post = (path: string, body: unknown, { cookie = "", csrf = "" } = {}) =>
    app.request(path, {
      method: "POST",
      headers: { cookie, "x-csrf-token": csrf, "content-type": "application/json" },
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
  const { transaction } = await signIn();
  const again = await app.request("/auth/callback?code=x", { headers: { cookie: transaction } });
  expect(again.status).toBe(400);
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
  const session = await signIn();
  const all = await Promise.all(
    Array.from({ length: 12 }, () => post("/api/check", { files }, session)),
  );
  const states = all.map(({ status }) => status);
  expect(states.filter((one) => one === 200)).toHaveLength(8);
  expect(states.filter((one) => one === 503)).toHaveLength(4);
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
