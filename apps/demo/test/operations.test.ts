import { afterAll, expect, test } from "bun:test";
import { createDemo } from "../src/app.ts";
import { iamClient } from "../src/iam.ts";

const origin = "https://demo.example.test";
const OPERATION = "11111111-1111-4111-8111-111111111111";
const STAGING = "22222222-2222-4222-8222-222222222222";
let decision = "step_up";
let applied = 200;
const asked: { path: string; body: unknown }[] = [];
const iam = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  async fetch(request) {
    const path = new URL(request.url).pathname.split("/v1/")[1] ?? "";
    asked.push({ path, body: await request.json() });
    if (path === "check") return Response.json({ decision, operation: OPERATION });
    if (path === "operations")
      return Response.json({ decision: applied === 200 ? "allow" : "deny" }, { status: applied });
    return Response.json({ error: "invalid_session" }, { status: 401 });
  },
});
afterAll(() => iam.stop(true));

let next = 0;
const app = createDemo({
  name: "Demo",
  origin,
  projects: { staging: STAGING },
  confirm: "https://id.example.test/confirm",
  party: {
    begin: async () => ({ url: "https://issuer.example.test/", transaction: {} }),
    finish: async () => ({ subject: "someone", about: {}, reference: `r${next++}` }),
  } as never,
  iam: iamClient({ origin: `http://127.0.0.1:${iam.port}`, tls: { ca: "", cert: "", key: "" } }),
});
const cookieOf = (response: Response, name: string) =>
  response.headers
    .getSetCookie()
    .find((c) => c.startsWith(`${name}=`) && !c.includes("Max-Age=0"))
    ?.split(";")[0] ?? "";
async function signIn() {
  const begun = await app.request("/auth/login");
  const headers = { cookie: cookieOf(begun, "__Host-app-transaction") };
  return cookieOf(await app.request("/auth/callback?code=x", { headers }), "__Host-app-session");
}
const post = (path: string, cookie: string, from = origin) =>
  app.request(path, {
    method: "POST",
    headers: { cookie, origin: from, "content-type": "application/x-www-form-urlencoded" },
    body: "version=7",
  });
const paths = () => asked.map(({ path }) => path);

test("S02 a deployment is asked for, confirmed elsewhere, and made once from what was asked", async () => {
  const cookie = await signIn();
  asked.length = 0;
  const sent = await post("/projects/staging/deploy", cookie);
  expect([sent.status, sent.headers.get("location")]).toEqual([
    303,
    `https://id.example.test/confirm?id=${OPERATION}`,
  ]);
  const change = { action: "deploy", resourceId: STAGING, change: { version: "7" } };
  expect(asked[0]?.body).toMatchObject(change);
  // Coming back is a link, so it only shows what waits.
  const back = await app.request(`/confirmed?operation=${OPERATION}`, { headers: { cookie } });
  // The demo can't tell yet whether it was confirmed, so it must not say so.
  expect(await back.text()).not.toContain("Confirmed");
  expect(paths()).toEqual(["check"]);
  // Another sign-in and another site can't finish it.
  expect((await post(`/operations/${OPERATION}`, await signIn())).status).toBe(400);
  expect((await post(`/operations/${OPERATION}`, cookie, "https://evil.test")).status).toBe(403);
  expect(paths()).not.toContain("operations");
  // A refusal deploys nothing and can be tried again after the passkey.
  applied = 403;
  expect((await post(`/operations/${OPERATION}`, cookie)).status).toBe(403);
  applied = 200;
  expect((await post(`/operations/${OPERATION}`, cookie)).status).toBe(303);
  expect(asked.at(-1)?.body).toMatchObject({ operation: OPERATION, ...change });
  expect((await post(`/operations/${OPERATION}`, cookie)).status).toBe(400);
});

test("S02 nothing is asked for from another site, or done without a passkey", async () => {
  const cookie = await signIn();
  asked.length = 0;
  expect((await post("/projects/staging/deploy", cookie, "https://evil.test")).status).toBe(403);
  expect((await post("/projects/__proto__/deploy", cookie)).status).toBe(400);
  expect(asked).toEqual([]);
  for (const answer of ["allow", "deny"]) {
    decision = answer;
    expect((await post("/projects/staging/deploy", cookie)).status, answer).toBe(403);
  }
});
