import { afterAll, expect, test } from "bun:test";
import { createDemo } from "../src/app.ts";
import { iamClient } from "../src/iam.ts";

/** Answers as IAM would, with whatever status the test wants for the end of a session. */
let ending = 200;
const iam = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch: (request) =>
    request.url.endsWith("/session/end")
      ? Response.json({}, { status: ending })
      : Response.json({ error: "invalid_session" }, { status: 401 }),
});
afterAll(() => iam.stop(true));

const origin = "https://demo.example.test";
const app = createDemo({
  name: "Demo",
  origin,
  projects: {},
  party: {
    begin: async () => ({ url: "https://issuer.example.test/", transaction: {} }),
    finish: async () => ({ subject: "someone", about: {}, reference: "r".repeat(43) }),
  } as never,
  iam: iamClient({
    origin: `http://127.0.0.1:${iam.port}`,
    tls: { ca: "", cert: "", key: "" },
  }),
});
const cookieOf = (response: Response, name: string) =>
  response.headers
    .getSetCookie()
    .find((c) => c.startsWith(`${name}=`) && !c.includes("Max-Age=0"))
    ?.split(";")[0] ?? "";
async function signIn() {
  const begun = await app.request("/auth/login");
  const transaction = cookieOf(begun, "__Host-app-transaction");
  const done = await app.request("/auth/callback?code=x", { headers: { cookie: transaction } });
  return cookieOf(done, "__Host-app-session");
}
const signOut = (cookie: string) =>
  app.request("/auth/logout", { method: "POST", headers: { cookie, origin } });

test("signing out says so only when IAM has ended the session", async () => {
  for (const [status, expected] of [
    [200, 303],
    [401, 303],
    [429, 503],
    [503, 503],
  ] as const) {
    const cookie = await signIn();
    ending = status;
    expect((await signOut(cookie)).status, String(status)).toBe(expected);
    if (expected === 303) continue;
    // The person can press the button again.
    ending = 200;
    expect((await signOut(cookie)).status).toBe(303);
  }
});

test("a name every object has is not a project", async () => {
  const headers = { cookie: await signIn() };
  for (const name of ["constructor", "missing"])
    expect((await app.request(`/api/projects/${name}`, { headers })).status, name).toBe(404);
});
