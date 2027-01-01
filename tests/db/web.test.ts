import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { assertUnprivileged } from "../../apps/iam/src/database.ts";
import { initialize } from "../../apps/iam/src/enrollment.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { createApp } from "../../apps/iam/src/web/app.ts";
import { loadBrands } from "../../apps/iam/src/web/branding.ts";
import { SoftAuthenticator } from "./authenticator.ts";
import { Browser, config, ORIGIN, PROXY } from "./browser.ts";
import { freshDatabase } from "./database.ts";

// Nothing in this file signs in for an application. signin.test.ts does.
const unused = async () => {
  throw new Error("not part of these tests");
};
const noPolicy = { revision: "none", digest: "none", evaluator: unused };
const noIssuer = {
  login: unused,
  acceptLogin: unused,
  rejectLogin: unused,
  consent: unused,
  acceptConsent: unused,
  rejectConsent: unused,
};

let db: Awaited<ReturnType<typeof freshDatabase>>;
let app: ReturnType<typeof createApp>;
let logs: string[];
beforeEach(async () => {
  db = await freshDatabase();
  logs = [];
  const log = (line: object) => logs.push(JSON.stringify(line));
  app = createApp({
    config,
    context: db.runtime,
    policy: noPolicy,
    issuer: noIssuer,
    script: "",
    brand: await loadBrands(config.branding),
    log,
  });
});
afterEach(() => db.close());

const OWNER = { email: "owner@example.test", displayName: "Owner" };
const browserAt = async (path: string) => {
  const browser = new Browser(app);
  await browser.open(path);
  return browser;
};
async function activeOwner() {
  const { secret } = await initialize(db.operator, OWNER);
  const browser = await browserAt("/enroll");
  expect((await browser.post("/enrollment/redeem", { invitation: secret })).status).toBe(200);
  const keys = [new SoftAuthenticator(), new SoftAuthenticator()] as const;
  for (const key of keys) await browser.register("enroll", key);
  await browser.open("/login");
  expect((await browser.authenticate({ purpose: "login" }, keys[0])).status).toBe(200);
  await browser.open("/profile");
  return { browser, keys, secret };
}

describe("S04 activity on the login site", () => {
  test("pressing something keeps the session, loading a page does not", async () => {
    const { browser } = await activeOwner();
    db.clock.advance(20 * MINUTE);
    expect((await browser.open("/profile")).response.status).toBe(200);
    db.clock.advance(9 * MINUTE);
    // Fails, but only a page from this site can send it.
    await browser.post(`/sessions/${crypto.randomUUID()}/end`);
    db.clock.advance(29 * MINUTE);
    expect((await browser.open("/profile")).response.status).toBe(200);
    db.clock.advance(MINUTE);
    expect((await browser.open("/profile")).response.status).toBe(302);
  });
});

describe("login service boundary", () => {
  test("writes need the exact origin, a page token and JSON", async () => {
    const browser = await browserAt("/login");
    const attempt = async (headers: Record<string, string | null>) =>
      (
        await browser.send("/passkeys/authentication/options", {
          body: { purpose: "login" },
          headers,
        })
      ).status;
    expect(await attempt({})).toBe(200);
    for (const origin of [
      null,
      "null",
      "https://evil.test",
      "https://admin.example.test",
      `${ORIGIN}.evil.test`,
    ])
      expect(await attempt({ origin }), String(origin)).toBe(403);
    for (const token of [null, "", "x".repeat(43)])
      expect(await attempt({ "x-csrf-token": token })).toBe(403);
    expect(await attempt({ "content-type": "text/plain" })).toBe(400);
    const other = await browserAt("/login");
    expect(await attempt({ "x-csrf-token": other.csrf })).toBe(403);
  });

  test("unknown hosts are refused and forwarded hosts count only from the proxy", async () => {
    const browser = new Browser(app);
    const open = async (host: string, forwarded: string | null, peer: string) =>
      (await browser.send("/login", { headers: { host, "x-forwarded-host": forwarded }, peer }))
        .status;
    expect(await open("evil.test", null, "203.0.113.5")).toBe(421);
    expect(await open("evil.test", "id.example.test", "203.0.113.5")).toBe(421);
    expect(await open("iam:3000", "id.example.test", PROXY)).toBe(200);
    expect(await open("admin.example.test", null, "203.0.113.5")).toBe(404);
  });

  test("every response is uncacheable and locked down, and cookies are host-only", async () => {
    const browser = new Browser(app);
    for (const path of ["/login", "/enroll", "/missing", "/assets/app.css", "/assets/brand.css"]) {
      const { headers } = await browser.send(path);
      expect(headers.get("cache-control"), path).toBe("no-store");
      expect(headers.get("referrer-policy")).toBe("no-referrer");
      const policy = headers.get("content-security-policy") ?? "";
      expect(policy).toContain("default-src 'none'");
      expect(policy).toContain("frame-ancestors 'none'");
      expect(policy).not.toContain("unsafe");
      expect(headers.get("access-control-allow-origin")).toBeNull();
    }
    const font = await browser.send("/assets/latin.woff2");
    expect(font.status).toBe(200);
    expect(font.headers.get("content-type")).toBe("font/woff2");
    expect((await browser.send("/assets/logo")).status).toBe(404);
    const icon = await browser.send("/assets/icon");
    expect(icon.headers.get("content-type")).toBe("image/svg+xml");
    expect(await (await browser.send("/login")).text()).toContain('rel="icon" href="/assets/icon"');
    const fresh = await new Browser(app).send("/login");
    for (const cookie of fresh.headers.getSetCookie())
      expect(cookie).toMatch(
        /^__Host-(?=.*; Path=\/)(?=.*; Secure)(?=.*; HttpOnly)(?=.*; SameSite=Lax)(?!.*Domain)/,
      );
    expect(fresh.headers.getSetCookie().length).toBeGreaterThan(0);
  });

  test("oversized, malformed and unexpected bodies are refused", async () => {
    const browser = await browserAt("/enroll");
    const status = async (body: unknown) =>
      (await browser.send("/enrollment/redeem", { body })).status;
    expect(await status("x".repeat(70_000))).toBe(413);
    expect(await status("{")).toBe(400);
    expect(await status({ invitation: "x", role: "owner" })).toBe(400);
    expect(await status({ invitation: ["x"] })).toBe(400);
  });

  test("attempts are limited per source, which a client cannot choose", async () => {
    const browser = await browserAt("/enroll");
    const attempt = async (peer: string, forwarded: string) =>
      (
        await browser.send("/enrollment/redeem", {
          body: { invitation: "x" },
          peer,
          headers: { "x-forwarded-for": forwarded },
        })
      ).status;
    for (let i = 0; i < 60; i++) expect(await attempt("203.0.113.5", `198.51.100.${i}`)).toBe(400);
    expect(await attempt("203.0.113.5", "198.51.100.99")).toBe(429);
    expect(await attempt(PROXY, "198.51.100.1")).toBe(400);
    for (let i = 0; i < 59; i++) await attempt(PROXY, `198.51.100.${i}, 192.0.2.7`);
    expect(await attempt(PROXY, "192.0.2.7")).toBe(400);
    expect(await attempt(PROXY, "1.1.1.1, 192.0.2.7")).toBe(429);
    db.clock.advance(MINUTE);
    expect(await attempt("203.0.113.5", "x")).toBe(400);
  });
});

describe("login service flow", () => {
  test("enrolls an owner with two keys and signs in", async () => {
    const { browser } = await activeOwner();
    const { response, text } = await browser.open("/profile");
    expect(response.status).toBe(200);
    expect(text).toContain("owner");
    expect(text.match(/data-credential=/g)).toHaveLength(2);
    // Labels are escaped.
    expect(text).toContain("&lt;b&gt;key&lt;/b&gt;");
    expect(text).not.toContain("<b>key</b>");
  });

  test("pages and self-service need a session", async () => {
    const browser = await browserAt("/login");
    const { response } = await browser.open("/profile");
    expect([response.status, response.headers.get("location")]).toEqual([302, "/login"]);
    expect((await browser.open("/")).response.headers.get("location")).toBe("/login");
    // An address people may have kept.
    expect((await browser.open("/security")).response.headers.get("location")).toBe("/profile");
    const id = crypto.randomUUID();
    expect((await browser.post(`/credentials/${id}/rename`, { label: "x" })).status).toBe(401);
    for (const path of [`/credentials/${id}/revoke`, `/sessions/${id}/end`, "/logout"])
      expect((await browser.post(path)).status, path).toBe(401);
    for (const flow of ["enroll", "add_key"])
      expect((await browser.post("/passkeys/registration/options", { flow })).status).toBe(401);
  });

  test("an enrollment session opens nothing else", async () => {
    const { secret } = await initialize(db.operator, OWNER);
    const browser = await browserAt("/enroll");
    await browser.post("/enrollment/redeem", { invitation: secret });
    browser.cookies.set("__Host-sso-session", browser.cookies.get("__Host-sso-enrollment") ?? "");
    expect((await browser.open("/profile")).response.status).toBe(302);
    expect(
      (await browser.post("/passkeys/authentication/options", { purpose: "add_key" })).status,
    ).toBe(401);
  });

  test("adds and removes a key with step-up, rotating the session cookie", async () => {
    const { browser, keys } = await activeOwner();
    // Keys are listed by age.
    db.clock.advance(1);
    const extra = new SoftAuthenticator();
    expect((await browser.register("add_key", extra)).status).toBe(403);
    const before = browser.cookies.get("__Host-sso-session");
    expect((await browser.authenticate({ purpose: "add_key" }, keys[0])).status).toBe(200);
    expect(browser.cookies.get("__Host-sso-session")).not.toBe(before as string);
    expect((await browser.register("add_key", extra)).status).toBe(200);

    const { text } = await browser.open("/profile");
    const ids = [...text.matchAll(/data-credential="([^"]+)"/g)].map((m) => m[1] ?? "");
    expect(ids).toHaveLength(3);
    const credentialId = ids[2] ?? "";
    expect((await browser.post(`/credentials/${credentialId}/revoke`)).status).toBe(403);
    await browser.authenticate({ purpose: "revoke_key", credentialId }, keys[0]);
    expect((await browser.post(`/credentials/${credentialId}/revoke`)).status).toBe(200);
    const last = ids[1] ?? "";
    await browser.authenticate({ purpose: "revoke_key", credentialId: last }, keys[0]);
    expect(await browser.post(`/credentials/${last}/revoke`)).toMatchObject({
      status: 409,
      json: { error: "last_owner" },
    });
  });

  test("one source cannot use up the limit for others", async () => {
    const browser = await browserAt("/enroll");
    const attempt = async (address: string) =>
      (
        await browser.send("/enrollment/redeem", {
          body: "{",
          peer: PROXY,
          headers: { "x-forwarded-for": address },
        })
      ).status;
    // One IPv6 customer holds a whole /64, so it counts as one source.
    for (let i = 0; i < 60; i++) expect(await attempt(`2001:db8:1:2::${i.toString(16)}`)).toBe(400);
    expect(await attempt("2001:db8:1:2:ffff::1")).toBe(429);
    expect(await attempt("2001:db8:1:3::1")).toBe(400);
    for (let i = 0; i < 10_100; i++)
      await attempt(`2001:db8:${(i >> 8).toString(16)}:${(i & 255).toString(16)}::1`);
    for (let i = 0; i < 5; i++) expect(await attempt("198.51.100.7")).toBe(400);
  });

  test("signing out ends the session on the server", async () => {
    const { browser } = await activeOwner();
    const old = browser.cookies.get("__Host-sso-session") ?? "";
    // O04: the issuer has not been told yet, and the answer says so.
    expect(await browser.post("/logout")).toMatchObject({
      status: 200,
      json: { issuer: "pending" },
    });
    browser.cookies.set("__Host-sso-session", old);
    expect((await browser.open("/profile")).response.status).toBe(302);
  });

  test("W1-2 the question about signing out is for whoever has something to end", async () => {
    const { browser } = await activeOwner();
    const old = browser.cookies.get("__Host-sso-session") ?? "";
    expect((await browser.open("/sign-out")).text).toContain("Sign out?");
    // Opening it changed nothing, and asking without the token of a page does not either.
    expect((await browser.open("/profile")).response.status).toBe(200);
    const forged = await browser.send("/logout", { body: {}, headers: { "x-csrf-token": "x" } });
    expect(forged.status).toBe(403);
    const elsewhere = { origin: config.adminOrigin };
    expect((await browser.send("/logout", { body: {}, headers: elsewhere })).status).toBe(403);
    expect((await browser.open("/profile")).response.status).toBe(200);
    // Nobody may read that they are signed out while they are not.
    const early = (await browser.open("/signed-out")).response;
    expect([early.status, early.headers.get("location")]).toEqual([302, "/sign-out"]);
    await browser.open("/sign-out");
    await browser.post("/logout");
    for (const cookie of ["", old, "x".repeat(43)]) {
      browser.cookies.set("__Host-sso-session", cookie);
      const { response } = await browser.open("/sign-out");
      expect([response.status, response.headers.get("location")]).toEqual([302, "/login"]);
    }
    const after = await browser.open("/signed-out");
    expect([after.response.status, after.text.includes("Some apps keep a sign-in")]).toEqual([
      200,
      true,
    ]);
  });

  test("W1-2 a sign-in that went idle can still be ended there", async () => {
    const { browser } = await activeOwner();
    db.clock.advance(31 * MINUTE);
    expect((await browser.open("/sign-out")).text).toContain("Sign out?");
  });

  test("verification failures look the same from outside", async () => {
    const { keys } = await activeOwner();
    const browser = await browserAt("/login");
    const unknown = await browser.authenticate({ purpose: "login" }, new SoftAuthenticator());
    const begun = await browser.post("/passkeys/authentication/options", { purpose: "login" });
    const answer = {
      purpose: "login",
      ceremony: begun.json.ceremony,
      response: keys[0].authenticate(begun.json.options, { signature: "corrupt" }),
    };
    const forged = await browser.post("/passkeys/authentication/verify", answer);
    const replayed = await browser.post("/passkeys/authentication/verify", answer);
    for (const result of [unknown, forged, replayed]) {
      expect(result.status).toBe(400);
      expect(result.json).toEqual({
        error: "verification_failed",
        correlationId: expect.any(String),
      });
    }
  });

  test("A04 the log holds no secrets or caller input", async () => {
    const { browser, keys, secret } = await activeOwner();
    await browser.send("/login?code=canary-query", { headers: { "user-agent": "canary-agent" } });
    await browser.send("/canary-path");
    await browser.post("/enrollment/redeem", { invitation: "canary-invitation" });
    await db.root.unsafe("REVOKE SELECT ON iam.credentials FROM iam_runtime");
    expect((await browser.authenticate({ purpose: "login" }, keys[0])).status).toBe(500);
    const text = logs.join("\n");
    expect(logs.length).toBeGreaterThan(10);
    expect(text).not.toContain("canary");
    for (const value of [secret, browser.csrf, ...browser.cookies.values()])
      expect(text).not.toContain(value);
  });
});

describe("startup", () => {
  test("refuses a database role with extra rights", async () => {
    await assertUnprivileged(db.runtime.sql);
    await expect(assertUnprivileged(db.root)).rejects.toThrow("more rights");
    await expect(assertUnprivileged(db.operator.sql)).rejects.toThrow("more rights");
    await db.root.unsafe("GRANT INSERT ON iam.owners TO iam_runtime");
    await expect(assertUnprivileged(db.runtime.sql)).rejects.toThrow("more rights");
  });
});
