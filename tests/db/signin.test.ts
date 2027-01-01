import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  adoptPortalSession,
  check,
  describeApplicationSession,
  type Policy,
} from "../../apps/iam/src/access.ts";
import { configuredApplications, openApplications } from "../../apps/iam/src/config.ts";
import { revokeGrant } from "../../apps/iam/src/groups.ts";
import { type Issuer, IssuerUnavailable, StaleChallenge } from "../../apps/iam/src/issuer.ts";
import { disableApplication } from "../../apps/iam/src/lifecycle.ts";
import { PolicyUnavailable } from "../../apps/iam/src/policy.ts";
import {
  applyCatalog,
  registerApplication,
  setApplicationPolicy,
} from "../../apps/iam/src/registry.ts";
import { MINUTE } from "../../apps/iam/src/runtime.ts";
import { createApp } from "../../apps/iam/src/web/app.ts";
import { loadAppIcons } from "../../apps/iam/src/web/app-icons.ts";
import { loadBrands } from "../../apps/iam/src/web/branding.ts";
import { SoftAuthenticator } from "./authenticator.ts";
import { Browser, config } from "./browser.ts";
import { freshDatabase, outcome } from "./database.ts";
import { PASSWORD, people, vault } from "./people.ts";
import { command, PORTAL, world, wrongPolicy } from "./world.ts";

// The issuer is on the other side of a typed port here. tests/e2e runs the same flow with Hydra.
const ISSUER = "https://issuer.example.test";
const S256 = "c".repeat(43);
const parameters = {
  client_id: "demo",
  redirect_uri: "https://demo.example.test/auth/callback",
  response_type: "code",
  scope: "openid",
  state: "state-state",
  nonce: "nonce-nonce",
  code_challenge: S256,
  code_challenge_method: "S256",
};
const authorization = (change: Record<string, string | null> = {}) => {
  const all = Object.entries({ ...parameters, ...change }).filter(([, value]) => value !== null);
  return `${ISSUER}/oauth2/auth?${new URLSearchParams(all as [string, string][])}`;
};
const PASSKEY = "urn:sso:assurance:passkey-verified";
const SILENT = { requestUrl: authorization({ prompt: "none" }) };
const LOGIN_REQUIRED = { verdict: "login rejected", error: "login_required" };
type Login = Awaited<ReturnType<Issuer["login"]>>;
type Consent = Awaited<ReturnType<Issuer["consent"]>>;
type Settled = { verdict: string; [field: string]: unknown };

/** Remembers what the service decided. */
class FakeIssuer implements Issuer {
  logins = new Map<string, Login>();
  consents = new Map<string, Consent>();
  settled: Settled[] = [];
  /** What each refusal tells the application. Undefined where it learns nothing more. */
  explained: (string | undefined)[] = [];
  down = false;
  /** The session this browser would present again. */
  remembered = "none";
  private count = 0;
  private find<T>(map: Map<string, T>, challenge: string): T {
    if (this.down) throw new IssuerUnavailable();
    const found = map.get(challenge);
    if (!found) throw new StaleChallenge();
    return found;
  }
  private settle(entry: Settled) {
    if (this.down) throw new IssuerUnavailable();
    this.settled.push(entry);
    return `${ISSUER}/oauth2/auth?continue=${this.settled.length}`;
  }
  login = async (challenge: string) => this.find(this.logins, challenge);
  consent = async (challenge: string) => this.find(this.consents, challenge);
  acceptLogin = async (challenge: string, answer: object) => {
    const next = this.settle({ verdict: "login accepted", challenge, ...answer });
    this.remembered = this.logins.get(challenge)?.sid ?? "";
    return next;
  };
  rejectLogin = async (_: string, error: string, description?: string) => {
    this.explained.push(description);
    return this.settle({ verdict: "login rejected", error });
  };
  acceptConsent = async (challenge: string, answer: object) =>
    this.settle({ verdict: "consent accepted", challenge, ...answer });
  rejectConsent = async (_: string, error: string, description?: string) => {
    this.explained.push(description);
    return this.settle({ verdict: "consent rejected", error });
  };

  newLogin(change: Partial<Login> = {}) {
    const challenge = `login-${++this.count}`;
    const base = { clientId: "demo", requestUrl: authorization(), skip: false, subject: "" };
    this.logins.set(challenge, {
      ...base,
      sid: change.skip ? this.remembered : crypto.randomUUID(),
      ...change,
    });
    return challenge;
  }
  newConsent(change: Partial<Consent> = {}) {
    const challenge = `consent-${++this.count}`;
    const accepted = this.settled.findLast((entry) => entry.verdict === "login accepted");
    const base = {
      id: `request-${this.count}`,
      clientId: "demo",
      requestUrl: authorization(),
      subject: String(accepted?.subject),
      scopes: ["openid"],
      audience: [],
      context: accepted?.context,
    };
    this.consents.set(challenge, { ...base, ...change });
    return challenge;
  }
  get last() {
    return this.settled.at(-1);
  }
}

let db: Awaited<ReturnType<typeof freshDatabase>>;
let w: Awaited<ReturnType<typeof world>>;
let issuer: FakeIssuer;
let browser: Browser;
let team: Awaited<ReturnType<Awaited<ReturnType<typeof world>>["group"]>>;
let evaluator: Policy["evaluator"];
let lines: Record<string, unknown>[];
/** What the service log says about refused sign-ins. */
const reasons = () =>
  lines
    .filter((line) => "signInRefused" in line)
    .map(({ signInRefused, client, parameter }) => ({ signInRefused, client, parameter }));
const brand = await loadBrands(config.branding);
beforeEach(async () => {
  db = await freshDatabase();
  w = await world(db);
  evaluator = w.policy.evaluator;
  issuer = new FakeIssuer();
  lines = [];
  team = await w.group("team", [["application.open", w.demo.admission]], [[w.robin.id]]);
  const app = createApp({
    config,
    context: db.runtime,
    script: "",
    brand,
    vault,
    issuer,
    policy: { revision: "r1", digest: "expected", evaluator: (input) => evaluator(input) },
    log: (line) => lines.push(line as Record<string, unknown>),
  });
  browser = new Browser(app);
});
afterEach(() => db.close());

const visit = async (path: string) => {
  const { response, text } = await browser.open(path);
  return { status: response.status, location: response.headers.get("location"), text };
};
const openLogin = (challenge: string) => visit(`/login?login_challenge=${challenge}`);
const consent = (change?: Partial<Consent>) =>
  visit(`/consent?consent_challenge=${issuer.newConsent(change)}`);
/** The issuer remembers a login of this browser and asks whether it still holds. */
const reuse = (change: Partial<Login> = {}) =>
  openLogin(issuer.newLogin({ skip: true, subject: w.robin.id, ...change }));
const promptOf = ({ location }: { location: string | null }) =>
  new URL(location ?? "").searchParams.get("prompt");
/** The whole interactive login for one application. */
async function signIn(key = w.robin.key, change: Partial<Login> = {}) {
  const loginChallenge = issuer.newLogin(change);
  await openLogin(loginChallenge);
  return browser.authenticate({ purpose: "login", loginChallenge }, key);
}
const count = async (table: string, where = "true") =>
  (await db.root.unsafe(`SELECT count(*)::int AS n FROM iam.${table} WHERE ${where}`))[0].n;

describe("O01 signing in for an application", () => {
  test("a passkey answers exactly the login request it was made for", async () => {
    const page = await openLogin(issuer.newLogin());
    expect(page.status).toBe(200);
    expect(page.text).toContain("Demo");
    expect(issuer.settled).toEqual([]);

    const answer = await signIn();
    expect(answer).toEqual({ status: 200, json: { next: `${ISSUER}/oauth2/auth?continue=1` } });
    const [session] = await db.root`SELECT id FROM iam.sessions WHERE kind = 'login'`;
    expect(issuer.last).toMatchObject({
      verdict: "login accepted",
      subject: w.robin.id,
      context: { session: session.id, event: expect.any(String) },
      acr: PASSKEY,
      amr: ["pop", "user"],
      rememberSeconds: 480 * 60,
    });
  });

  test("a passkey check cannot be moved to another login request", async () => {
    const [first, second] = [issuer.newLogin(), issuer.newLogin()];
    await openLogin(first);
    for (const [asked, answered] of [
      [first, second],
      [first, undefined],
      [undefined, first],
    ]) {
      const target = { purpose: "login", loginChallenge: asked };
      const begun = await browser.post("/passkeys/authentication/options", target);
      const { status } = await browser.post("/passkeys/authentication/verify", {
        purpose: "login",
        ceremony: begun.json.ceremony,
        response: w.robin.key.authenticate(begun.json.options),
        loginChallenge: answered,
      });
      expect(status, `${asked} answered as ${answered}`).toBe(400);
    }
    expect(issuer.settled).toEqual([]);
    expect(await count("sessions", "kind = 'login'")).toBe(0);
  });

  const refused: [string, Record<string, string | null>, string, string?][] = [
    ["no PKCE", { code_challenge: null, code_challenge_method: null }, "missing_pkce"],
    ["plain PKCE", { code_challenge_method: "plain" }, "unsupported_pkce_method"],
    ["PKCE without a method", { code_challenge_method: null }, "unsupported_pkce_method"],
    ["a malformed challenge", { code_challenge: "canary" }, "malformed_code_challenge"],
    ["no state", { state: null }, "short_state"],
    ["no nonce", { nonce: null }, "missing_nonce"],
    ["an empty nonce", { nonce: "" }, "short_nonce"],
    ["a short nonce", { nonce: "canary" }, "short_nonce"],
    [
      "another response type",
      { response_type: "code id_token canary" },
      "unsupported_response_type",
    ],
    ["another response mode", { response_mode: "form_post" }, "unsupported_response_mode"],
    [
      "a callback of another client",
      { redirect_uri: "https://other.example.test/auth/callback" },
      "unregistered_callback",
    ],
    ["another client's name", { client_id: "other" }, "other_client"],
    ["a request object", { request: "canary" }, "unsupported_parameter"],
    ["demanded claims", { claims: "{canary}" }, "unsupported_parameter"],
    [
      "unsupported assurance",
      { acr_values: "urn:example:canary" },
      "unmet_assurance",
      "unmet_authentication_requirements",
    ],
    ["another audience", { audience: "https://canary.example.test" }, "unsupported_parameter"],
    ["an unsupported prompt", { prompt: "canary" }, "unsupported_prompt"],
    ["a malformed age", { max_age: "canary" }, "malformed_max_age"],
    ["no openid scope", { scope: "canary" }, "missing_openid", "invalid_scope"],
    [
      "more scope than allowed",
      { scope: "openid canary_access" },
      "unsupported_scope",
      "invalid_scope",
    ],
  ];
  for (const [name, change, reason, error = "invalid_request"] of refused)
    test(`U1-4 refuses ${name} before asking for a passkey, and says why`, async () => {
      const [{ before }] = await db.root`SELECT count(*)::int AS before FROM iam.audit_events`;
      const page = await openLogin(issuer.newLogin({ requestUrl: authorization(change) }));
      expect(page.status).toBe(302);
      expect(issuer.settled).toEqual([{ verdict: "login rejected", error }]);
      expect(reasons()).toMatchObject([{ signInRefused: reason, client: "demo" }]);
      expect(issuer.explained[0]).toMatch(/^[A-Z][A-Za-z0-9_ ,.:'-]+\.$/);
      // Nothing from the request, and nothing in the audit log, because anyone can cause this.
      expect(JSON.stringify([lines, issuer.explained])).not.toContain("canary");
      expect(await count("audit_events")).toBe(before);
    });

  test("U1-4 a parameter is named only from the list of known ones", async () => {
    await openLogin(issuer.newLogin({ requestUrl: authorization({ claims: "{}" }) }));
    await openLogin(issuer.newLogin({ requestUrl: `${authorization()}&canary=1&canary=2` }));
    expect(reasons()).toEqual([
      { signInRefused: "unsupported_parameter", client: "demo", parameter: "claims" },
      { signInRefused: "repeated_parameter", client: "demo", parameter: undefined },
    ]);
    expect(issuer.explained[0]).toContain("claims");
    expect(JSON.stringify(lines)).not.toContain("canary");
  });

  test("U1-4 someone who causes refusals on purpose cannot fill the log or hide others", async () => {
    const send = (change: Record<string, string | null>) =>
      openLogin(issuer.newLogin({ requestUrl: authorization(change) }));
    for (let i = 0; i < 25; i++) await send({ nonce: null });
    expect(reasons()).toHaveLength(10);
    await send({ state: null });
    expect(reasons().at(-1)?.signInRefused).toBe("short_state");
    // The application is still told every time.
    expect(issuer.explained.filter(Boolean)).toHaveLength(26);
    db.clock.advance(MINUTE);
    await send({ nonce: null });
    expect(reasons()).toHaveLength(12);
  });

  test("U1-4 a client that is not configured is logged without its name", async () => {
    const stranger = { clientId: "canary", requestUrl: authorization({ client_id: "canary" }) };
    await openLogin(issuer.newLogin(stranger));
    expect(reasons()).toEqual([
      { signInRefused: "unknown_client", client: undefined, parameter: undefined },
    ]);
    expect(JSON.stringify([lines, issuer.explained])).not.toContain("canary");
  });

  test("U1-4 a refusal about the person explains nothing to the application", async () => {
    await reuse({ subject: w.boss.id, ...SILENT });
    expect(issuer.last).toEqual(LOGIN_REQUIRED);
    await signIn();
    await db.root`UPDATE iam.memberships SET revoked_at = now()`;
    await consent();
    expect(issuer.last?.error).toBe("access_denied");
    expect(issuer.explained).toEqual([undefined, undefined]);
    expect(reasons()).toEqual([]);
  });

  test("U1-4 the issuer's own refusal is logged only by a name we know", async () => {
    for (const query of ["error=invalid_client", "error=canary", "", "error=canary&error=canary"])
      expect((await visit(`/error?${query}&error_description=canary`)).text).not.toContain(
        "canary",
      );
    expect(lines.filter((line) => "issuerRefused" in line)).toMatchObject([
      { issuerRefused: "invalid_client" },
    ]);
    expect(JSON.stringify(lines)).not.toContain("canary");
  });

  test("refuses repeated parameters, unknown and disabled clients", async () => {
    await openLogin(issuer.newLogin({ requestUrl: `${authorization()}&nonce=another-nonce` }));
    const stranger = { clientId: "stranger", requestUrl: authorization({ client_id: "stranger" }) };
    await openLogin(issuer.newLogin(stranger));
    await disableApplication(db.operator, "demo");
    await openLogin(issuer.newLogin());
    expect(issuer.settled.map((entry) => entry.error)).toEqual([
      "invalid_request",
      "unauthorized_client",
      "access_denied",
    ]);
  });

  test("U2-6 a closed, removed or unknown application is one page, whoever asks", async () => {
    const shown = ({ status, text }: { status: number; text: string }) => {
      expect(status).toBe(400);
      expect(text).toContain("This application can&#39;t be opened");
      expect(text).toContain("Ask whoever runs it");
      // Nothing about which application, or why. Only the log says that.
      expect(text).not.toMatch(/demo|stranger|turned off|registered|try again/i);
      return text.replace(/Reference: [0-9a-f-]+/, "");
    };
    const unknown = { clientId: "stranger", requestUrl: authorization({ client_id: "stranger" }) };
    const pages = [shown(await openLogin(issuer.newLogin(unknown)))];
    // The issuer finds these before this service hears of them.
    for (const error of ["invalid_client", "invalid_request"])
      pages.push(shown(await visit(`/error?error=${error}`)));
    await signIn();
    await disableApplication(db.operator, "demo");
    pages.push(shown(await consent()));
    pages.push(shown(await openLogin(issuer.newLogin())));
    browser.cookies.clear();
    pages.push(shown(await openLogin(issuer.newLogin())));
    expect(new Set(pages).size).toBe(1);
    // The issuer still hears of each, so nothing stays open there.
    expect(issuer.settled.filter(({ verdict }) => /rejected/.test(verdict))).toHaveLength(4);
    // Nobody looks at a silent request, so the application has to hear of it.
    expect((await openLogin(issuer.newLogin(SILENT))).status).toBe(302);
    expect((await visit("/error?error=server_error")).text).toContain("Something went wrong");
  });

  test("an unknown request or an unreachable issuer shows a page without a prompt", async () => {
    for (const path of ["/login?login_challenge=", "/consent?consent_challenge="]) {
      const stale = await visit(`${path}unknown<b>`);
      expect(stale.status).toBe(400);
      expect(stale.text).not.toContain("unknown");
      expect(stale.text).not.toContain('data-action="login"');
    }
    issuer.down = true;
    expect((await openLogin("login-1")).status).toBe(503);
    expect((await visit("/error?error=<script>evil")).text).not.toContain("evil");
  });

  test("a login the issuer cannot be told about can be tried again", async () => {
    const loginChallenge = issuer.newLogin();
    await openLogin(loginChallenge);
    const target = { purpose: "login", loginChallenge };
    const begun = await browser.post("/passkeys/authentication/options", target);
    const response = w.robin.key.authenticate(begun.json.options);
    issuer.down = true;
    const failed = await browser.post("/passkeys/authentication/verify", {
      ...target,
      ceremony: begun.json.ceremony,
      response,
    });
    expect(failed.status).toBe(503);
    issuer.down = false;
    expect((await browser.authenticate(target, w.robin.key)).status).toBe(200);
    expect(issuer.last?.verdict).toBe("login accepted");
  });
});

describe("O02 O03 reused sign-in", () => {
  test("only the live session of the same person is reused, with its own evidence", async () => {
    await signIn();
    const context = issuer.last?.context;
    db.clock.advance(20 * MINUTE);
    expect((await reuse()).status).toBe(302);
    expect(issuer.last).toMatchObject({
      verdict: "login accepted",
      subject: w.robin.id,
      context,
      acr: PASSKEY,
      rememberSeconds: 460 * 60,
    });
    expect(await count("authentication_events", "purpose = 'login'")).toBe(1);
  });

  test("a remembered login without a matching session asks again once, or fails silently", async () => {
    await signIn();
    const mismatches: [string, () => Promise<unknown>, string][] = [
      ["another person", async () => {}, w.boss.id],
      ["signed out", async () => browser.cookies.clear(), w.robin.id],
    ];
    for (const [name, change, subject] of mismatches) {
      await change();
      const before = issuer.settled.length;
      const again = await reuse({ subject });
      const target = new URL(again.location ?? "");
      expect(target.origin + target.pathname, name).toBe(`${ISSUER}/oauth2/auth`);
      expect(target.searchParams.getAll("prompt")).toEqual(["login"]);
      expect(target.searchParams.get("state")).toBe(parameters.state);
      expect(issuer.settled).toHaveLength(before);
      await reuse({ subject, ...SILENT });
      expect(issuer.last).toEqual(LOGIN_REQUIRED);
    }
  });

  test("a remembered login of another session of the same person lends no evidence", async () => {
    await signIn();
    const earlier = issuer.remembered;
    browser.cookies.clear();
    await signIn();
    const again = await reuse({ sid: earlier });
    expect(again.location).toContain("prompt=login");
  });

  test("a request for a new login always asks for a passkey, even with a live session", async () => {
    await signIn();
    const settled = issuer.settled.length;
    const page = await openLogin(issuer.newLogin());
    expect(page.status).toBe(200);
    expect(page.text).toContain('data-action="login"');
    expect(issuer.settled).toHaveLength(settled);
  });
});

test("O04 a session that ends during the passkey check is never handed to the issuer", async () => {
  for (const end of [
    async () =>
      db.root`UPDATE iam.sessions SET revoked_at = now() WHERE principal_id = ${w.robin.id}`,
    async () =>
      db.root`UPDATE iam.principals SET session_epoch = session_epoch + 1 WHERE id = ${w.robin.id}`,
  ]) {
    const settled = issuer.settled.length;
    const known = await count("provider_sessions");
    const challenge = issuer.newLogin();
    // The issuer is asked about the request once more right after the passkey was accepted.
    const ask = issuer.login;
    const before = await count("sessions", "kind = 'login'");
    let asked = 0;
    issuer.login = async (c) => {
      const signedIn = (await count("sessions", "kind = 'login'")) > before;
      if (signedIn && asked++ === 0) await end();
      return ask(c);
    };
    await openLogin(challenge);
    const { status } = await browser.authenticate(
      { purpose: "login", loginChallenge: challenge },
      w.robin.key,
    );
    issuer.login = ask;
    expect(asked).toBe(1);
    expect(status).toBeGreaterThanOrEqual(400);
    expect(issuer.settled).toHaveLength(settled);
    expect(await count("provider_sessions")).toBe(known);
    browser.cookies.clear();
  }
});

test("O03 evidence from a method the application does not accept opens nothing", async () => {
  await signIn();
  await db.root`UPDATE iam.applications SET allowed_methods = '{another}' WHERE client_id = 'demo'`;
  const known = await count("rp_sessions");
  await consent();
  expect(issuer.last).toEqual({
    verdict: "consent rejected",
    error: "unmet_authentication_requirements",
  });
  expect(await count("rp_sessions")).toBe(known);
  // The page itself has nothing to press.
  const { text } = await openLogin(issuer.newLogin());
  expect(text).toMatch(/<input[^>]*value="passkey"[^>]*disabled/);
  expect(text).toContain("Not accepted by Demo");
});

/** Every sign-in until now was made with a method that only another build knows. */
const fromAnotherBuild = async () => {
  await db.root.unsafe(`ALTER TABLE iam.authentication_events
    DROP CONSTRAINT authentication_events_method_check,
    DROP CONSTRAINT authentication_events_user_verified_check`);
  await db.force(`UPDATE iam.authentication_events SET method = 'retina';
    UPDATE iam.applications SET allowed_methods = '{passkey,retina}' WHERE client_id = 'demo'`);
};
test("X01 a login with evidence this build cannot judge has to be made again", async () => {
  await signIn();
  await consent();
  const known = await count("rp_sessions");
  await fromAnotherBuild();
  await consent();
  expect(issuer.last).toEqual({ verdict: "consent rejected", error: "login_required" });
  expect(promptOf(await reuse())).toBe("login");
  await reuse(SILENT);
  expect(issuer.last).toEqual(LOGIN_REQUIRED);
  expect((await visit("/")).location).toBe("/login");
  expect((await visit("/profile")).location).toBe("/login");
  expect(await count("rp_sessions")).toBe(known);
  // The page offers what this build has, never the unknown name.
  const { text } = await openLogin(issuer.newLogin());
  expect(text).toContain('value="passkey"');
  expect(text).not.toContain("retina");
  await signIn();
  await consent();
  expect(issuer.last?.verdict).toBe("consent accepted");
});

test("X01 a later passkey check lends nothing to a login this build cannot judge", async () => {
  await signIn();
  const context = issuer.last?.context;
  await fromAnotherBuild();
  await visit("/login");
  expect((await browser.authenticate({ purpose: "login" }, w.robin.key)).status).toBe(200);
  expect((await visit("/profile")).status).toBe(200);
  expect(promptOf(await reuse())).toBe("login");
  await reuse(SILENT);
  expect(issuer.last).toEqual(LOGIN_REQUIRED);
  await consent({ context, subject: w.robin.id });
  expect(issuer.last).toEqual({ verdict: "consent rejected", error: "login_required" });
  expect(await count("rp_sessions")).toBe(0);
});

test("S07 a request's own age limit is checked again at consent", async () => {
  const requestUrl = authorization({ max_age: "60" });
  await signIn(w.robin.key, { requestUrl });
  db.clock.advance(MINUTE + 30_000);
  await consent({ requestUrl });
  expect(issuer.last?.verdict).toBe("consent accepted");
  db.clock.advance(MINUTE);
  await consent({ requestUrl });
  expect(issuer.last).toEqual({ verdict: "consent rejected", error: "login_required" });
});

test("S06 a person can sign out of open applications after the SSO session went idle", async () => {
  await setApplicationPolicy(db.operator, "demo", { idleMinutes: 120 });
  await signIn();
  expect((await visit("/login")).text).not.toContain('data-action="logout"');
  await consent();
  db.clock.advance(31 * MINUTE);
  expect((await visit("/profile")).location).toBe("/login");
  expect((await visit("/login")).text).toContain('data-action="logout"');
  expect((await browser.post("/logout")).status).toBe(200);
  expect((await visit("/login")).text).not.toContain('data-action="logout"');
});

test("W5-8 My apps leaves out hidden ones, and icons go only to who can open the application", async () => {
  const clients = config.clients.map((client) => ({ ...client, icon: "grafana" }));
  /** The same database, with a login service that has read other settings. */
  const restart = async (hidden: boolean) => {
    const changed = {
      ...config,
      clients: clients.map((one) => (one.clientId === "demo" ? { ...one, hidden } : one)),
    };
    const { cookies } = browser;
    const policy = { revision: "r1", digest: "expected", evaluator };
    const { icons } = await loadAppIcons(changed.clients);
    const context = db.runtime;
    browser = new Browser(
      createApp({
        ...{ config: changed, context, script: "", brand, icons, vault, issuer, policy },
        log: () => {},
      }),
    );
    browser.cookies = cookies;
  };
  await restart(false);
  expect((await visit("/icons/demo")).status).toBe(401);
  await signIn();
  const home = (await visit("/")).text;
  expect(home).toContain('src="/icons/demo"');
  expect(home).not.toContain("staging");
  const shown = await browser.send("/icons/demo");
  expect([shown.status, shown.headers.get("content-type")]).toEqual([200, "image/svg+xml"]);
  for (const path of ["/icons/other", "/icons/none", "/icons/admin"])
    expect((await visit(path)).status, path).toBe(404);
  await restart(true);
  expect((await visit("/")).text).not.toContain("Demo");
  // It only disappears from the list. Who may open it stays the same.
  await consent();
  expect(issuer.last?.verdict).toBe("consent accepted");
});

describe("O02 O03 admission at consent", () => {
  test("each sign-in gives the application a fresh reference and nothing more", async () => {
    await signIn();
    const references: unknown[] = [];
    for (let i = 0; i < 2; i++) {
      expect((await consent()).status).toBe(302);
      const { reference, ...rest } = issuer.last ?? { verdict: "nothing" };
      expect(rest).toMatchObject({ verdict: "consent accepted", scopes: ["openid"] });
      expect(reference).toMatch(/^[A-Za-z0-9_-]{43}$/);
      references.push(reference);
    }
    expect(new Set(references).size).toBe(2);
    expect(await count("rp_sessions")).toBe(2);
  });

  test("remembered consent cannot restore a revoked grant", async () => {
    await signIn();
    await consent();
    const { groupId, version, grants } = team;
    const request = { groupId, version, reason: "Left the team", grantId: grants[0] ?? "" };
    await revokeGrant(db.runtime, command(w.boss.id), request);
    await consent();
    expect(issuer.last).toEqual({ verdict: "consent rejected", error: "access_denied" });
    expect(await count("rp_sessions")).toBe(1);
  });

  test("consent needs the session that logged in, in the same browser", async () => {
    await signIn();
    const context = issuer.last?.context;
    const refusedWith = async (change: Partial<Consent>) => {
      await consent(change);
      return issuer.last?.error;
    };
    expect(await refusedWith({ subject: w.boss.id })).toBe("login_required");
    expect(
      await refusedWith({ context: { session: crypto.randomUUID(), event: crypto.randomUUID() } }),
    ).toBe("login_required");
    expect(await refusedWith({ context: undefined })).toBe("login_required");
    expect(await refusedWith({ scopes: ["openid", "email"] })).toBe("invalid_scope");
    expect(await refusedWith({ audience: ["https://api.example.test"] })).toBe("invalid_request");
    expect(await refusedWith({ clientId: "other" })).toBe("invalid_request");
    // The same person, but another sign-in than the one this request was answered with.
    browser.cookies.clear();
    await signIn();
    expect(await refusedWith({ context })).toBe("login_required");
    await visit("/profile");
    expect((await browser.post("/logout")).status).toBe(200);
    expect(await refusedWith({ subject: w.robin.id, context })).toBe("login_required");
    expect(await count("rp_sessions")).toBe(0);
  });

  test("P04 no trustworthy policy answer is not a denial and not access", async () => {
    await signIn();
    evaluator = async () => {
      throw new PolicyUnavailable("down");
    };
    await consent();
    expect(issuer.last).toEqual({
      verdict: "consent rejected",
      error: "temporarily_unavailable",
    });
  });
});

/** Registers both applications again, with this for the nonce and the code challenges of Demo. */
const demoNonce = (nonce?: "required" | "optional", challenge?: "once" | "session") => {
  const project = (key: string) => ({ kind: "project", key, label: key });
  const actions = { project: ["read", "deploy"] };
  const listed = {
    clientId: "demo",
    name: "Demo",
    actions,
    ...(nonce ? { nonce } : {}),
    ...(challenge ? { challenge } : {}),
  };
  return applyCatalog(db.operator, configuredApplications({ clients: config.clients }), [
    { ...listed, resources: [project("staging"), project("production")] },
    { clientId: "other", name: "Other", resources: [project("elsewhere")], actions },
  ]);
};
const NO_NONCE = { requestUrl: authorization({ nonce: null }) };
/** A request without a nonce, with a code challenge of its own. */
const without = (letter: string, change: Record<string, string> = {}) => ({
  requestUrl: authorization({ nonce: null, code_challenge: letter.repeat(43), ...change }),
});

describe("U2-6 the settings close an application that the database has open", () => {
  /** The same database, with a login service that has read other settings. */
  const restart = (state?: "disabled" | "removed") => {
    const clients = config.clients.flatMap((client) =>
      client.clientId !== "demo" ? [client] : state ? [{ ...client, state }] : [],
    );
    const changed = { ...config, clients };
    const context = { ...db.runtime, open: openApplications(changed) };
    const policy = { revision: "r1", digest: "expected", evaluator };
    const { cookies } = browser;
    browser = new Browser(
      createApp({
        ...{ config: changed, context, script: "", brand, vault, issuer, policy },
        log: (line) => lines.push(line as Record<string, unknown>),
      }),
    );
    browser.cookies = cookies;
  };
  for (const state of ["disabled", "removed", undefined] as const) {
    const refusal = { signInRefused: state ? "application_not_open" : "unknown_client" };
    test(`${state ?? "missing"}: asked, silent, remembered and already under way`, async () => {
      await signIn();
      const remembered = { skip: true, subject: w.robin.id };
      // It works until the settings change.
      await reuse(SILENT);
      expect(issuer.last?.verdict).toBe("login accepted");
      issuer.settled = issuer.settled.slice(0, -1);
      restart(state);
      await openLogin(issuer.newLogin());
      await openLogin(issuer.newLogin(SILENT));
      await openLogin(issuer.newLogin(remembered));
      await openLogin(issuer.newLogin({ ...remembered, ...SILENT }));
      await consent();
      const after = issuer.settled.slice(1);
      expect(after.map(({ verdict }) => verdict)).toEqual([
        ...Array(4).fill("login rejected"),
        "consent rejected",
      ]);
      expect(reasons()[0]).toMatchObject(refusal);
      expect(await count("rp_sessions", "revoked_at IS NULL")).toBe(0);
    });
  }
});

describe("O05 an application that may leave out the nonce", () => {
  test("signs in without one, and only as long as the registry says so", async () => {
    await demoNonce("optional");
    expect((await openLogin(issuer.newLogin(NO_NONCE))).status).toBe(200);
    expect((await signIn(w.robin.key, NO_NONCE)).status).toBe(200);
    await consent(NO_NONCE);
    expect(issuer.last?.verdict).toBe("consent accepted");
    // Leaving the setting out of the catalog is the same as requiring one.
    await demoNonce();
    await openLogin(issuer.newLogin(NO_NONCE));
    expect(issuer.last).toEqual({ verdict: "login rejected", error: "invalid_request" });
    expect(reasons().at(-1)?.signInRefused).toBe("missing_nonce");
    // The same goes for a sign-in that was under way.
    await signIn();
    await consent(without("d"));
    expect(issuer.last).toEqual({ verdict: "consent rejected", error: "invalid_request" });
    expect(await count("rp_sessions")).toBe(1);
  });

  test("everything else is checked as before, and so is a nonce that is sent", async () => {
    await demoNonce("optional");
    const rules: [Record<string, string | null>, string][] = [
      [{ nonce: "" }, "short_nonce"],
      [{ nonce: "short" }, "short_nonce"],
      [{ nonce: null, state: null }, "short_state"],
      [{ nonce: null, code_challenge: null }, "missing_pkce"],
      [{ nonce: null, code_challenge_method: "plain" }, "unsupported_pkce_method"],
      [
        { nonce: null, redirect_uri: "https://demo.example.test/auth/callback/" },
        "unregistered_callback",
      ],
    ];
    for (const [change] of rules)
      await openLogin(issuer.newLogin({ requestUrl: authorization(change) }));
    expect(reasons().map((line) => line.signInRefused)).toEqual(rules.map(([, reason]) => reason));
    expect(issuer.settled.map((entry) => entry.verdict)).toEqual(rules.map(() => "login rejected"));
  });

  test("another application still has to send one", async () => {
    await demoNonce("optional");
    const requestUrl = authorization({
      client_id: "other",
      redirect_uri: "https://other.example.test/auth/callback",
      nonce: null,
    });
    await openLogin(issuer.newLogin({ clientId: "other", requestUrl }));
    expect(reasons()).toMatchObject([{ signInRefused: "missing_nonce", client: "other" }]);
  });

  test("the setting changed while the policy service answered counts", async () => {
    await demoNonce("optional");
    await signIn(w.robin.key, NO_NONCE);
    evaluator = async () => {
      await demoNonce("required");
      return "allow";
    };
    await consent(NO_NONCE);
    expect(issuer.last?.verdict).toBe("consent rejected");
    expect(await count("rp_sessions")).toBe(0);
    expect(await count("used_challenges")).toBe(0);
  });
});

describe("O06 a code challenge that is used again", () => {
  beforeEach(async () => {
    await demoNonce("optional");
    await signIn(w.robin.key, without("a"));
  });
  const REPEATED = { verdict: "consent rejected", error: "invalid_request" };

  test("is refused at the second sign-in, logged, and opens nothing", async () => {
    await consent(without("a"));
    expect(issuer.last?.verdict).toBe("consent accepted");
    const audited = await count("audit_events");
    await consent(without("a", { state: "another-state" }));
    expect(issuer.last).toEqual(REPEATED);
    expect(issuer.explained.at(-1)).toContain("code_challenge");
    expect(reasons()).toMatchObject([{ signInRefused: "repeated_challenge", client: "demo" }]);
    expect(await count("rp_sessions")).toBe(1);
    expect(await count("audit_events")).toBe(audited);
    await consent(without("b"));
    expect(issuer.last?.verdict).toBe("consent accepted");
    // A silent request gets a code as well, so it is no way around this.
    await consent(without("b", { prompt: "none" }));
    expect(issuer.last).toEqual(REPEATED);
    const [row] = await db.root`SELECT challenge_digest AS digest FROM iam.used_challenges`;
    expect(row.digest).toEqual(new Bun.CryptoHasher("sha256").update("a".repeat(43)).digest());
  });

  test("whoever signs in, because the application is the same", async () => {
    await consent(without("a"));
    await w.group("bosses", [["application.open", w.demo.admission]], [[w.boss.id]]);
    browser.cookies.clear();
    await signIn(w.boss.key, without("a"));
    await consent(without("a"));
    expect(issuer.last).toEqual(REPEATED);
  });

  test("a nonce that somebody adds to the address is no way around it", async () => {
    const nonced = { requestUrl: authorization({ code_challenge: "a".repeat(43) }) };
    await consent(without("a"));
    await consent(nonced);
    expect(issuer.last).toEqual(REPEATED);
    await consent({ requestUrl: authorization({ code_challenge: "b".repeat(43) }) });
    expect(issuer.last?.verdict).toBe("consent accepted");
    await consent(without("b"));
    expect(issuer.last).toEqual(REPEATED);
  });

  test("counts for each application, and only where the nonce is optional", async () => {
    await demoNonce("required");
    const nonced = { requestUrl: authorization({ code_challenge: "a".repeat(43) }) };
    for (const _ of [1, 2]) {
      await consent(nonced);
      expect(issuer.last?.verdict).toBe("consent accepted");
    }
    expect(await count("used_challenges")).toBe(0);
    await demoNonce("optional");
    await consent(without("a"));
    expect(issuer.last?.verdict).toBe("consent accepted");
    await w.group("others", [["application.open", w.other.admission]], [[w.robin.id]]);
    await db.root`UPDATE iam.applications SET nonce = 'optional' WHERE client_id = 'other'`;
    const redirect_uri = "https://other.example.test/auth/callback";
    await consent({ clientId: "other", ...without("a", { client_id: "other", redirect_uri }) });
    expect(issuer.last?.verdict).toBe("consent accepted");
  });

  test("an answer the issuer did not get can be given again, for that request only", async () => {
    const challenge = issuer.newConsent(without("a"));
    const path = `/consent?consent_challenge=${challenge}`;
    const accept = issuer.acceptConsent;
    issuer.acceptConsent = async () => {
      throw new IssuerUnavailable();
    };
    expect((await visit(path)).status).toBe(503);
    issuer.acceptConsent = accept;
    expect((await visit(path)).status).toBe(302);
    expect(issuer.last).toMatchObject({ verdict: "consent accepted", challenge });
    await consent(without("a"));
    expect(issuer.last).toEqual(REPEATED);
  });

  test("nothing is stored before the person is signed in and allowed", async () => {
    // Opened in two tabs, tried with a passkey twice, and refused by the policy.
    await openLogin(issuer.newLogin(without("a")));
    await signIn(w.robin.key, without("a"));
    evaluator = async () => "deny";
    await consent(without("a"));
    expect(issuer.last?.error).toBe("access_denied");
    evaluator = async () => {
      throw new PolicyUnavailable("down");
    };
    await consent(without("a"));
    expect(await count("used_challenges")).toBe(0);
    // Sent back by this service for a new sign-in, with the same challenge.
    evaluator = async ({ signals }) =>
      Date.parse(signals.now) - Date.parse(signals.signIn.time) < 5 * MINUTE ? "allow" : "deny";
    db.clock.advance(10 * MINUTE);
    const again = new URL((await consent(without("a"))).location ?? "");
    expect(again.searchParams.get("prompt")).toBe("login");
    expect(await count("used_challenges")).toBe(0);
    await signIn(w.robin.key, { requestUrl: again.href });
    await consent({ requestUrl: again.href });
    expect(issuer.last?.verdict).toBe("consent accepted");
    expect(await count("used_challenges")).toBe(1);
  });

  describe("where the catalog lets one sign-in use it again", () => {
    beforeEach(() => demoNonce("optional", "session"));

    test("the same sign-in may, each time with a session of its own, and a silent request too", async () => {
      for (const change of [{}, { state: "another-state" }, { prompt: "none" }]) {
        await consent(without("a", change as Record<string, string>));
        expect(issuer.last?.verdict).toBe("consent accepted");
      }
      expect(await count("rp_sessions")).toBe(3);
      expect(await count("used_challenges")).toBe(1);
      await Promise.all(Array.from({ length: 6 }, () => consent(without("b"))));
      expect(issuer.settled.slice(-6).map(({ verdict }) => verdict)).toEqual(
        Array(6).fill("consent accepted"),
      );
    });

    test("another sign-in may not, of the same person or of somebody else", async () => {
      await consent(without("a"));
      await w.group("bosses", [["application.open", w.demo.admission]], [[w.boss.id]]);
      for (const key of [w.robin.key, w.boss.key]) {
        browser.cookies.clear();
        await signIn(key, without("a"));
        await consent(without("a"));
        expect(issuer.last).toEqual(REPEATED);
      }
      expect(reasons().map((line) => line.signInRefused)).toEqual(
        Array(2).fill("repeated_challenge"),
      );
      expect(await count("rp_sessions")).toBe(1);
    });

    test("only in that application, and only for as long as the catalog says so", async () => {
      await w.group("others", [["application.open", w.other.admission]], [[w.robin.id]]);
      await db.root`UPDATE iam.applications SET nonce = 'optional' WHERE client_id = 'other'`;
      const redirect_uri = "https://other.example.test/auth/callback";
      const other = { clientId: "other", ...without("a", { client_id: "other", redirect_uri }) };
      await consent(other);
      await consent(other);
      expect(issuer.last).toEqual(REPEATED);
      await consent(without("a"));
      await demoNonce("optional");
      await consent(without("a"));
      expect(issuer.last).toEqual(REPEATED);
      // One that was used while the rule was strict belongs to no sign-in.
      await consent(without("b"));
      await demoNonce("optional", "session");
      await consent(without("b"));
      expect(issuer.last).toEqual(REPEATED);
    });
  });

  test("of two tabs with the same request, one gets in", async () => {
    await Promise.all(Array.from({ length: 6 }, () => consent(without("a"))));
    const verdicts = issuer.settled.slice(1).map((entry) => entry.verdict);
    expect(verdicts.filter((verdict) => verdict === "consent accepted")).toHaveLength(1);
    expect(verdicts).toHaveLength(6);
    expect(await count("rp_sessions")).toBe(1);
  });
});

describe("K01 sign-in with a password and a code", () => {
  const BOTH = { methods: ["passkey", "password"] as ("passkey" | "password")[] };
  const accept = (policy = BOTH) => setApplicationPolicy(db.operator, "demo", policy);
  /** Robin's colleague, who has both a passkey and a password. */
  const colleague = async () => {
    const key = new SoftAuthenticator();
    const sam = await people(db).passwordPerson(w.boss.id, "sam", key);
    await w.group("sams", [["application.open", w.demo.admission]], [[sam.id]]);
    return { ...sam, key };
  };
  const enter = async (
    who: Awaited<ReturnType<typeof colleague>>,
    requestUrl = authorization(),
  ) => {
    const challenge = issuer.newLogin({ requestUrl });
    await openLogin(challenge);
    return browser.password(who, db.clock.now(), challenge);
  };

  test("opens an application that accepts it, with evidence that says so", async () => {
    await accept();
    const sam = await colleague();
    expect((await enter(sam)).status).toBe(200);
    expect(issuer.last).toMatchObject({
      verdict: "login accepted",
      acr: "urn:sso:assurance:password-totp",
      amr: ["pwd", "otp", "mfa"],
    });
    await consent();
    expect(issuer.last?.verdict).toBe("consent accepted");
  });

  test("stops working in the application once it no longer accepts passwords", async () => {
    await accept();
    const sam = await colleague();
    await enter(sam);
    await consent();
    const reference = String(issuer.last?.reference);
    const usable = () => outcome(describeApplicationSession(db.runtime, "demo", reference));
    expect(await usable()).toBe("succeeded");
    await accept({ methods: ["passkey"] });
    expect(await usable()).toBe("invalid_session");
    // Accepting passwords again brings nothing back.
    await accept();
    expect(await usable()).toBe("invalid_session");
  });

  test("X01 turned off, it opens nothing, although the application still lists it", async () => {
    await accept();
    const sam = await colleague();
    await enter(sam);
    const context = issuer.last?.context;
    const policy: Policy = {
      revision: "r1",
      digest: "expected",
      evaluator: (input) => evaluator(input),
    };
    const without = createApp({ config, context: db.runtime, script: "", brand, issuer, policy });
    const { cookies } = browser;
    browser = new Browser(without);
    for (const [name, value] of cookies) browser.cookies.set(name, value);

    expect(promptOf(await reuse({ subject: sam.id }))).toBe("login");
    await reuse({ subject: sam.id, ...SILENT });
    expect(issuer.last).toEqual(LOGIN_REQUIRED);
    await consent({ context, subject: sam.id });
    expect(issuer.last).toEqual({
      verdict: "consent rejected",
      error: "unmet_authentication_requirements",
    });
    const settled = issuer.settled.length;
    db.clock.advance(MINUTE);
    expect((await enter(sam)).status).toBe(400);
    expect(issuer.settled).toHaveLength(settled);
    expect(await count("rp_sessions")).toBe(0);
    // Nor does a request that asks for exactly that fall back to something else.
    const requestUrl = authorization({ acr_values: "urn:sso:assurance:password-totp" });
    await openLogin(issuer.newLogin({ requestUrl }));
    expect(issuer.last?.error).toBe("unmet_authentication_requirements");
  });

  test("is refused before the issuer hears of it when the application wants a passkey", async () => {
    const sam = await colleague();
    const settled = issuer.settled.length;
    expect((await enter(sam)).status).toBeGreaterThanOrEqual(400);
    expect(issuer.settled).toHaveLength(settled);
    expect(await count("sessions", `kind = 'login' AND principal_id = '${sam.id}'`)).toBe(0);
  });

  test("is refused when the request asks for a passkey, although the application accepts both", async () => {
    await accept();
    const sam = await colleague();
    const requestUrl = authorization({ acr_values: PASSKEY });
    const settled = issuer.settled.length;
    const page = await openLogin(issuer.newLogin({ requestUrl }));
    expect(page.text).toMatch(/<input[^>]*value="password"[^>]*disabled/);
    expect((await enter(sam, requestUrl)).status).toBeGreaterThanOrEqual(400);
    expect(issuer.settled).toHaveLength(settled);
    // A login made for another request does not satisfy it at consent either.
    await enter(sam);
    await consent({ requestUrl });
    expect(issuer.last?.verdict).toBe("consent rejected");
  });

  test("a stronger application asks for a passkey instead of failing", async () => {
    await accept();
    const sam = await colleague();
    await enter(sam);
    await accept({ methods: ["passkey"] });
    expect(promptOf(await reuse({ subject: sam.id }))).toBe("login");
    await reuse({ subject: sam.id, ...SILENT });
    expect(issuer.last).toEqual(LOGIN_REQUIRED);
  });

  test("a policy that wants a passkey asks for exactly that", async () => {
    await accept();
    const sam = await colleague();
    evaluator = async ({ signals }) => (signals.signIn.method === "passkey" ? "allow" : "deny");
    await enter(sam);
    const { location } = await consent();
    const again = new URL(location ?? "");
    expect(again.searchParams.get("prompt")).toBe("login");
    expect(again.searchParams.get("acr_values")).toBe(PASSKEY);
  });

  test("never manages passkeys, other sessions or the security page", async () => {
    await accept();
    const sam = await colleague();
    await people(db).login(sam.key);
    const [other] = await db.root`SELECT id FROM iam.sessions WHERE principal_id = ${sam.id}
      AND kind = 'login'`;
    const [key] = await db.root`SELECT id FROM iam.credentials WHERE principal_id = ${sam.id}
      AND kind = 'passkey'`;
    await enter(sam);
    expect((await visit("/profile")).location).toBe("/");
    for (const target of [{ purpose: "add_key" }, { purpose: "revoke_key", credentialId: key.id }])
      expect((await browser.authenticate(target, sam.key)).status).toBe(403);
    expect((await browser.register("add_key", new SoftAuthenticator())).status).toBe(403);
    expect((await browser.post(`/credentials/${key.id}/revoke`)).status).toBe(403);
    expect((await browser.post(`/sessions/${other.id}/end`)).status).toBe(403);
    // Signing out always works, and the sign-in page offers it.
    await consent();
    expect((await visit("/login")).text).toContain('data-action="logout"');
    expect((await browser.post("/logout")).status).toBe(200);
  });

  test("wrong details all look the same, and guessing is slowed down", async () => {
    await accept();
    const sam = await colleague();
    const at = db.clock.now();
    const challenge = issuer.newLogin();
    await openLogin(challenge);
    const answers = [];
    for (const change of [
      { password: "wrong horse battery" },
      { code: sam.app.wrongCode(at) },
      { email: "nobody@example.test", password: "wrong horse battery" },
    ]) {
      const { status, json } = await browser.password(sam, at, challenge, change);
      answers.push([status, json.error]);
    }
    expect(answers).toEqual(Array(3).fill([400, "verification_failed"]));
    for (let i = 0; i < 3; i++)
      await browser.password(sam, at, challenge, { password: "wrong horse battery" });
    expect((await browser.password(sam, at, challenge)).status).toBe(429);
    // Another spelling of the same address counts as the same one.
    const spelled = { email: "\uff33am@example.test" };
    expect((await browser.password(sam, at, challenge, spelled)).status).toBe(429);
    // Someone else's guesses do not keep Sam out.
    const elsewhere = await browser.send("/password/login", {
      body: {
        email: sam.email,
        password: PASSWORD,
        code: sam.app.code(at),
        loginChallenge: challenge,
      },
      peer: "198.51.100.9",
    });
    expect(elsewhere.status).toBe(200);
  });

  test("one visitor cannot fill the queue for hashing", async () => {
    await accept();
    const challenge = issuer.newLogin();
    await openLogin(challenge);
    const guess = (n: number) =>
      browser.post("/password/login", {
        email: `guess${n}@example.test`,
        password: "wrong horse battery",
        code: "123456",
        loginChallenge: challenge,
      });
    const answers = await Promise.all(Array.from({ length: 12 }, (_, n) => guess(n)));
    const refused = answers.filter((answer) => answer.status === 429).length;
    expect(refused).toBeGreaterThanOrEqual(1);
    const failed = answers.filter((answer) => answer.json.error === "verification_failed");
    expect(failed).toHaveLength(12 - refused);
    // The places are free again afterwards.
    expect((await guess(12)).json.error).toBe("verification_failed");
  });
});

describe("P06 signals beyond grants", () => {
  /** Admission needs a sign-in from the last five minutes. */
  const recent: Policy["evaluator"] = async ({ signals }) =>
    Date.parse(signals.now) - Date.parse(signals.signIn.time) < 5 * MINUTE ? "allow" : "deny";

  test("a new sign-in is asked for when it would help, and then admits", async () => {
    evaluator = recent;
    await signIn();
    db.clock.advance(10 * MINUTE);
    const settled = issuer.settled.length;
    const { location } = await consent();
    const again = new URL(location ?? "");
    expect(again.searchParams.get("prompt")).toBe("login");
    // Only a passkey would satisfy the policy, so nothing else is offered.
    expect(again.searchParams.get("acr_values")).toBe(PASSKEY);
    for (const added of ["prompt", "acr_values"]) again.searchParams.delete(added);
    expect(again.href).toBe(new URL(authorization()).href);
    expect(issuer.settled).toHaveLength(settled);
    expect(await count("rp_sessions")).toBe(0);
    await signIn();
    await consent();
    expect(issuer.last?.verdict).toBe("consent accepted");
  });

  test("a silent request gets an error instead", async () => {
    evaluator = recent;
    await signIn();
    db.clock.advance(10 * MINUTE);
    await consent(SILENT);
    expect(issuer.last).toEqual({ verdict: "consent rejected", error: "login_required" });
  });

  test("nobody is sent around in circles by a policy that is never satisfied", async () => {
    // Wants a sign-in in the same instant, which only the hypothetical question can offer.
    evaluator = async ({ signals }) => (signals.now === signals.signIn.time ? "allow" : "deny");
    await signIn();
    db.clock.advance(5000);
    await consent();
    expect(issuer.last).toEqual({ verdict: "consent rejected", error: "access_denied" });
  });
});

describe("S07 evidence of each login", () => {
  test("each remembered login keeps its own evidence, whatever happened later in the browser", async () => {
    const times = async () => {
      const [row] = await db.root`SELECT e.occurred_at FROM iam.authentication_events e
        WHERE e.id = ${(issuer.last?.context as { event: string } | undefined)?.event ?? null}`;
      return row.occurred_at as Date;
    };
    await signIn();
    const [firstSid, firstContext] = [issuer.remembered, issuer.last?.context];
    db.clock.advance(5 * MINUTE);
    // Another tab signs in again in the meantime.
    await signIn();
    expect(await times()).toEqual(db.clock.now());
    await reuse({ sid: firstSid });
    expect(issuer.last?.verdict).toBe("login accepted");
    expect(await times()).toEqual(w.start);
    // The first tab's consent opens the application with the first tab's evidence.
    await consent({ context: firstContext });
    expect(issuer.last?.verdict).toBe("consent accepted");
    const [opened] = await db.root`SELECT e.occurred_at FROM iam.rp_sessions r
      JOIN iam.authentication_events e ON e.id = r.authentication_event_id`;
    expect(opened.occurred_at).toEqual(w.start);
  });

  test("an unknown provider session is never explained by guessing", async () => {
    await signIn();
    expect(promptOf(await reuse({ sid: "someone-elses" }))).toBe("login");
  });

  // Each limit is judged against the passkey verification, not against anything done since.
  const limits: [string, () => Promise<Record<string, string>>][] = [
    ["the request", async () => ({ max_age: "600" })],
    [
      "the application's policy",
      async () => {
        const policy = { maxAuthenticationAgeMinutes: 10 };
        await setApplicationPolicy(db.operator, "demo", policy);
        return {};
      },
    ],
  ];
  for (const [name, prepare] of limits)
    test(`an age limit from ${name} sends the person back for a new passkey check`, async () => {
      const change = await prepare();
      await signIn();
      const again = (extra: Record<string, string> = {}) =>
        reuse({ requestUrl: authorization({ ...change, ...extra }) });
      db.clock.advance(10 * MINUTE);
      await browser.post("/passkeys/authentication/options", { purpose: "add_key" });
      await again();
      expect(issuer.last?.verdict).toBe("login accepted");
      db.clock.advance(1000);
      expect(promptOf(await again())).toBe("login");
      await again({ prompt: "none" });
      expect(issuer.last).toEqual(LOGIN_REQUIRED);
    });

  test("consent that waited past the application's age limit is refused", async () => {
    await setApplicationPolicy(db.operator, "demo", { maxAuthenticationAgeMinutes: 1 });
    await signIn();
    db.clock.advance(MINUTE + 1);
    await consent();
    expect(issuer.last).toEqual({ verdict: "consent rejected", error: "login_required" });
  });

  test("reused sign-ins and silent requests do not keep the SSO session alive", async () => {
    await signIn();
    for (let i = 0; i < 2; i++) {
      db.clock.advance(14 * MINUTE);
      await reuse(SILENT);
      await consent();
      expect(issuer.last?.verdict).toBe("consent accepted");
    }
    db.clock.advance(2 * MINUTE);
    await reuse(SILENT);
    expect(issuer.last).toEqual(LOGIN_REQUIRED);
  });

  test("a revoked key stops the logins made with it", async () => {
    await signIn();
    await db.root`UPDATE iam.credentials SET revoked_at = now() WHERE principal_id = ${w.robin.id}`;
    await reuse(SILENT);
    expect(issuer.last).toEqual(LOGIN_REQUIRED);
  });

  test("a revoked key's evidence is void although the session was renewed with another key", async () => {
    await signIn();
    // As if the person had since signed in again in this browser with a second key.
    const second = crypto.randomUUID();
    await db.force(`INSERT INTO iam.credentials
      SELECT (jsonb_populate_record(c, jsonb_build_object('id', '${second}', 'credential_id', '\\x01'))).*
      FROM iam.credentials c WHERE principal_id = '${w.robin.id}'`);
    await db.force(`UPDATE iam.sessions SET credential_id = '${second}'
      WHERE principal_id = '${w.robin.id}' AND kind = 'login'`);
    await reuse();
    expect(issuer.last?.verdict).toBe("login accepted");
    await db.root`UPDATE iam.credentials SET revoked_at = now()
      WHERE principal_id = ${w.robin.id} AND id <> ${second}`;
    expect((await reuse()).location).toContain("prompt=login");
  });
});

describe("PV7 with wrong policies", () => {
  /** Demo, Other and the portal, each with the resource that stands for opening it. */
  const everyApplication = async () => {
    const portal = await registerApplication(db.operator, PORTAL);
    const applications = [w.demo.admission, w.other.admission];
    for (const admission of applications)
      await w.group(`boss-${admission}`, [["application.open", admission]], [[w.boss.id]]);
    return [
      { clientId: "demo", admission: w.demo.admission, site: "https://demo.example.test" },
      { clientId: "other", admission: w.other.admission, site: "https://other.example.test" },
      { clientId: "admin", admission: portal.admission, site: config.adminOrigin },
    ];
  };
  /** The same browser, once the service has restarted with files it does not expect. */
  const restartWrong = async () => {
    const policy = await wrongPolicy();
    const app = createApp({
      config,
      context: db.runtime,
      script: "",
      brand,
      vault,
      issuer,
      policy,
    });
    const { cookies } = browser;
    browser = new Browser(app);
    for (const [name, value] of cookies) browser.cookies.set(name, value);
    return policy;
  };

  test("everyone can sign in, and that opens no application, however it is asked", async () => {
    const applications = await everyApplication();
    const request = (
      { clientId, site }: (typeof applications)[number],
      change: Record<string, string> = {},
    ) => ({
      clientId,
      requestUrl: authorization({
        client_id: clientId,
        redirect_uri: `${site}/auth/callback`,
        ...change,
      }),
    });
    // The control: with the right policies all of them open, and the issuer remembers the consent.
    const open = new Map<string, string>();
    await signIn(w.boss.key);
    for (const application of applications) {
      await consent(request(application));
      expect(issuer.last?.verdict, application.clientId).toBe("consent accepted");
      open.set(application.clientId, String(issuer.last?.reference));
    }
    // The portal swaps what the issuer passed on for a secret of its own.
    open.set("admin", await adoptPortalSession(db.runtime, open.get("admin") ?? "", w.boss.id));
    const [{ last }] = await db.root`SELECT max(sequence) AS last FROM iam.audit_events`;
    expect(await count("rp_sessions")).toBe(3);

    const policy = await restartWrong();
    const settled = issuer.settled.length;
    const refused = { verdict: "consent rejected", error: "temporarily_unavailable" };
    for (const application of applications) {
      const asked = request(application);
      const silent = request(application, { prompt: "none" });
      // Remembered, silent and with a new passkey check: all three sign-ins succeed.
      for (const [name, login, url] of [
        ["remembered", () => reuse({ subject: w.boss.id, ...asked }), asked],
        ["silent", () => reuse({ subject: w.boss.id, ...silent }), silent],
        ["new", () => signIn(w.boss.key, asked), asked],
      ] as const) {
        const label = `${application.clientId}, ${name}`;
        await login();
        expect(issuer.last?.verdict, label).toBe("login accepted");
        await consent(url);
        expect(issuer.last, label).toEqual(refused);
      }
      const { clientId, admission } = application;
      const target = { action: "open", resourceId: admission };
      const reference = open.get(clientId) ?? "";
      const decision = await check(db.runtime, policy, clientId, reference, target);
      expect(decision.outcome, clientId).toBe("unavailable");
    }
    const verdicts = issuer.settled.slice(settled).map(({ verdict }) => verdict);
    expect(verdicts).toHaveLength(18);
    expect(verdicts).not.toContain("consent accepted");
    expect(await count("rp_sessions")).toBe(3);

    // The person's own pages work, and the audit log is loud about it.
    expect((await visit("/profile")).status).toBe(200);
    const decided = await db.root`SELECT outcome, reason_code AS reason, details
      FROM iam.audit_events WHERE event_type = 'access.decided' AND sequence > ${last}`;
    expect(decided).toHaveLength(12);
    for (const { outcome, reason, details } of decided)
      expect({ outcome, reason, details }).toMatchObject({
        outcome: "denied",
        reason: "policy_unavailable",
        details: { expectedPolicy: "none", expectedPolicyDigest: "none", decision: "unavailable" },
      });
  });
});
