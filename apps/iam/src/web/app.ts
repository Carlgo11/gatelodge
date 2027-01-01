import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { z } from "zod";
import type { Policy } from "../access.ts";
import { METHOD_IDS } from "../authentication.ts";
import { describeChange, describeOperation } from "../changes.ts";
import { type Config, isLoginOrigin, PORTAL_CLIENT, resolveSite } from "../config.ts";
import { correlation } from "../correlation.ts";
import { canonicalEmail, redeem } from "../enrollment.ts";
import { type Issuer, StaleChallenge } from "../issuer.ts";
import { countRefusal } from "../metrics.ts";
import { type MyApps, showMyApps } from "../myself.ts";
import { ownerNeeds } from "../owner-passkeys.ts";
import {
  type Assertion,
  beginLogin,
  beginRegistration,
  beginStepUp,
  enrollmentState,
  finishEnrollment,
  finishLogin,
  finishRegistration,
  finishStepUp,
  listCredentials,
  renameCredential,
  revokeCredential,
} from "../passkeys.ts";
import {
  beginPasswordSetup,
  finishPasswordSetup,
  signInWithPassword,
  type Vault,
} from "../passwords.ts";
import { type Context, digestOf, newSecret, Refused } from "../runtime.ts";
import {
  endSession,
  findPrevious,
  hasOpenApplications,
  listSessions,
  resolveSession,
  touchSession,
} from "../sessions.ts";
import { answerConsent, completeLogin, requireOpenLogin, startLogin } from "../signin.ts";
import type { Brands, Image } from "./branding.ts";
import { confirmChangePage, confirmOperationPage } from "./confirm.ts";
import { Rejected } from "./errors.ts";
import { appsPage, profilePage } from "./home.ts";
import { AttemptLimit } from "./limits.ts";
import { offered } from "./methods.ts";
import {
  enrollmentPage,
  errorPage,
  invitationPage,
  loginPage,
  signedOutPage,
  signOutPage,
} from "./pages.ts";
import {
  body,
  type C,
  cookieOptions,
  type Env,
  type Log,
  protect,
  serveAssets,
  source as sourceOf,
  tokenFor,
} from "./shared.ts";

export interface AppOptions {
  config: Config;
  context: Context;
  policy: Policy;
  issuer: Issuer;
  /** The bundled browser script. */
  script: string;
  brand: Brands;
  /** Of applications, by client ID. */
  icons?: ReadonlyMap<string, Image>;
  /** Without it, signing in with a password does not exist. */
  vault?: Vault;
  log?: Log;
}
const COOKIES = {
  session: "__Host-sso-session",
  enrollment: "__Host-sso-enrollment",
  login: "__Host-sso-login",
  page: "__Host-sso-page",
} as const;
const base64url = z
  .string()
  .regex(/^[A-Za-z0-9_-]+$/)
  .max(8192);
const credential = z.object({
  id: base64url.max(1400),
  rawId: base64url.max(1400),
  type: z.literal("public-key"),
  clientExtensionResults: z.record(z.string(), z.unknown()).default({}),
});
const attestation = credential.extend({
  response: z.object({
    clientDataJSON: base64url,
    attestationObject: base64url.max(60_000),
    transports: z.array(z.string().max(32)).max(8).optional(),
  }),
});
const assertion = credential.extend({
  response: z.object({
    clientDataJSON: base64url,
    authenticatorData: base64url,
    signature: base64url,
    userHandle: base64url.optional(),
  }),
});
/** Opaque, and over a kilobyte long. */
const challenge = z.string().regex(/^[A-Za-z0-9_.~%=+/-]{1,8000}$/);
const flows = z.enum(["enroll", "add_key"]);
const stepUp = z.discriminatedUnion("purpose", [
  z.strictObject({ purpose: z.literal("login"), loginChallenge: challenge.optional() }),
  z.strictObject({ purpose: z.literal("add_key") }),
  z.strictObject({ purpose: z.literal("revoke_key"), credentialId: z.uuid() }),
  z.strictObject({ purpose: z.literal("operation"), operationId: z.uuid() }),
]);
const bodies = {
  empty: z.strictObject({}),
  rename: z.strictObject({ label: z.string().max(200) }),
  redeem: z.strictObject({ invitation: z.string().min(1).max(100) }),
  flow: z.strictObject({ flow: flows }),
  registration: z.strictObject({
    flow: flows,
    ceremony: z.uuid(),
    label: z.string().max(100),
    response: attestation,
  }),
  stepUp,
  passwordSetup: z.strictObject({
    setup: base64url.max(200),
    password: z.string().max(512),
    code: z.string().max(16),
  }),
  password: z.strictObject({
    email: z.string().max(254),
    password: z.string().max(512),
    code: z.string().max(16),
    // The login site itself accepts passkeys only.
    loginChallenge: challenge,
  }),
  assertion: z.strictObject({
    purpose: z.enum(["login", "add_key", "revoke_key", "operation"]),
    ceremony: z.uuid(),
    response: assertion,
    loginChallenge: challenge.optional(),
  }),
};

/** What the issuer calls a request that it cannot send back to an application. */
const ISSUER_ERRORS = [
  "invalid_client",
  "invalid_request",
  "invalid_scope",
  "unauthorized_client",
  "request_forbidden",
  "server_error",
];
/** The profile manages passkeys, so nothing weaker may ever open it. Not configurable. */
const OWN_PAGES = ["passkey"];
export function createApp({
  config,
  context,
  policy,
  issuer,
  script,
  brand: { signIn: brand, apps, administration, organization },
  icons = new Map(),
  vault,
  log = () => {},
}: AppOptions) {
  const enabled = vault ? METHOD_IDS : (["passkey"] as const);
  const app = new Hono<Env>();
  const now = () => context.runtime.now();
  // Anyone can cause these without signing in. Each kind has a count of its own, so that nobody can
  // fill the log with one or hide another behind it.
  const refusals = new AttemptLimit(10);
  const logRefusal = (line: { signInRefused: string } | { issuerRefused: string }) => {
    countRefusal("signInRefused" in line ? line.signInRefused : line.issuerRefused);
    if (refusals.allow(JSON.stringify(line), now()))
      log({ at: now().toISOString(), correlationId: correlation(), ...line });
  };
  const signIn = { config, context, policy, issuer, enabled, refused: logRefusal };
  const attempts = new AttemptLimit(60);
  /** For one visitor guessing at one name. Others can still sign in to that account. */
  const guesses = new AttemptLimit(5);
  // Hashes wait for each other. One visitor may not fill the queue for everyone.
  const waiting = new Map<string, number>();
  const hashed = async <T>(c: C, task: (vault: Vault) => Promise<T>) => {
    if (!vault) throw new Rejected(400, "invalid_request");
    const from = source(c);
    const mine = waiting.get(from) ?? 0;
    const all = [...waiting.values()].reduce((sum, n) => sum + n, 0);
    if (mine >= 4 || all >= 40) throw new Rejected(429, "too_many_attempts");
    waiting.set(from, mine + 1);
    try {
      return await task(vault);
    } finally {
      const left = (waiting.get(from) ?? 1) - 1;
      if (left > 0) waiting.set(from, left);
      else waiting.delete(from);
    }
  };
  const source = (c: C) => sourceOf(config, c);
  const pageToken = (c: C) => {
    let secret = getCookie(c, COOKIES.page);
    if (!secret || !/^[A-Za-z0-9_-]{43}$/.test(secret)) {
      secret = newSecret(context.runtime).secret;
      setCookie(c, COOKIES.page, secret, cookieOptions);
    }
    return tokenFor(secret);
  };
  const shell = (c: C) => ({ brand, csrf: pageToken(c) });
  const sessionCookie = (c: C) => getCookie(c, COOKIES.session) ?? "";
  const flowCookie = (c: C, flow: z.infer<typeof flows>) =>
    getCookie(c, flow === "enroll" ? COOKIES.enrollment : COOKIES.session) ?? "";

  protect(app, {
    now,
    log,
    errorPage: (correlationId, code) => errorPage(brand, correlationId, code),
  });

  app.get("/health", async (c) => {
    await context.sql`SELECT 1`;
    return c.text("ok");
  });

  app.use(async (c, next) => {
    const site = resolveSite(config, {
      peerAddress: c.env.peer,
      host: c.req.header("host") ?? null,
      forwardedHost: c.req.header("x-forwarded-host") ?? null,
    });
    if (site === null) return c.json({ error: "unknown_host" }, 421);
    if (site !== "login") return c.notFound();
    return next();
  });
  app.on(
    "POST",
    "*",
    bodyLimit({ maxSize: 64 * 1024, onError: (c) => c.json({ error: "too_large" }, 413) }),
    async (c, next) => {
      if (!isLoginOrigin(config, c.req.header("origin") ?? null))
        throw new Rejected(403, "forbidden");
      const secret = getCookie(c, COOKIES.page);
      if (!secret || c.req.header("x-csrf-token") !== tokenFor(secret))
        throw new Rejected(403, "forbidden");
      if (c.req.header("content-type") !== "application/json")
        throw new Rejected(400, "invalid_request");
      if (!attempts.allow(source(c), now())) throw new Rejected(429, "too_many_attempts");
      // A person pressed something here. Page loads do not count, since any site can cause them.
      await touchSession(context, config.sessions, sessionCookie(c));
      return next();
    },
  );

  serveAssets(app, [brand, apps, administration], "/assets/app.js", script);
  /** The person's own pages, for whoever signed in with whatever method. */
  const homeShell = (c: C, me: MyApps, profile: boolean) => ({
    ...shell(c),
    brand: apps,
    person: { id: me.id, name: me.name, email: me.email },
    profile,
    login: config.loginOrigin,
    portal: me.owner && config.portal ? config.adminOrigin : null,
  });
  app.get("/", async (c) => {
    const session = await resolveSession(context, sessionCookie(c));
    if (session?.kind !== "login") return c.redirect("/login");
    const me = await showMyApps(context, sessionCookie(c));
    // The addresses come from the configuration, so nothing in the database can send people elsewhere.
    const address = (id: string) =>
      id === PORTAL_CLIENT
        ? me.owner && config.portal
          ? config.adminOrigin
          : null
        : (config.clients.find((client) => client.clientId === id)?.launch ?? null);
    const hidden = config.clients.filter((one) => one.hidden).map((one) => one.clientId);
    const shown = me.apps.filter((one) => !hidden.includes(one.clientId));
    const signed = homeShell(c, me, session.method === "passkey");
    return c.html(appsPage(signed, shown, address, icons));
  });
  // Only for who can open the application, or the icons would tell anybody which ones there are.
  app.get("/icons/:client", async (c) => {
    const { apps: own } = await showMyApps(context, sessionCookie(c));
    const image = icons.get(
      own.find((one) => one.clientId === c.req.param("client"))?.clientId ?? "",
    );
    return image ? c.body(image.body, 200, { "content-type": image.type }) : c.notFound();
  });
  // The address of the profile until now.
  app.get("/security", (c) => c.redirect("/profile"));
  /** The issuer's reference to a request, exactly once. */
  const challengeOf = (c: C, name: string) => {
    const [value, ...more] = c.req.queries(name) ?? [];
    const parsed = challenge.safeParse(value);
    if (!parsed.success || more.length > 0) throw new StaleChallenge();
    return parsed.data;
  };
  const closedApplication = (c: C) =>
    c.html(errorPage(brand, c.get("correlationId"), "application_closed"), 400);
  app.get("/login", async (c) => {
    if (c.req.queries("login_challenge") === undefined) {
      // Someone who signed in with a password can also sign out here.
      const session = await resolveSession(context, sessionCookie(c));
      const open =
        (session?.kind === "login" && session.method !== "passkey") ||
        (await hasOpenApplications(context, sessionCookie(c)));
      return c.html(
        loginPage(shell(c), { methods: offered(OWN_PAGES, enabled), canSignOut: open }),
      );
    }
    const step = await startLogin(signIn, challengeOf(c, "login_challenge"), sessionCookie(c));
    if ("closed" in step) return closedApplication(c);
    return "redirect" in step
      ? c.redirect(step.redirect)
      : c.html(
          loginPage(shell(c), {
            methods: offered(step.methods, enabled),
            application: step.application,
          }),
        );
  });
  // Only asks. Another site can lead here, so the button has to be pressed.
  app.get("/sign-out", async (c) =>
    (await findPrevious(context, sessionCookie(c)))
      ? c.html(signOutPage(shell(c)))
      : c.redirect("/login"),
  );
  // Never said to someone who isn't, wherever they came from.
  app.get("/signed-out", async (c) =>
    (await findPrevious(context, sessionCookie(c)))
      ? c.redirect("/sign-out")
      : c.html(signedOutPage(brand)),
  );
  app.get("/consent", async (c) => {
    const challenge = challengeOf(c, "consent_challenge");
    const answer = await answerConsent(signIn, challenge, sessionCookie(c));
    return typeof answer === "string" ? c.redirect(answer) : closedApplication(c);
  });
  // The issuer describes problems in the query. Repeating that would let anyone write this page.
  app.get("/error", (c) => {
    const named = ISSUER_ERRORS.find((error) => error === c.req.query("error"));
    if (named) logRefusal({ issuerRefused: named });
    // Also a wrong callback, or the page would tell whether the issuer knows the client.
    if (named === "invalid_client" || named === "invalid_request") return closedApplication(c);
    return c.html(errorPage(brand, c.get("correlationId"), "unavailable"), 400);
  });
  app.get("/enroll", async (c) => {
    const session = await resolveSession(context, getCookie(c, COOKIES.enrollment) ?? "");
    if (session?.kind !== "enrollment") return c.html(invitationPage(shell(c)));
    const state = await enrollmentState(context, session);
    const canSetPassword =
      vault && !state.isOwner && !state.added.some((credential) => credential.synced === null);
    const setup = canSetPassword
      ? beginPasswordSetup(context, vault, session, brand.name)
      : undefined;
    return c.html(enrollmentPage(shell(c), session, state, setup));
  });
  app.get("/profile", async (c) => {
    const session = await resolveSession(context, sessionCookie(c));
    if (session?.kind !== "login") return c.redirect("/login");
    // It manages passkeys, so a password never opens it.
    if (session.method !== "passkey") return c.redirect("/");
    const [me, keys, sessions, needs] = await Promise.all([
      showMyApps(context, sessionCookie(c)),
      listCredentials(context, session),
      listSessions(context, session),
      ownerNeeds(context.sql, session.principalId),
    ]);
    return c.html(profilePage(homeShell(c, me, true), { session, me, needs }, keys, sessions));
  });

  /**
   * Shows the service's own copy of what waits for a passkey. Nothing but the ID comes from the link,
   * and it works only in the session that the request was made from.
   */
  app.get("/confirm", async (c) => {
    const [id = "", ...more] = c.req.queries("id") ?? [];
    if (!z.uuid().safeParse(id).success || more.length > 0) throw new Refused("invalid_operation");
    const session = sessionCookie(c);
    const change = await describeChange(context, session, id).catch((error) => {
      if (error instanceof Refused && error.code === "invalid_operation") return null;
      throw error;
    });
    if (change) {
      const me = await showMyApps(context, session);
      return c.html(
        confirmChangePage(
          { ...homeShell(c, me, true), brand: administration, organization },
          change,
          config.adminOrigin,
        ),
      );
    }
    const operation = await describeOperation(context, session, id);
    const client = config.clients.find((known) => known.clientId === operation.clientId);
    // The address comes from the configuration, so a link cannot choose where people end up.
    const next = client?.confirmed ? `${client.confirmed}?operation=${id}` : null;
    return c.html(confirmOperationPage(shell(c), id, operation, next));
  });

  app.post("/enrollment/redeem", async (c) => {
    const { invitation } = await body(c, bodies.redeem);
    // The server enforces the lifetime. The cookie ends with the browser session.
    const { session } = await redeem(context, invitation);
    setCookie(c, COOKIES.enrollment, session, cookieOptions);
    return c.json({});
  });
  app.post("/enrollment/password", async (c) => {
    const input = await body(c, bodies.passwordSetup);
    const session = flowCookie(c, "enroll");
    await hashed(c, (vault) => finishPasswordSetup(context, vault, session, input));
    return c.json({});
  });
  app.post("/enrollment/finish", async (c) => {
    await body(c, bodies.empty);
    await finishEnrollment(context, flowCookie(c, "enroll"));
    deleteCookie(c, COOKIES.enrollment, cookieOptions);
    return c.json({});
  });
  app.post("/password/login", async (c) => {
    const { loginChallenge, ...input } = await body(c, bodies.password);
    const guess = `${source(c)}/${digestOf(canonicalEmail(input.email)).toString("hex")}`;
    if (!guesses.allow(guess, now())) throw new Rejected(429, "too_many_attempts");
    await requireOpenLogin(signIn, loginChallenge, "password");
    const previous = getCookie(c, COOKIES.session);
    const signedIn = await hashed(c, (vault) =>
      signInWithPassword(context, config, vault, input, previous),
    );
    setCookie(c, COOKIES.session, signedIn.session, cookieOptions);
    const next = await completeLogin(signIn, loginChallenge, signedIn);
    deleteCookie(c, COOKIES.page, cookieOptions);
    return c.json({ next });
  });
  app.post("/passkeys/registration/options", async (c) => {
    const { flow } = await body(c, bodies.flow);
    return c.json(await beginRegistration(context, config, flowCookie(c, flow)));
  });
  app.post("/passkeys/registration/verify", async (c) => {
    const { flow, ...input } = await body(c, bodies.registration);
    // The schema has checked the shape the library documents.
    const answer = input as Parameters<typeof finishRegistration>[3];
    const result = await finishRegistration(context, config, flowCookie(c, flow), answer);
    return c.json(result);
  });
  app.post("/passkeys/authentication/options", async (c) => {
    const target = await body(c, bodies.stepUp);
    if (target.purpose !== "login")
      return c.json(await beginStepUp(context, config, sessionCookie(c), target));
    const { loginChallenge } = target;
    if (loginChallenge) await requireOpenLogin(signIn, loginChallenge, "passkey");
    const { binding, ceremony, options } = await beginLogin(context, config, loginChallenge);
    setCookie(c, COOKIES.login, binding, { ...cookieOptions, maxAge: 120 });
    return c.json({ ceremony, options });
  });
  app.post("/passkeys/authentication/verify", async (c) => {
    const { purpose, loginChallenge, ...input } = await body(c, bodies.assertion);
    const answer = input as Assertion;
    if (purpose !== "login") {
      const { session } = await finishStepUp(context, config, sessionCookie(c), answer);
      setCookie(c, COOKIES.session, session, cookieOptions);
      return c.json({});
    }
    const binding = getCookie(c, COOKIES.login) ?? "";
    const previous = getCookie(c, COOKIES.session);
    const signedIn = await finishLogin(context, config, binding, answer, previous, loginChallenge);
    deleteCookie(c, COOKIES.login, cookieOptions);
    setCookie(c, COOKIES.session, signedIn.session, cookieOptions);
    // The person is signed in here even if the issuer cannot be told. They can press again.
    const next = loginChallenge ? await completeLogin(signIn, loginChallenge, signedIn) : null;
    deleteCookie(c, COOKIES.page, cookieOptions);
    return c.json(next ? { next } : {});
  });
  app.post("/credentials/:id/rename", async (c) => {
    const { label } = await body(c, bodies.rename);
    await renameCredential(context, sessionCookie(c), c.req.param("id"), label);
    return c.json({});
  });
  app.post("/credentials/:id/revoke", async (c) => {
    await body(c, bodies.empty);
    await revokeCredential(context, sessionCookie(c), c.req.param("id"));
    return c.json({});
  });
  // IAM denies the session from now on. The worker tells the issuer later.
  const ended = { issuer: "pending" };
  app.post("/sessions/:id/end", async (c) => {
    await body(c, bodies.empty);
    await endSession(context, sessionCookie(c), c.req.param("id"));
    return c.json(ended);
  });
  app.post("/logout", async (c) => {
    await body(c, bodies.empty);
    await endSession(context, sessionCookie(c));
    deleteCookie(c, COOKIES.session, cookieOptions);
    deleteCookie(c, COOKIES.page, cookieOptions);
    return c.json(ended);
  });
  return app;
}
