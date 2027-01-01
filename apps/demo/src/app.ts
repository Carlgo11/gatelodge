import { type Context, Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { html } from "hono/html";
import type { Change, Iam } from "./iam.ts";
import { type About, type relyingParty, SignInFailed, type Transaction } from "./relying-party.ts";

interface DemoOptions {
  name: string;
  origin: string;
  /** Project names and their resource IDs at IAM. */
  projects: Record<string, string>;
  /** The confirmation page of the login site. */
  confirm?: string | undefined;
  party: ReturnType<typeof relyingParty>;
  iam: Iam;
}
const COOKIES = { session: "__Host-app-session", transaction: "__Host-app-transaction" } as const;
const cookieOptions = { path: "/", secure: true, httpOnly: true, sameSite: "Lax" } as const;
const TRANSACTION_LIFETIME = 10 * 60_000;
const SESSION_LIFETIME = 30 * 24 * 60 * 60_000;

interface Session {
  reference: string;
  about: About;
  /** What this session asked for and has not done, by the operation at IAM. */
  waiting: Map<string, Change & { project: string; version: string }>;
}

/** Entries by a random key, for a limited time and number. Enough for one disposable process. */
class Store<T> {
  private entries = new Map<string, { value: T; until: number }>();
  constructor(private readonly lifetime: number) {}
  add(value: T): string {
    const now = Date.now();
    for (const [key, entry] of this.entries)
      if (entry.until <= now || this.entries.size >= 10_000) this.entries.delete(key);
      else break;
    const key = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
    this.entries.set(key, { value, until: now + this.lifetime });
    return key;
  }
  get(key: string | undefined): T | undefined {
    const entry = this.entries.get(key ?? "");
    return entry && entry.until > Date.now() ? entry.value : undefined;
  }
  take(key: string | undefined): T | undefined {
    const value = this.get(key);
    this.entries.delete(key ?? "");
    return value;
  }
}

/**
 * A disposable application that shows the intended pattern. The browser holds an opaque cookie, the
 * server holds the reference, and IAM is asked every time.
 */
export function createDemo({ name, origin, projects, confirm, party, iam }: DemoOptions) {
  const app = new Hono();
  const transactions = new Store<Transaction>(TRANSACTION_LIFETIME);
  // IAM decides how long a session lasts. This only bounds what the process remembers.
  const sessions = new Store<Session>(SESSION_LIFETIME);
  /** What pretends to run where. */
  const running = new Map<string, string>();
  // Browsers apply this to where a form redirects, too.
  const forms = confirm ? `'self' ${new URL(confirm).origin}` : "'self'";
  const page = (body: ReturnType<typeof html>) => html`<!doctype html>
    <html lang="en"><head><meta charset="utf-8" /><title>${name}</title></head>
    <body><h1>${name}</h1>${body}</body></html>`;
  const sessionOf = (c: Context) => sessions.get(getCookie(c, COOKIES.session));

  app.use(async (c, next) => {
    await next();
    c.res.headers.set("cache-control", "no-store");
    // With "no-referrer" browsers hide the origin of a form, and signing out would be refused.
    c.res.headers.set("referrer-policy", "same-origin");
    c.res.headers.set("x-content-type-options", "nosniff");
    c.res.headers.set(
      "content-security-policy",
      `default-src 'none'; form-action ${forms}; base-uri 'none'; frame-ancestors 'none'`,
    );
  });
  app.onError((error, c) => {
    // Library messages can quote codes and tokens.
    console.error(JSON.stringify({ failure: error.name }));
    return c.json({ error: "unavailable" }, 503);
  });
  app.get("/health", (c) => c.text("ok"));

  app.get("/", async (c) => {
    const session = sessionOf(c);
    // Someone opened a page, which counts as use of this application and of nothing else.
    const info = session ? await iam.activity(session.reference) : null;
    if (!session || !info)
      return c.html(page(html`<p id="state">Signed out</p><a href="/auth/login">Sign in</a>`));
    return c.html(
      page(html`<p id="state">Signed in</p>
        <p>Passkey verified <time id="verified">${info.authentication.time}</time></p>
        ${Object.entries(session.about).map(
          ([name, value]) => html`<p data-claim="${name}">${name}: ${JSON.stringify(value)}</p>`,
        )}
        ${
          confirm
            ? Object.keys(projects).map(
                (project) => html`<h2>${project}</h2>
                  <p>${running.has(project) ? `Runs version ${running.get(project)}` : "Nothing deployed yet"}</p>
                  <form method="post" action="/projects/${project}/deploy">
                    <label>Version <input name="version" required maxlength="40" /></label>
                    <button>Deploy to ${project}</button>
                  </form>`,
              )
            : ""
        }
        <form method="post" action="/auth/logout"><button>Sign out of ${name}</button></form>`),
    );
  });

  app.get("/auth/login", async (c) => {
    const want = { fresh: c.req.query("fresh") === "1", silent: c.req.query("silent") === "1" };
    const { url, transaction } = await party.begin(want);
    setCookie(c, COOKIES.transaction, transactions.add(transaction), cookieOptions);
    return c.redirect(url);
  });
  app.get("/auth/callback", async (c) => {
    const transaction = transactions.take(getCookie(c, COOKIES.transaction));
    deleteCookie(c, COOKIES.transaction, cookieOptions);
    const failed = (code: string) =>
      // Never starts over by itself, or a refusal would become a loop.
      c.html(page(html`<p id="error">${code}</p><a href="/">Back</a>`), 400);
    if (!transaction) return failed("no_transaction");
    try {
      const { reference, about } = await party.finish(new URL(c.req.url).search, transaction);
      const previous = sessions.take(getCookie(c, COOKIES.session));
      // Unreachable from now on. If this fails, its own limits end it at IAM.
      if (previous)
        await iam
          .end(previous.reference)
          .catch(() => console.error(JSON.stringify({ failure: "previous_session" })));
      setCookie(
        c,
        COOKIES.session,
        sessions.add({ reference, about, waiting: new Map() }),
        cookieOptions,
      );
      return c.redirect("/");
    } catch (error) {
      if (error instanceof SignInFailed) return failed(error.code);
      throw error;
    }
  });
  app.post("/auth/logout", async (c) => {
    if (c.req.header("origin") !== origin) return c.json({ error: "forbidden" }, 403);
    const key = getCookie(c, COOKIES.session);
    const session = sessions.get(key);
    // On failure everything stays as it was, so the person can try again.
    if (session) await iam.end(session.reference);
    sessions.take(key);
    deleteCookie(c, COOKIES.session, cookieOptions);
    return c.redirect("/", 303);
  });

  const problem = (c: Context, text: string, status: 400 | 401 | 403 | 503 = 403) =>
    c.html(page(html`<p id="error">${text}</p><a href="/">Back</a>`), status);
  // Asks IAM, which sends the person to confirm it. Nothing is deployed here yet.
  app.post("/projects/:name/deploy", async (c) => {
    if (c.req.header("origin") !== origin) return c.json({ error: "forbidden" }, 403);
    const session = sessionOf(c);
    const project = c.req.param("name");
    const resourceId = Object.hasOwn(projects, project) ? projects[project] : undefined;
    const { version: entered } = await c.req.parseBody();
    const version = typeof entered === "string" ? entered.trim() : "";
    if (!session) return problem(c, "You are signed out.", 401);
    if (!confirm || !resourceId || !version) return problem(c, "That can't be deployed.", 400);
    const change = { action: "deploy", resourceId, change: { version } };
    const { decision, operation } = await iam.request(session.reference, change);
    if (decision === "unavailable") return problem(c, "Try again later.", 503);
    if (decision !== "step_up" || !operation)
      return problem(c, `You may not deploy to ${project}.`);
    session.waiting.set(operation, { ...change, project, version });
    return c.redirect(`${confirm}?id=${operation}`, 303);
  });
  // People come back here from the login site. Opening an address must not deploy anything.
  app.get("/confirmed", (c) => {
    const operation = c.req.query("operation") ?? "";
    const asked = sessionOf(c)?.waiting.get(operation);
    if (!asked) return problem(c, "Nothing waits here.", 400);
    return c.html(
      page(html`<p>Version ${asked.version} to ${asked.project}, if you confirmed it</p>
        <form method="post" action="/operations/${operation}"><button>Deploy now</button></form>`),
    );
  });
  app.post("/operations/:id", async (c) => {
    if (c.req.header("origin") !== origin) return c.json({ error: "forbidden" }, 403);
    const operation = c.req.param("id");
    const session = sessionOf(c);
    const asked = session?.waiting.get(operation);
    if (!session || !asked) return problem(c, "Nothing waits here.", 400);
    const { project, version, ...change } = asked;
    if (!(await iam.apply(session.reference, operation, change)))
      return problem(c, "IAM did not allow this. Nothing was deployed.");
    session.waiting.delete(operation);
    running.set(project, version);
    return c.redirect("/", 303);
  });

  // What a script or a timer would call. Reports no activity.
  app.get("/api/projects/:name", async (c) => {
    const session = sessionOf(c);
    const name = c.req.param("name");
    const resourceId = Object.hasOwn(projects, name) ? projects[name] : undefined;
    if (!session) return c.json({ error: "signed_out" }, 401);
    if (!resourceId) return c.json({ error: "not_found" }, 404);
    const answer = await iam.check(session.reference, "read", resourceId);
    if (answer === "allow") return c.json({ project: name });
    if (answer === "signed_out") return c.json({ error: answer }, 401);
    if (answer === "unavailable") return c.json({ error: answer }, 503);
    return c.json({ error: "forbidden" }, 403);
  });
  return app;
}
