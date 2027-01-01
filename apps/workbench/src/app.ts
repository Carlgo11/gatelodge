import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { z } from "zod";
import { type relyingParty, SignInFailed, type Transaction } from "../../demo/src/relying-party.ts";
import type { Catalog } from "../../iam/src/policy-catalog.ts";
import type { Brand } from "../../iam/src/web/branding.ts";
import { Rejected } from "../../iam/src/web/errors.ts";
import {
  body,
  type C,
  cookieOptions,
  type Env,
  type Log,
  protect,
  serveAssets,
  tokenFor,
} from "../../iam/src/web/shared.ts";
import { placesOf } from "./cases.ts";
import { jobs } from "./jobs.ts";
import { signInPage, workspacePage } from "./page.ts";
import { MOST, requests } from "./requests.ts";
import type { Limits } from "./simulate.ts";
import type { Given, Work } from "./work.ts";

interface Options {
  brand: Brand;
  /** Where browsers reach the page. */
  origin: string;
  catalog: Catalog;
  /** What the browser runs. */
  script: string;
  clock: () => number;
  log: Log;
  limits: Limits;
  /** How long any piece of work may take, instead of what jobs.ts says. */
  milliseconds?: number;
  party: ReturnType<typeof relyingParty>;
}
const COOKIES = {
  session: "__Host-workspace-session",
  transaction: "__Host-workspace-sign-in",
} as const;
/** Nobody can ask later whether the grant still holds, so using a session does not extend it. */
const SESSION = 60 * 60_000;
const TRANSACTION = 10 * 60_000;

/** Entries by a random key, each for the same time. The oldest make room for new ones. */
class Store<T> {
  private readonly entries = new Map<string, { value: T; until: number }>();
  constructor(
    private readonly lifetime: number,
    private readonly clock: () => number,
  ) {}
  add(value: T): string {
    for (const [key, { until }] of this.entries)
      if (until <= this.clock() || this.entries.size >= 1000) this.entries.delete(key);
      else break;
    const key = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
    this.entries.set(key, { value, until: this.clock() + this.lifetime });
    return key;
  }
  get(key = ""): T | undefined {
    const entry = this.entries.get(key);
    return entry && entry.until > this.clock() ? entry.value : undefined;
  }
  take(key = ""): T | undefined {
    const value = this.get(key);
    this.entries.delete(key);
    return value;
  }
}
/**
 * A sign-in that has only begun stays with the browser, which can't read it. Kept here, anyone could
 * begin so many that there is no room for others. Its code works once at the issuer.
 */
function sealed<T>(lifetime: number, clock: () => number) {
  const key = crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  return {
    async seal(value: T): Promise<string> {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const text = new TextEncoder().encode(JSON.stringify({ value, until: clock() + lifetime }));
      const hidden = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await key, text);
      return Buffer.concat([iv, new Uint8Array(hidden)]).toString("base64url");
    },
    async open(given = ""): Promise<T | undefined> {
      const bytes = new Uint8Array(Buffer.from(given, "base64url"));
      const plain = await crypto.subtle
        .decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12) }, await key, bytes.slice(12))
        .catch(() => null);
      if (!plain) return;
      const { value, until } = JSON.parse(new TextDecoder().decode(plain));
      return until > clock() ? value : undefined;
    },
  };
}

/** Holds sign-ins and nothing else. A draft comes with each request and goes back with the answer. */
export function createWorkspace(options: Options) {
  const { brand, origin, catalog, script, clock, log, limits, milliseconds, party } = options;
  const app = new Hono<Env>();
  const places = [
    ...placesOf("application", catalog).map((place) => ({ ...place, actions: ["open"] })),
    ...catalog.applications.flatMap(({ clientId: application, resources, actions }) =>
      resources.map(({ kind, key }) => ({ kind, application, key, actions: actions[kind] ?? [] })),
    ),
  ];
  const transactions = sealed<Transaction>(TRANSACTION, clock);
  const sessions = new Store<true>(SESSION, clock);
  const work = jobs({ catalog, limits, ...(milliseconds ? { milliseconds } : {}) });

  protect(app, {
    now: () => new Date(clock()),
    log,
    errorPage: () => signInPage(brand, "That did not work. Try again."),
  });
  serveAssets(app, [brand], "/assets/workspace.js", script);
  const style = Bun.file(new URL("web/workspace.css", import.meta.url));
  app.get("/assets/workspace.css", async (c) =>
    c.body(await style.text(), 200, { "content-type": "text/css" }),
  );
  app.get("/health", (c) => c.text("ok"));

  const keyOf = (c: C) => getCookie(c, COOKIES.session) ?? "";
  app.get("/", (c) => {
    const key = keyOf(c);
    return c.html(sessions.get(key) ? workspacePage(brand, tokenFor(key)) : signInPage(brand));
  });
  app.get("/auth/login", async (c) => {
    const { url, transaction } = await party.begin();
    setCookie(c, COOKIES.transaction, await transactions.seal(transaction), cookieOptions);
    return c.redirect(url);
  });
  app.get("/auth/callback", async (c) => {
    const transaction = await transactions.open(getCookie(c, COOKIES.transaction));
    deleteCookie(c, COOKIES.transaction, cookieOptions);
    // Never starts over by itself, or a refusal would become a loop.
    const failed = (why: string) => c.html(signInPage(brand, why), 400);
    if (!transaction) return failed("This sign-in was started too long ago. Try again.");
    try {
      await party.finish(new URL(c.req.url).search, transaction);
    } catch (error) {
      if (error instanceof SignInFailed)
        return failed(
          error.code === "access_denied"
            ? "You have no access to the policy workspace."
            : "That sign-in could not be accepted. Try again.",
        );
      throw error;
    }
    sessions.take(keyOf(c));
    setCookie(c, COOKIES.session, sessions.add(true), cookieOptions);
    return c.redirect("/");
  });

  const guard = async (c: C, next: () => Promise<void>) => {
    const key = keyOf(c);
    if (!sessions.get(key)) throw new Rejected(401, "signed_out");
    const isOurs =
      c.req.header("origin") === origin && c.req.header("x-csrf-token") === tokenFor(key);
    if (c.req.method !== "GET" && !isOurs) throw new Rejected(403, "forbidden");
    await next();
  };
  app.post("/auth/logout", guard, (c) => {
    sessions.take(keyOf(c));
    deleteCookie(c, COOKIES.session, cookieOptions);
    return c.json({});
  });
  // With a new token, for a page that stayed open while someone signed in again.
  app.get("/api/catalog", guard, (c) => c.json({ ...catalog, places, csrf: tokenFor(keyOf(c)) }));

  const small = bodyLimit({
    maxSize: MOST.request,
    onError: (c) => c.json({ error: "too_large" }, 413),
  });
  const answers = (name: Work) =>
    app.post(`/api/${name}`, guard, small, async (c) => {
      const given = (await body(c, requests[name] as z.ZodType<unknown>)) as Given;
      return c.json(await work(name, keyOf(c), given, c.req.raw.signal));
    });
  for (const name of Object.keys(requests) as Work[]) answers(name);
  return app;
}
