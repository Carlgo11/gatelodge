import { Hono } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { z } from "zod";
import { type relyingParty, SignInFailed, type Transaction } from "../../demo/src/relying-party.ts";
import type { Catalog } from "../../iam/src/policy-catalog.ts";
import type { Brand } from "../../iam/src/web/branding.ts";
import { Rejected } from "../../iam/src/web/errors.ts";
import {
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
import type { Work } from "./work.ts";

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
/** Of one person. A further one ends the oldest. */
const SESSIONS_EACH = 5;
const TRANSACTION = 10 * 60_000;
/** For a request to arrive, and for its answer to leave. */
const TRANSFER = 30_000;

/** Entries by a random key, each for the same time. The oldest make room for new ones. */
class Store<T> {
  private readonly entries = new Map<string, { value: T; until: number }>();
  constructor(
    private readonly lifetime: number,
    private readonly clock: () => number,
    /** How many can have the same value. */
    private readonly each: number,
  ) {}
  add(value: T): string {
    const same = [...this.entries].filter(([, entry]) => entry.value === value);
    for (const [key] of same.slice(0, Math.max(0, same.length - this.each + 1)))
      this.entries.delete(key);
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
/** Null if it is too large. Slow senders are cut off, because what has come already takes memory. */
async function textOf(request: Request): Promise<string | null> {
  const reader = request.body?.getReader();
  if (!reader) return "";
  const parts: Uint8Array[] = [];
  let size = 0;
  let isLate = false;
  const timer = setTimeout(() => {
    isLate = true;
    reader.cancel().catch(() => {});
  }, TRANSFER);
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (isLate) throw new Rejected(400, "invalid_request");
      if (done) return Buffer.concat(parts).toString();
      size += value.length;
      if (size > MOST.request) {
        reader.cancel().catch(() => {});
        return null;
      }
      parts.push(value);
    }
  } finally {
    clearTimeout(timer);
  }
}
function parsed(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}
/** In parts, as fast as they are taken. Says when nothing of it is held any more. */
function sending(text: string, done: () => void): ReadableStream<Uint8Array> {
  const bytes = new TextEncoder().encode(text);
  let at = 0;
  let timer: ReturnType<typeof setTimeout>;
  const end = () => {
    clearTimeout(timer);
    done();
  };
  return new ReadableStream({
    start(controller) {
      timer = setTimeout(() => {
        controller.error(new Error("Nobody takes the answer"));
        done();
      }, TRANSFER);
    },
    pull(controller) {
      if (at >= bytes.length) {
        controller.close();
        return end();
      }
      controller.enqueue(bytes.subarray(at, at + 65_536));
      at += 65_536;
    },
    cancel: end,
  });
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
  const sessions = new Store<string>(SESSION, clock, SESSIONS_EACH);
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
    let subject: string;
    if (!transaction) return failed("This sign-in was started too long ago. Try again.");
    try {
      ({ subject } = await party.finish(new URL(c.req.url).search, transaction));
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
    setCookie(c, COOKIES.session, sessions.add(subject), cookieOptions);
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

  const answers = (name: Work) =>
    app.post(`/api/${name}`, guard, async (c) => {
      const done = work.hold(name, sessions.get(keyOf(c)) ?? "");
      try {
        const text = await textOf(c.req.raw);
        if (text === null) {
          done();
          return c.json({ error: "too_large" }, 413);
        }
        const schema: z.ZodType<unknown> = requests[name];
        const given = schema.safeParse(parsed(text));
        if (!given.success) throw new Rejected(400, "invalid_request");
        const answer = await work.perform(name, given.data, c.req.raw.signal);
        return c.body(sending(answer, done), 200, { "content-type": "application/json" });
      } catch (error) {
        done();
        throw error;
      }
    });
  for (const name of Object.keys(requests) as Work[]) answers(name);
  return app;
}
