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
import { checkDraft, compareDrafts, withCases } from "./check.ts";
import { changeDraft, type File, NotChanged, readPage } from "./draft.ts";
import { caseFile, OWN, readCases } from "./files.ts";
import { signInPage, workspacePage } from "./page.ts";
import { MOST, requests } from "./requests.ts";
import { type Limits, NoAnswer, pack, simulate } from "./simulate.ts";
import { rangeOfRule } from "./text.ts";

interface Options {
  brand: Brand;
  catalog: Catalog;
  /** What the browser runs. */
  script: string;
  clock: () => number;
  log: Log;
  limits: Limits;
  party: ReturnType<typeof relyingParty>;
}
const COOKIES = {
  session: "__Host-workspace-session",
  transaction: "__Host-workspace-sign-in",
} as const;
/** Nobody can ask later whether the grant still holds, so using a session does not extend it. */
const SESSION = 60 * 60_000;
const TRANSACTION = 10 * 60_000;
const AT_ONCE = 2;
const WAITING = 6;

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
/** Lets a few run at once and a few more wait. */
function gate() {
  let running = 0;
  const waiting: (() => void)[] = [];
  return async <T>(work: () => Promise<T>): Promise<T> => {
    if (running >= AT_ONCE) {
      if (waiting.length >= WAITING) throw new Rejected(503, "busy");
      await new Promise<void>((go) => waiting.push(go));
    } else running++;
    try {
      return await work();
    } finally {
      const next = waiting.shift();
      if (next) next();
      else running--;
    }
  };
}

/** Holds sign-ins and nothing else. A draft comes with each request and goes back with the answer. */
export function createWorkspace(options: Options) {
  const { brand, catalog, script, clock, log, limits, party } = options;
  const app = new Hono<Env>();
  const places = [
    ...placesOf("application", catalog).map((place) => ({ ...place, actions: ["open"] })),
    ...catalog.applications.flatMap(({ clientId: application, resources, actions }) =>
      resources.map(({ kind, key }) => ({ kind, application, key, actions: actions[kind] ?? [] })),
    ),
  ];
  const transactions = new Store<Transaction>(TRANSACTION, clock);
  const sessions = new Store<true>(SESSION, clock);
  const limited = gate();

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
    setCookie(c, COOKIES.transaction, transactions.add(transaction), cookieOptions);
    return c.redirect(url);
  });
  app.get("/auth/callback", async (c) => {
    const transaction = transactions.take(getCookie(c, COOKIES.transaction));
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
    if (c.req.method !== "GET" && c.req.header("x-csrf-token") !== tokenFor(key))
      throw new Rejected(403, "forbidden");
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
  const answers = <T>(name: string, schema: z.ZodType<T>, work: (given: T) => unknown) =>
    app.post(`/api/${name}`, guard, small, async (c) => {
      const given = await body(c, schema);
      try {
        return c.json((await work(given)) as object);
      } catch (error) {
        // Both say why in words that were written for people.
        if (error instanceof NotChanged || error instanceof NoAnswer)
          return c.json({ refused: error.message });
        throw error;
      }
    });
  const withPage = (files: readonly File[]) => {
    const { blocks, unread } = readPage(files, catalog);
    const ranges = blocks.map(({ file, index }) => {
      try {
        return rangeOfRule(files.find(({ name }) => name === file)?.text ?? "", index);
      } catch {
        return null;
      }
    });
    return { files, page: { blocks, unread, ranges } };
  };

  answers("read", requests.read, ({ files }) => withPage(files));
  answers("change", requests.change, ({ files, change }) =>
    withPage(changeDraft(files, change, catalog)),
  );
  answers("check", requests.check, ({ files }) =>
    limited(() => checkDraft(files, catalog, limits)),
  );
  answers("try", requests.try, async ({ files, question }) => {
    const [answer] = await limited(() => simulate(files, [question as never], catalog, limits));
    if (!answer) throw new NoAnswer("Cerbos gave no answer");
    return answer;
  });
  answers("compare", requests.compare, ({ before, after }) =>
    limited(() => compareDrafts(before, after, catalog, limits)),
  );
  answers("pack", requests.pack, async ({ files, name }) => {
    const { problems } = await limited(() => checkDraft(files, catalog, limits));
    if (problems.length > 0) return { problems };
    try {
      return pack(withCases(files, catalog), catalog, name);
    } catch (error) {
      return { problems: [(error as Error).message] };
    }
  });
  answers("cases", requests.cases, ({ files, own }) => {
    const isOwn = ({ name }: File) => name === OWN;
    const tests = files.filter(({ name }) => name.endsWith("_test.yaml"));
    const written = readCases(files.find(isOwn)?.text ?? "");
    if (!own)
      return {
        own: written ?? [],
        other: tests.filter((file) => !isOwn(file) || !written).map(({ name }) => name),
      };
    if (!written) throw new NotChanged(`${OWN} is written in another form. Rename it first`);
    let file: File;
    try {
      file = caseFile(OWN, own as never, "draft_1");
    } catch (error) {
      throw new NotChanged((error as Error).message);
    }
    const rest = files.filter((one) => !isOwn(one));
    return withPage(own.length === 0 ? rest : [...rest, file]);
  });
  return app;
}
