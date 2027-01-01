import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { z } from "zod";
import {
  ADMIN_CLIENT,
  adoptPortalSession,
  endApplicationSession,
  recordApplicationActivity,
} from "../access.ts";
import { applyChange, onRecord, prepareChange, showChange } from "../changes.ts";
import { type Config, resolveSite } from "../config.ts";
import {
  AUDIT_VIEWS,
  type Catalog,
  countRefused,
  findChoices,
  isRegistered,
  listApplications,
  listChoices,
  listDifferences,
  listGroups,
  listPeople,
  PERSON_STATES,
  showApplication,
  showAudit,
  showDifferences,
  showGroup,
  showNeeded,
  showOverview,
  showOwner,
  showPerson,
} from "../directory.ts";
import {
  type NoPolicies,
  type PolicyReport,
  showPolicies,
  showPolicyHistory,
} from "../policies.ts";
import { after, type Context, MINUTE, Refused } from "../runtime.ts";
import type { Brands, Image } from "../web/branding.ts";
import { Rejected } from "../web/errors.ts";
import { AttemptLimit } from "../web/limits.ts";
import {
  body,
  type C,
  cookieOptions,
  type Env,
  type Log,
  protect,
  sendImage,
  serveAssets,
  source,
  tokenFor,
} from "../web/shared.ts";
import {
  accessPage,
  activityPage,
  applicationPage,
  applicationsPage,
  configurationPage,
  requirementsPage,
} from "./applications.ts";
import { answersOf, connectPage, fileFor, filePage, problemsWith } from "./connect.ts";
import { limiting } from "./needs.ts";
import { overviewPage } from "./overview.ts";
import {
  auditPage,
  changePage,
  closedPage,
  groupPage,
  groupsPage,
  invitePage,
  messagePage,
  optionText,
  peoplePage,
  personPage,
} from "./pages.ts";
import { attachment, policiesPage, sourceOf, sourcePage, targetOf } from "./policies.ts";
import { type PortalSignIn, SignInFailed, type Transaction, transactionSchema } from "./signin.ts";
import { systemPage } from "./system.ts";
import { eventsNamed } from "./words.ts";

export interface PortalOptions {
  config: Config;
  context: Context;
  signIn: PortalSignIn;
  brand: Brands;
  /** The policies this service expects, for whoever may read them. */
  policies: () => PolicyReport | NoPolicies;
  /** What the files say about the applications. Null if they could not be read. */
  catalog?: Catalog | null;
  /** Of applications, by client ID. */
  icons?: ReadonlyMap<string, Image>;
  /** The bundled browser script. */
  script: string;
  log?: Log;
}
const COOKIES = {
  steps: "__Host-sso-steps",
  session: "__Host-sso-portal",
  transaction: "__Host-sso-portal-login",
} as const;
const bodies = {
  empty: z.strictObject({}),
  steps: z.strictObject({ hidden: z.boolean() }),
  // Each kind of change checks its own values.
  change: z.strictObject({
    type: z.string().max(64),
    request: z.record(
      z.string().max(64),
      z.union([
        z.string().max(1000).nullable(),
        z.array(z.record(z.string().max(64), z.string().max(200))).max(100),
      ]),
    ),
  }),
};

/** A day in UTC from the address. Nothing means any day, and nonsense is not taken for that. */
function dayOf(typed: string | undefined): Date | undefined {
  if (!typed) return undefined;
  const day = new Date(`${typed}T00:00:00Z`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(typed) || Number.isNaN(day.getTime()))
    throw new Refused("invalid_input");
  return day;
}

/** The number of a page of a list. Nonsense means the first one. */
const pageOf = (c: C) => {
  const typed = c.req.query("page") ?? "";
  return /^[1-9]\d{0,5}$/.test(typed) ? Number(typed) : 1;
};
const searchOf = (c: C) => (c.req.query("q") ?? "").slice(0, 200);

/**
 * The administration portal, on a host of its own. It never sees the login session: it can neither
 * extend it nor confirm anything in it. Every page and change asks the domain, which checks the
 * portal session and ownership again each time.
 */
export function createPortal({
  config,
  context,
  signIn,
  brand: { administration: brand, organization },
  policies,
  catalog = null,
  icons = new Map(),
  script,
  log = () => {},
}: PortalOptions) {
  const app = new Hono<Env>();
  const now = () => context.runtime.now();
  const attempts = new AttemptLimit(120);
  const reference = (c: C) => getCookie(c, COOKIES.session) ?? "";
  const readPolicies = (c: C) =>
    showPolicies(context, { clientId: ADMIN_CLIENT, reference: reference(c) }, policies);
  const shell = async (c: C) => {
    const person = await showOwner(context, reference(c));
    return {
      policies: await readPolicies(c),
      brand,
      organization,
      csrf: tokenFor(reference(c)),
      person,
      login: config.loginOrigin,
      portal: config.adminOrigin,
      profile: true,
      icons,
    };
  };

  protect(app, {
    now,
    log,
    errorPage: (correlationId, code) => messagePage(brand, code, correlationId),
    // A successful sign-in has already proved that the portal opens, so this cannot go in circles.
    instead: (c, code) => (code === "session_ended" ? c.redirect("/auth/login") : undefined),
  });
  app.use(async (c, next) => {
    const host = c.req.header("host") ?? null;
    const forwardedHost = c.req.header("x-forwarded-host") ?? null;
    const site = resolveSite(config, { peerAddress: c.env.peer, host, forwardedHost });
    if (site !== "admin") return c.json({ error: "unknown_host" }, 421);
    return next();
  });
  serveAssets(app, [brand], "/assets/portal.js", script);

  app.get("/auth/login", async (c) => {
    const { url, transaction } = await signIn.begin();
    const kept = Buffer.from(JSON.stringify(transaction)).toString("base64url");
    setCookie(c, COOKIES.transaction, kept, { ...cookieOptions, maxAge: 660 });
    return c.redirect(url);
  });
  app.get("/auth/callback", async (c) => {
    const kept = getCookie(c, COOKIES.transaction) ?? "";
    deleteCookie(c, COOKIES.transaction, cookieOptions);
    // Never starts over by itself, or a refusal would become a loop.
    const failed = (code: string) => {
      log({ correlationId: c.get("correlationId"), signIn: code });
      return c.html(messagePage(brand, code, c.get("correlationId")), 403);
    };
    let transaction: Transaction;
    try {
      transaction = transactionSchema.parse(
        JSON.parse(Buffer.from(kept, "base64url").toString("utf8")),
      );
    } catch {
      return failed("no_transaction");
    }
    try {
      const signedIn = await signIn.finish(new URL(c.req.url).search, transaction);
      const session = await adoptPortalSession(context, signedIn.reference, signedIn.subject);
      // Unreachable from now on.
      await end(reference(c));
      setCookie(c, COOKIES.session, session, cookieOptions);
      return c.redirect("/");
    } catch (error) {
      if (error instanceof SignInFailed) return failed(error.code);
      if (error instanceof Refused) return failed("access_denied");
      throw error;
    }
  });
  const end = async (secret: string) => {
    if (!secret) return;
    try {
      await endApplicationSession(context, ADMIN_CLIENT, secret);
    } catch (error) {
      // Already over.
      if (!(error instanceof Refused)) throw error;
    }
  };
  app.get("/signed-out", (c) => c.html(closedPage(brand, config.loginOrigin)));

  app.on(
    "POST",
    "*",
    bodyLimit({ maxSize: 16 * 1024, onError: (c) => c.json({ error: "too_large" }, 413) }),
    async (c, next) => {
      const secret = reference(c);
      if (c.req.header("origin") !== config.adminOrigin) throw new Rejected(403, "forbidden");
      if (!secret) throw new Refused("invalid_session");
      if (c.req.header("x-csrf-token") !== tokenFor(secret)) throw new Rejected(403, "forbidden");
      if (c.req.header("content-type") !== "application/json")
        throw new Rejected(400, "invalid_request");
      if (!attempts.allow(source(config, c), now())) throw new Rejected(429, "too_many_attempts");
      return next();
    },
  );
  app.post("/auth/logout", async (c) => {
    await body(c, bodies.empty);
    await end(reference(c));
    deleteCookie(c, COOKIES.session, cookieOptions);
    return c.json({ next: "/signed-out" });
  });

  // Everything below needs a live portal session of an active owner. The domain checks it as well.
  app.use(async (c, next) => {
    // Something a person did here moves the portal's own idle limit. Other sites, prefetches and
    // reloads by a script do not, and the login session never moves.
    const pressed =
      c.req.header("sec-fetch-user") === "?1" && c.req.header("sec-fetch-site") === "same-origin";
    const record = () => recordApplicationActivity(context, ADMIN_CLIENT, reference(c));
    const [, prepares, change] =
      /^\/api\/v1\/changes(?:()|\/([^/]+)\/apply)$/.exec(c.req.path) ?? [];
    // This is the first to refuse someone whose session is over, so it keeps the record of that.
    const event =
      prepares !== undefined
        ? ({ type: "change.prepared" } as const)
        : ({ type: "change.applied", change } as const);
    if (c.req.method === "POST" && (prepares ?? change) !== undefined)
      await onRecord(context, reference(c), event, record);
    else if (pressed || c.req.method === "POST") await record();
    return next();
  });
  app.get("/", (c) => c.redirect("/overview"));
  app.get("/overview", async (c) => {
    const signed = await shell(c);
    const facts = await showOverview(context, reference(c));
    const removed = config.clients
      .filter(({ state }) => state === "removed")
      .map(({ clientId }) => clientId);
    const differences = catalog && (await listDifferences(context, reference(c), catalog, removed));
    const named = config.clients.map(({ clientId }) => clientId);
    const hidden = getCookie(c, COOKIES.steps) === "hidden";
    return c.html(overviewPage(signed, { facts, differences, named, hidden }));
  });
  // Only how this browser shows the page. It says nothing about the person.
  app.post("/api/v1/steps", async (c) => {
    const { hidden } = await body(c, bodies.steps);
    if (hidden)
      setCookie(c, COOKIES.steps, "hidden", { ...cookieOptions, maxAge: 365 * 24 * 60 * 60 });
    else deleteCookie(c, COOKIES.steps, cookieOptions);
    return c.json({});
  });
  app.get("/people", async (c) => {
    const search = searchOf(c);
    const state = PERSON_STATES.find((known) => known === c.req.query("state"));
    const page = pageOf(c);
    const found = await listPeople(context, reference(c), { search, state, page });
    // Past the end, for example after many were removed.
    if (found.total === 0 && page > 1) return c.redirect("/people");
    return c.html(peoplePage(await shell(c), found, { search, state, page }));
  });
  app.get("/invite", async (c) =>
    c.html(invitePage(await shell(c), await listChoices(context, reference(c)))),
  );
  app.get("/people/:id", async (c) =>
    c.html(
      personPage(
        await shell(c),
        await showPerson(context, reference(c), c.req.param("id")),
        await listChoices(context, reference(c)),
      ),
    ),
  );
  app.get("/groups", async (c) => {
    const search = searchOf(c);
    const page = pageOf(c);
    const groups = await listGroups(context, reference(c), { search, page });
    if (groups.total === 0 && page > 1) return c.redirect("/groups");
    return c.html(
      groupsPage(await shell(c), groups, await listChoices(context, reference(c)), search, page),
    );
  });
  app.get("/groups/:id", async (c) =>
    c.html(groupPage(await shell(c), await showGroup(context, reference(c), c.req.param("id")))),
  );
  app.get("/icons/:client", async (c) => {
    await showOwner(context, reference(c));
    return sendImage(c, icons.get(c.req.param("client")));
  });
  app.get("/applications", async (c) =>
    c.html(applicationsPage(await shell(c), await listApplications(context, reference(c)))),
  );
  app.get("/applications/:id/:view?", async (c) => {
    const { id, view } = c.req.param();
    const shown = await showApplication(context, reference(c), id);
    const signed = await shell(c);
    if (view === undefined)
      return c.html(applicationPage(signed, shown, await countRefused(context, reference(c), id)));
    if (view === "access") return c.html(accessPage(signed, shown));
    if (view === "requirements") return c.html(requirementsPage(signed, shown));
    if (view === "configuration") {
      const client = config.clients.find(({ clientId }) => clientId === id);
      const differences = catalog && (await showDifferences(context, reference(c), catalog, id));
      return c.html(configurationPage(signed, shown, { client, differences }));
    }
    if (view !== "activity") throw new Refused("not_found");
    const before = c.req.query("before");
    const query = {
      application: id,
      view: AUDIT_VIEWS.find((known) => known === c.req.query("view")) ?? "decisions",
      ...(before ? { before } : {}),
    };
    return c.html(
      activityPage(signed, shown, await showAudit(context, reference(c), query), query.view),
    );
  });
  // Writes a file for the operator and keeps nothing. Nothing here can change the deployment.
  app.get("/connect", async (c) => c.html(connectPage(await shell(c), answersFrom(c), {})));
  const wizard = async (c: C, download: boolean) => {
    const signed = await shell(c);
    const answers = answersFrom(c);
    if (answers.clientId === "") return c.redirect("/connect");
    const taken = await isRegistered(context, reference(c), answers.clientId);
    const problems = problemsWith(config, answers, taken);
    if (Object.keys(problems).length > 0)
      return c.html(connectPage(signed, answers, problems), 400);
    if (!download) return c.html(filePage(signed, answers, config.issuer));
    return c.body(fileFor(answers), 200, {
      "content-type": "application/yaml; charset=utf-8",
      "content-disposition": attachment(`${answers.clientId}.yaml`),
    });
  };
  app.get("/connect/file", (c) => wizard(c, false));
  app.get("/connect/download", (c) => wizard(c, true));
  /** Nobody else may fill it in. A link could otherwise hand an owner a file with its own addresses. */
  const answersFrom = (c: C) => {
    const own = c.req.header("sec-fetch-site") === "same-origin";
    return answersOf((name) => (own ? c.req.query(name) : undefined));
  };
  app.get("/system", async (c) => {
    const signed = await shell(c);
    const installation = {
      login: config.loginOrigin,
      issuer: config.issuer,
      passwords: config.passwords !== undefined,
      sessions: config.sessions,
      ownerPasskeys: await showNeeded(context, reference(c)),
    };
    return c.html(systemPage(signed, installation, signed.policies));
  });
  // For forms whose list was too long to offer whole.
  app.get("/api/v1/choices/:kind", async (c) => {
    const search = searchOf(c);
    const found = await findChoices(context, reference(c), c.req.param("kind"), search);
    const isLimited = limiting({ policies: await readPolicies(c) });
    return c.json(
      found.map(({ rights = [], ...choice }) => ({
        id: choice.id,
        text: optionText(choice, isLimited(rights)),
      })),
    );
  });
  app.get("/audit", async (c) => {
    const view = AUDIT_VIEWS.find((known) => known === c.req.query("view")) ?? "changes";
    const person = c.req.query("person");
    const before = c.req.query("before");
    const from = dayOf(c.req.query("from"));
    const last = dayOf(c.req.query("until"));
    const search = searchOf(c);
    const types = search ? eventsNamed(search) : [];
    const query = {
      view,
      search,
      types,
      ...(person ? { person } : {}),
      ...(before ? { before } : {}),
      ...(from ? { from } : {}),
      // The page names the last day that counts, whole.
      ...(last ? { until: after(last, 24 * 60 * MINUTE) } : {}),
    };
    return c.html(auditPage(await shell(c), await showAudit(context, reference(c), query), query));
  });
  app.get("/policies", async (c) => {
    const { target, unusable } = targetOf((name) => c.req.query(name));
    const signed = await shell(c);
    const reader = { clientId: ADMIN_CLIENT, reference: reference(c) };
    const history = await showPolicyHistory(context, reader);
    return c.html(policiesPage(signed, target, searchOf(c), unusable, history));
  });
  app.get("/policies/source", async (c) => c.html(sourcePage(await shell(c), c.req.query("file"))));
  app.get("/policies/source/download", async (c) => {
    const { name, text } = sourceOf(await readPolicies(c), c.req.query("file"));
    return c.body(text, 200, {
      "content-type": "text/plain; charset=utf-8",
      "content-disposition": attachment(name),
    });
  });
  // Shows a change and never makes it. The page asks for that with a request of its own.
  app.get("/changes/:id", async (c) =>
    c.html(
      changePage(
        await shell(c),
        await showChange(context, reference(c), c.req.param("id")),
        confirmAt(c.req.param("id")),
      ),
    ),
  );
  const confirmAt = (id: string) => `${config.loginOrigin}/confirm?id=${encodeURIComponent(id)}`;

  app.post("/api/v1/changes", async (c) => {
    const { type, request } = await body(c, bodies.change);
    const { id } = await prepareChange(context, reference(c), type, request);
    return c.json({ id, next: confirmAt(id) }, 201);
  });
  app.post("/api/v1/changes/:id/apply", async (c) => {
    await body(c, bodies.empty);
    const { targetId, invitation } = await applyChange(context, reference(c), c.req.param("id"));
    return c.json({
      targetId,
      ...(invitation
        ? { invitation: { code: invitation.secret, expiresAt: invitation.expiresAt.toISOString() } }
        : {}),
    });
  });
  return app;
}
