import { join } from "node:path";
import type { Hono, Context as Request } from "hono";
import type { html } from "hono/html";
import { routePath } from "hono/route";
import type { z } from "zod";
import type { Config } from "../config.ts";
import { correlated } from "../correlation.ts";
import { IssuerUnavailable, StaleChallenge } from "../issuer.ts";
import { digestOf, Refused } from "../runtime.ts";
import type { Brand, Image } from "./branding.ts";
import { PUBLIC, Rejected } from "./errors.ts";
import { sourceKey } from "./limits.ts";

/** What the login site and the portal have in common. Each remains an app of its own. */
export interface Env {
  Bindings: { peer: string };
  Variables: { correlationId: string };
}
export type C = Request<Env>;
export type Log = (line: object) => void;

/** Lax, because people arrive from other sites on their way through a sign-in. */
export const cookieOptions = { path: "/", secure: true, httpOnly: true, sameSite: "Lax" } as const;
/** A token tied to an HttpOnly cookie and embedded in same-origin pages. */
export const tokenFor = (secret: string) => digestOf(`csrf:${secret}`).toString("base64url");

export const source = (config: Config, c: C) => {
  const peer = c.env.peer.replace(/^::ffff:/, "");
  // Only the address added by a trusted proxy counts, which is the last one.
  const forwarded = c.req.header("x-forwarded-for")?.split(",").at(-1)?.trim();
  return config.trustedProxies.includes(peer) && forwarded ? sourceKey(forwarded) : sourceKey(peer);
};
export async function body<T>(c: C, schema: z.ZodType<T>): Promise<T> {
  const parsed = schema.safeParse(await c.req.json().catch(() => undefined));
  if (!parsed.success) throw new Rejected(400, "invalid_request");
  return parsed.data;
}

/** Logging, response headers and errors, for every route added afterwards. */
export function protect(
  app: Hono<Env>,
  options: {
    now: () => Date;
    log: Log;
    errorPage: (correlationId: string, code: string) => ReturnType<typeof html>;
    /** Somewhere better to go than an error page. */
    instead?: (c: C, code: string) => Response | undefined;
  },
): void {
  const { now, log } = options;
  app.use(async (c, next) => {
    const started = performance.now();
    const correlationId = crypto.randomUUID();
    c.set("correlationId", correlationId);
    await correlated(correlationId, next);
    // The matched route, never the URL, so nothing a caller typed reaches the log.
    log({
      at: now().toISOString(),
      method: c.req.method,
      // The last match is the handler. Without an index it would be this middleware.
      route: routePath(c, -1),
      status: c.res.status,
      ms: Math.round(performance.now() - started),
      correlationId: c.get("correlationId"),
    });
  });
  app.use(async (c, next) => {
    await next();
    const headers = c.res.headers;
    headers.set("cache-control", "no-store");
    headers.set("referrer-policy", "no-referrer");
    headers.set("x-content-type-options", "nosniff");
    headers.set("cross-origin-opener-policy", "same-origin");
    headers.set("cross-origin-resource-policy", "same-origin");
    headers.set("strict-transport-security", "max-age=31536000");
    headers.set(
      "permissions-policy",
      "publickey-credentials-get=(self), publickey-credentials-create=(self)",
    );
    headers.set(
      "content-security-policy",
      "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    );
  });
  app.onError((error, c) => {
    const correlationId = c.get("correlationId");
    // Someone following a link gets a page. Nothing from the request is repeated in it.
    const fail = (status: 400 | 401 | 403 | 404 | 409 | 429 | 500 | 503, code: string) =>
      c.req.method === "GET"
        ? (options.instead?.(c, code) ?? c.html(options.errorPage(correlationId, code), status))
        : c.json({ error: code, correlationId }, status);
    if (error instanceof Rejected) return fail(error.status, error.code);
    if (error instanceof Refused) {
      log({ correlationId, refused: error.code });
      return fail(...PUBLIC[error.code]);
    }
    if (error instanceof StaleChallenge) return fail(400, "request_expired");
    // Messages from libraries can quote input, so only the type is logged.
    log({ correlationId, failure: error.name });
    return fail(error instanceof IssuerUnavailable ? 503 : 500, "unavailable");
  });
  app.notFound((c) => c.json({ error: "not_found", correlationId: c.get("correlationId") }, 404));
}

export const sendImage = (c: C, image: Image | undefined) =>
  image ? c.body(image.body, 200, { "content-type": image.type }) : c.notFound();

/** The only files a browser gets. Nothing here depends on who asks. */
export function serveAssets(app: Hono<Env>, brands: Brand[], scriptPath: string, script: string) {
  app.get(scriptPath, (c) => c.body(script, 200, { "content-type": "text/javascript" }));
  for (const name of ["base.css", "app.css", "portal.css"]) {
    const stylesheet = Bun.file(join(import.meta.dir, name));
    app.get(`/assets/${name}`, async (c) =>
      c.body(await stylesheet.text(), 200, { "content-type": "text/css" }),
    );
  }
  for (const { at, css, logo, logoDark, icon, background } of brands) {
    app.get(`${at}/brand.css`, (c) => c.body(css, 200, { "content-type": "text/css" }));
    const images = { logo, "logo-dark": logoDark, icon, background };
    for (const [name, image] of Object.entries(images))
      if (image) app.get(`${at}/${name}`, (c) => sendImage(c, image));
  }
  for (const subset of ["latin", "latin-ext"]) {
    const file = `@fontsource-variable/instrument-sans/files/instrument-sans-${subset}-wght-normal.woff2`;
    const font = Bun.file(new URL(import.meta.resolve(file)));
    app.get(`/assets/${subset}.woff2`, async (c) =>
      c.body(await font.arrayBuffer(), 200, { "content-type": "font/woff2" }),
    );
  }
}
