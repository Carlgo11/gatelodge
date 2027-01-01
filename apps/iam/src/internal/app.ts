import { Hono, type Context as Request } from "hono";
import { bodyLimit } from "hono/body-limit";
import { routePath } from "hono/route";
import { z } from "zod";
import {
  type ApplicationSession,
  applyOperation,
  check,
  type Decision,
  describeApplicationSession,
  endApplicationSession,
  type Policy,
  recordApplicationActivity,
} from "../access.ts";
import type { Config } from "../config.ts";
import { correlated } from "../correlation.ts";
import { isReadable } from "../plain.ts";
import { type Context, Refused } from "../runtime.ts";
import { Slots } from "../slots.ts";
import { PUBLIC, Rejected } from "../web/errors.ts";
import { AttemptLimit } from "../web/limits.ts";

interface InternalOptions {
  config: Config;
  context: Context;
  policy: Policy;
  log?: (line: object) => void;
}
interface Env {
  Variables: { correlationId: string; clientId: string };
}

/** Questions one application may have open at once, waiting ones included. */
const MAX_OPEN = 50;
/** Questions of one application that are worked on at once. Leaves connections for the others. */
const MAX_RUNNING = 4;

const session = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
const target = {
  session,
  action: z.string().regex(/^[a-z][a-z0-9_]{0,62}$/),
  resourceId: z.uuid(),
  change: z
    .record(
      z.string().regex(/^[a-z][A-Za-z0-9]{0,62}$/),
      z
        .string()
        .max(500)
        // Stored and later shown to a person, so it must read as what it is.
        .refine(isReadable),
    )
    .refine((change) => Object.keys(change).length <= 20)
    .optional(),
};
const bodies = {
  session: z.strictObject({ session }),
  check: z.strictObject(target),
  operation: z.strictObject({ ...target, operation: z.uuid() }),
};

/**
 * For registered applications only. The proxy in front authenticates the caller's certificate and
 * writes its name into x-sso-service. This app must never share a port with anything a browser reaches.
 */
export function createInternalApp({ config, context, policy, log = () => {} }: InternalOptions) {
  const app = new Hono<Env>();
  const targetOf = ({ action, resourceId, change }: z.infer<typeof bodies.check>) => ({
    action,
    resourceId,
    change,
  });
  const read = async <T>(c: Request<Env>, schema: z.ZodType<T>): Promise<T> => {
    const parsed = schema.safeParse(await c.req.json().catch(() => undefined));
    if (!parsed.success) throw new Rejected(400, "invalid_request");
    return parsed.data;
  };
  const answer = (decision: Decision) =>
    decision.outcome === "step_up"
      ? {
          decision: decision.outcome,
          id: decision.id,
          operation: decision.operation,
          expiresAt: decision.expiresAt.toISOString(),
        }
      : { decision: decision.outcome, id: decision.id };

  app.use(async (c, next) => {
    const started = performance.now();
    const correlationId = crypto.randomUUID();
    c.set("correlationId", correlationId);
    await correlated(correlationId, next);
    c.res.headers.set("cache-control", "no-store");
    log({
      at: context.runtime.now().toISOString(),
      client: c.get("clientId"),
      method: c.req.method,
      // The last match is the handler. Without an index it would be this middleware.
      route: routePath(c, -1),
      status: c.res.status,
      ms: Math.round(performance.now() - started),
      correlationId,
    });
  });
  app.onError((error, c) => {
    const correlationId = c.get("correlationId");
    if (error instanceof Rejected)
      return c.json({ error: error.code, correlationId }, error.status);
    if (error instanceof Refused) {
      log({ correlationId, refused: error.code });
      const [status, code] = PUBLIC[error.code];
      return c.json({ error: code, correlationId }, status);
    }
    log({ correlationId, failure: error.name });
    return c.json({ error: "unavailable", correlationId }, 503);
  });
  app.notFound((c) => c.json({ error: "not_found" }, 404));

  app.use(async (c, next) => {
    const service = c.req.header("x-sso-service");
    const client = config.clients.find((known) => known.serviceIdentity === service);
    if (!client) throw new Rejected(403, "forbidden");
    c.set("clientId", client.clientId);
    if (c.req.method === "POST" && c.req.header("content-type") !== "application/json")
      throw new Rejected(400, "invalid_request");
    return next();
  });
  const allowance = new AttemptLimit(config.checksPerMinute);
  const slots = new Map(config.clients.map((c) => [c.clientId, new Slots(MAX_RUNNING)]));
  app.use(async (c, next) => {
    const client = c.get("clientId");
    const mine = slots.get(client);
    if (!mine || mine.open >= MAX_OPEN || !allowance.allow(client, context.runtime.now()))
      throw new Rejected(429, "too_many_requests");
    await mine.run(next);
  });
  app.use(bodyLimit({ maxSize: 16 * 1024, onError: (c) => c.json({ error: "too_large" }, 413) }));

  const describe = ({ authentication, idleExpiresAt, expiresAt }: ApplicationSession) => ({
    authentication: {
      time: authentication.time.toISOString(),
      acr: authentication.acr,
      amr: authentication.amr,
    },
    idleExpiresAt: idleExpiresAt.toISOString(),
    expiresAt: expiresAt.toISOString(),
  });
  app.post("/internal/v1/session", async (c) => {
    const { session } = await read(c, bodies.session);
    return c.json(describe(await describeApplicationSession(context, c.get("clientId"), session)));
  });
  app.post("/internal/v1/session/activity", async (c) => {
    const { session } = await read(c, bodies.session);
    return c.json(describe(await recordApplicationActivity(context, c.get("clientId"), session)));
  });
  app.post("/internal/v1/session/end", async (c) => {
    const { session } = await read(c, bodies.session);
    await endApplicationSession(context, c.get("clientId"), session);
    return c.json({});
  });
  app.post("/internal/v1/check", async (c) => {
    const body = await read(c, bodies.check);
    const decision = await check(context, policy, c.get("clientId"), body.session, targetOf(body));
    return c.json(answer(decision), decision.outcome === "unavailable" ? 503 : 200);
  });
  app.post("/internal/v1/operations", async (c) => {
    const body = await read(c, bodies.operation);
    const decision = await applyOperation(
      context,
      policy,
      c.get("clientId"),
      body.session,
      body.operation,
      targetOf(body),
    );
    const status = { allow: 200, deny: 403, step_up: 403, unavailable: 503 } as const;
    return c.json(answer(decision), status[decision.outcome]);
  });
  return app;
}
