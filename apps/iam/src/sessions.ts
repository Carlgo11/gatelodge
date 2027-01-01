import { audit, auditRefusal } from "./audit.ts";
import { METHODS, type MethodId, methodOf } from "./authentication.ts";
import { requireActiveOwner, revokeCredentials } from "./enrollment.ts";
import { enqueue } from "./outbox.ts";
import {
  after,
  type Context,
  digestOf,
  isUuid,
  lockAdministration,
  lockPrincipal,
  MINUTE,
  newSecret,
  Refused,
  type Tx,
} from "./runtime.ts";

/** Limits of the SSO session. Applications have their own. */
export interface SsoLimits {
  absoluteMinutes: number;
  idleMinutes: number;
}

export interface SessionView {
  id: string;
  kind: "enrollment" | "login";
  principalId: string;
  email: string;
  displayName: string;
  credentialId: string | null;
  authenticatedAt: Date | null;
  /** How the newest sign-in was made. Null while setting up an account. */
  method: MethodId | null;
  expiresAt: Date;
}

/**
 * Checks every live fact on each call. Looking never extends anything. A sign-in counts only while
 * this build knows what it proved.
 */
export async function resolveSession(
  { sql, runtime }: Context,
  secret: string,
): Promise<SessionView | null> {
  const now = runtime.now();
  const [row] = await sql<
    (Omit<SessionView, "method"> & { event: Parameters<typeof methodOf>[0] | null })[]
  >`
    SELECT s.id, s.kind, s.principal_id AS "principalId", s.credential_id AS "credentialId",
      s.absolute_expires_at AS "expiresAt", p.email, p.display_name AS "displayName",
      e.occurred_at AS "authenticatedAt", to_jsonb(e) AS event
    FROM iam.sessions s JOIN iam.principals p ON p.id = s.principal_id
    LEFT JOIN iam.authentication_events e ON e.id = s.authentication_event_id
    WHERE s.digest = ${digestOf(secret)} AND s.revoked_at IS NULL
      AND s.idle_expires_at > ${now} AND s.absolute_expires_at > ${now}
      AND p.session_epoch = s.epoch
      AND CASE s.kind WHEN 'login' THEN p.state = 'active' ELSE p.state IN ('pending', 'recovering') END
      AND (p.expires_at IS NULL OR p.expires_at > ${now})
      AND (p.sponsor_id IS NULL OR EXISTS (SELECT 1 FROM iam.principals o
        WHERE o.id = p.sponsor_id AND o.state = 'active' AND (o.expires_at IS NULL OR o.expires_at > ${now})))
      AND (s.credential_id IS NULL OR EXISTS (SELECT 1 FROM iam.credentials c
        WHERE c.id = s.credential_id AND c.revoked_at IS NULL))`;
  if (!row) return null;
  const { event, ...session } = row;
  const method = event && methodOf(event);
  return session.kind === "login" && !method ? null : { ...session, method };
}

/**
 * Records a deliberate request on the login site. Only this and a verified passkey keep an SSO
 * session from going idle. Never call it for a read, a reused sign-in or anything an application sent.
 */
export async function touchSession(
  { sql, runtime }: Context,
  limits: SsoLimits,
  secret: string,
): Promise<void> {
  const now = runtime.now();
  await sql`UPDATE iam.sessions
    SET idle_expires_at = least(${after(now, limits.idleMinutes * MINUTE)}::timestamptz, absolute_expires_at)
    WHERE digest = ${digestOf(secret)} AND kind = 'login' AND revoked_at IS NULL
      AND idle_expires_at > ${now} AND absolute_expires_at > ${now}`;
}

export async function requireSession(
  context: Context,
  secret: string,
  kind?: SessionView["kind"],
): Promise<SessionView> {
  const session = await resolveSession(context, secret);
  if (!session || (kind && session.kind !== kind)) throw new Refused("invalid_session");
  return session;
}

/** Managing keys and sessions takes a sign-in with a passkey, whatever other methods exist. */
export function requirePasskey(session: SessionView): SessionView {
  if (session.kind === "login" && session.method !== "passkey") throw new Refused("proof_required");
  return session;
}

/**
 * Locks the person and session for a change. Returns the time after waiting, once the session is
 * proven to be neither ended nor expired at that time.
 */
export async function holdSession(
  tx: Tx,
  { runtime }: Context,
  session: { id: string; principalId: string },
): Promise<Date> {
  await lockPrincipal(tx, session.principalId);
  const now = runtime.now();
  const [held] = await tx`
    SELECT 1 FROM iam.sessions s JOIN iam.principals p ON p.id = s.principal_id
    WHERE s.id = ${session.id} AND s.revoked_at IS NULL AND p.session_epoch = s.epoch
      AND s.idle_expires_at > ${now} AND s.absolute_expires_at > ${now}
      AND (p.expires_at IS NULL OR p.expires_at > ${now}) FOR UPDATE OF s`;
  if (!held) throw new Refused("invalid_session");
  return now;
}

/** Ends the session this browser had, whoever it belonged to. The sign-in holds that person already. */
async function endReplaced(tx: Tx, { runtime }: Context, by: Login, id: string): Promise<void> {
  const now = runtime.now();
  const [ended] = await tx<{ id: string; principal_id: string }[]>`
    UPDATE iam.sessions SET revoked_at = ${now}
    WHERE id = ${id} AND revoked_at IS NULL RETURNING id, principal_id`;
  if (!ended) return;
  const { id: sessionId, principal_id: principalId } = ended;
  await enqueue(tx, now, { type: "session.ended", principalId, sessionId });
  await audit(tx, {
    at: now,
    type: "session.ended",
    actor: { kind: "principal", id: by.principalId },
    targetId: sessionId,
    correlationId: by.correlationId,
    details: { replaced: true, of: principalId },
  });
}

export interface Established {
  session: string;
  expiresAt: Date;
  sessionId: string;
  principalId: string;
  eventId: string;
}
export interface Login {
  correlationId: string;
  now: Date;
  principalId: string;
  /** The database counts further than a number here can. */
  epoch: string;
  accountExpiresAt: Date | null;
  credentialId: string;
  eventId: string;
  method: MethodId;
}
/**
 * The session this browser has when a sign-in starts. Its secret may be replaced before the sign-in
 * is done, by another one in the same browser. The id still finds it then.
 */
export async function findPrevious(
  { sql }: Context,
  secret: string | undefined,
): Promise<Previous | undefined> {
  if (!secret) return undefined;
  const [previous] = await sql<Previous[]>`
    SELECT id, principal_id AS "principalId" FROM iam.sessions
    WHERE digest = ${digestOf(secret)} AND revoked_at IS NULL`;
  return previous;
}
export interface Previous {
  id: string;
  /** Never changes for a session. */
  principalId: string;
}
/**
 * Every sign-in starts with this. It waits for a change being applied to the person who signs in, or
 * to the one whose session it replaces. In one order, like every change, so neither waits for the other.
 */
export async function shareForSignIn(tx: Tx, signer: string, previous?: Previous): Promise<void> {
  for (const id of [...new Set([signer, previous?.principalId ?? signer])].sort())
    await tx`SELECT 1 FROM iam.principals WHERE id = ${id} FOR SHARE`;
}

/**
 * Starts an SSO session for a login that was just verified. In a browser that already had one for
 * the same person, that session continues with the new evidence, so applications opened from it stay
 * signed in with the evidence they had. Another person's session ends, and so does a passkey session
 * when a password follows it. Otherwise the password would revive the evidence of that passkey.
 */
export async function establishSession(
  tx: Tx,
  context: Context,
  limits: SsoLimits,
  login: Login,
  previous: Previous | undefined,
): Promise<Established> {
  const { now, principalId, credentialId, eventId, method } = login;
  const { secret, digest } = newSecret(context.runtime);
  const ends = [after(now, limits.absoluteMinutes * MINUTE), login.accountExpiresAt];
  const expiresAt = new Date(Math.min(...ends.filter((d) => d !== null).map(Number)));
  const idle = new Date(
    Math.min(Number(after(now, limits.idleMinutes * MINUTE)), Number(expiresAt)),
  );
  const [renewed] = previous
    ? await tx<{ id: string }[]>`
      UPDATE iam.sessions SET digest = ${digest}, credential_id = ${credentialId},
          authentication_event_id = ${eventId}, idle_expires_at = ${idle}, absolute_expires_at = ${expiresAt}
        WHERE id = ${previous.id} AND kind = 'login' AND revoked_at IS NULL
          AND principal_id = ${principalId} AND epoch = ${login.epoch}
          AND (${method === "passkey"} OR EXISTS (SELECT 1 FROM iam.authentication_events e
            WHERE e.id = sessions.authentication_event_id AND e.method = ${METHODS[method].event}))
        RETURNING id`
    : [];
  const established = { session: secret, expiresAt, principalId, eventId };
  if (renewed) return { ...established, sessionId: renewed.id };
  if (previous) await endReplaced(tx, context, login, previous.id);
  const sessionId = crypto.randomUUID();
  await tx`
    INSERT INTO iam.sessions (id, digest, kind, principal_id, credential_id, authentication_event_id,
      epoch, created_at, idle_expires_at, absolute_expires_at)
    VALUES (${sessionId}, ${digest}, 'login', ${principalId}, ${credentialId},
      ${eventId}, ${login.epoch}, ${now}, ${idle}, ${expiresAt})`;
  return { ...established, sessionId };
}

/** Signing out must work even after the session went idle, because applications may still be open. */
async function findOwnSession(context: Context, secret: string): Promise<Previous> {
  const own = await findPrevious(context, secret);
  if (!own) throw new Refused("invalid_session");
  return own;
}

/** True when signing out would still end something, even if the session itself went idle. */
export async function hasOpenApplications(context: Context, secret: string): Promise<boolean> {
  const [open] = await context.sql`SELECT 1 FROM iam.sessions s
    JOIN iam.live_application_sessions(${context.runtime.now()}) r ON r.session_id = s.id
    WHERE s.digest = ${digestOf(secret)} AND s.revoked_at IS NULL LIMIT 1`;
  return open !== undefined;
}

/** Ends the caller's session, or another of the same person's sessions when an id is given. */
export async function endSession(context: Context, secret: string, id?: string): Promise<void> {
  const session =
    id === undefined
      ? await findOwnSession(context, secret)
      : requirePasskey(await requireSession(context, secret));
  if (id !== undefined && !isUuid(id)) throw new Refused("not_found");
  const actor = { kind: "principal", id: session.principalId } as const;
  const event = { type: "session.ended", actor, targetId: id ?? session.id } as const;
  await auditRefusal(context, event, () =>
    context.sql.begin(async (tx) => {
      // Waits for a change being applied for this person, so nothing follows a finished sign-out.
      await lockPrincipal(tx, session.principalId);
      const now = context.runtime.now();
      const [ended] = await tx<{ id: string }[]>`
      UPDATE iam.sessions SET revoked_at = ${now}
      WHERE id = ${id ?? session.id} AND principal_id = ${session.principalId} AND revoked_at IS NULL
      RETURNING id`;
      if (!ended) throw new Refused("not_found");
      await enqueue(tx, now, {
        type: "session.ended",
        principalId: session.principalId,
        sessionId: ended.id,
      });
      await audit(tx, { at: now, ...event });
    }),
  );
}

/** Suspends or removes a person. Denial is immediate because every session check reads this state. */
export async function takeOutOfService(
  context: Context,
  actorId: string,
  principalId: string,
  next: "suspended" | "removed",
): Promise<void> {
  const actor = { kind: "principal", id: actorId } as const;
  const event = { type: `principal.${next}`, actor, targetId: principalId } as const;
  await auditRefusal(context, event, () =>
    context.sql.begin(async (tx) => {
      await lockAdministration(tx);
      await lockPrincipal(tx, principalId);
      await takeOutWithin(tx, context.runtime.now(), actorId, principalId, next);
    }),
  );
}

/** These run in a change that already holds the administration lock and the person. */
export async function takeOutWithin(
  tx: Tx,
  now: Date,
  actorId: string,
  principalId: string,
  next: "suspended" | "removed",
  reason?: string,
): Promise<void> {
  await requireActiveOwner(tx, actorId, now);
  const [target] = await tx<{ state: string; is_owner: boolean; other_ready: boolean }[]>`
    SELECT state, EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = p.id) AS is_owner,
      iam.other_owner_ready(p.id) AS other_ready
    FROM iam.principals p WHERE id = ${principalId}`;
  const from = next === "removed" ? ["pending", "active", "suspended", "recovering"] : ["active"];
  if (!target || !from.includes(target.state)) throw new Refused("not_found");
  if (target.is_owner && !target.other_ready) throw new Refused("last_owner");
  await tx`UPDATE iam.invitations SET revoked_at = ${now}
    WHERE principal_id = ${principalId} AND redeemed_at IS NULL AND revoked_at IS NULL`;
  await tx`UPDATE iam.sessions SET revoked_at = ${now}
    WHERE principal_id = ${principalId} AND revoked_at IS NULL`;
  // State first, so the owner guard no longer applies to a removed owner's keys.
  await tx`UPDATE iam.principals SET state = ${next}, session_epoch = session_epoch + 1,
    version = version + 1 WHERE id = ${principalId}`;
  if (next === "removed") {
    await tx`UPDATE iam.memberships SET revoked_at = ${now}
      WHERE principal_id = ${principalId} AND revoked_at IS NULL`;
    await revokeCredentials(tx, principalId, now);
  }
  await enqueue(tx, now, { type: "principal.access_ended", principalId });
  const actor = { kind: "principal", id: actorId } as const;
  const details = reason ? { reason } : {};
  await audit(tx, { at: now, type: `principal.${next}`, actor, targetId: principalId, details });
}

/** Lets a suspended person sign in again. Their earlier sessions stay ended. */
export async function resumeWithin(
  tx: Tx,
  now: Date,
  actorId: string,
  principalId: string,
  reason: string,
): Promise<void> {
  await requireActiveOwner(tx, actorId, now);
  const [resumed] = await tx`UPDATE iam.principals SET state = 'active', version = version + 1
    WHERE id = ${principalId} AND state = 'suspended' AND (expires_at IS NULL OR expires_at > ${now})
    RETURNING id`;
  if (!resumed) throw new Refused("not_found");
  const actor = { kind: "principal", id: actorId } as const;
  const details = { reason };
  await audit(tx, { at: now, type: "principal.resumed", actor, targetId: principalId, details });
}

/** Signs a person out everywhere. They can sign in again. */
export async function signOutWithin(
  tx: Tx,
  now: Date,
  actorId: string,
  principalId: string,
  reason: string,
): Promise<void> {
  await requireActiveOwner(tx, actorId, now);
  const [person] = await tx`UPDATE iam.principals SET session_epoch = session_epoch + 1,
      version = version + 1
    WHERE id = ${principalId} AND state = 'active' RETURNING id`;
  if (!person) throw new Refused("not_found");
  await tx`UPDATE iam.sessions SET revoked_at = ${now}
    WHERE principal_id = ${principalId} AND revoked_at IS NULL`;
  await enqueue(tx, now, { type: "principal.access_ended", principalId });
  const actor = { kind: "principal", id: actorId } as const;
  const details = { reason };
  await audit(tx, { at: now, type: "principal.signed_out", actor, targetId: principalId, details });
}

export interface ActiveSession {
  id: string;
  current: boolean;
  /** The newest passkey check. */
  createdAt: Date;
  expiresAt: Date;
  key: string;
  /** Names of applications still signed in through this session, even if it has gone idle. */
  applications: string[];
}
export async function listSessions(
  { sql, runtime }: Context,
  session: SessionView,
): Promise<ActiveSession[]> {
  const now = runtime.now();
  const rows = await sql<
    (Omit<ActiveSession, "current" | "expiresAt"> & { ends: Date; until: Date | null })[]
  >`
    SELECT s.id, e.occurred_at AS "createdAt", s.absolute_expires_at AS ends, c.label AS key,
      open.names AS applications, open.until FROM iam.sessions s
    JOIN iam.principals p ON p.id = s.principal_id JOIN iam.credentials c ON c.id = s.credential_id
    JOIN iam.authentication_events e ON e.id = s.authentication_event_id
    CROSS JOIN LATERAL (SELECT coalesce(array_agg(DISTINCT a.name), '{}') AS names, max(r.absolute_expires_at) AS until
      FROM iam.live_application_sessions(${now}) r JOIN iam.applications a ON a.id = r.application_id
      WHERE r.session_id = s.id) open
    WHERE s.principal_id = ${session.principalId} AND s.kind = 'login' AND s.revoked_at IS NULL
      AND s.epoch = p.session_epoch AND c.revoked_at IS NULL
      AND ((s.idle_expires_at > ${now} AND s.absolute_expires_at > ${now}) OR open.until IS NOT NULL)
    ORDER BY s.created_at DESC, s.id LIMIT 100`;
  return rows.map(({ ends, until, ...row }) => ({
    ...row,
    current: row.id === session.id,
    expiresAt: new Date(Math.max(Number(ends), Number(until ?? 0))),
  }));
}
