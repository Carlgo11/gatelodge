import { audit, auditRefusal, type EventType } from "./audit.ts";
import { enqueue, requeueFailed } from "./outbox.ts";
import { readLoaded } from "./restored.ts";
import {
  after,
  type Context,
  digestOf,
  isUniqueViolation,
  lockAdministration,
  lockPrincipal,
  MINUTE,
  newSecret,
  Refused,
  type Runtime,
  type Tx,
} from "./runtime.ts";

const INVITATION_LIFETIME = 15 * MINUTE;
const ENROLLMENT_LIFETIME = 15 * MINUTE;

export interface Issued {
  principalId: string;
  secret: string;
  expiresAt: Date;
}
export interface NewOwner {
  /** Names the account. Also where an invitation goes. Never proof of who someone is. */
  email: string;
  displayName: string;
}
export interface NewPerson extends NewOwner {
  kind: "member" | "sponsored_guest";
  sponsorId?: string;
  expiresAt?: Date;
}
/** How many characters the operator may give. Shared with the questions, which say so. */
export const LENGTHS = { name: [1, 200], reason: [10, 500] } as const;
export const fits = (text: string, [least, most]: readonly [number, number]) =>
  text.length >= least && text.length <= most;
type Purpose = "bootstrap" | "enrollment" | "recovery";

/** One spelling for each address, so that it names one account and is limited as one. */
export const canonicalEmail = (value: string) => value.normalize("NFKC").trim().toLowerCase();
/**
 * What browsers accept in an address field, with a dot in the domain. Plain letters only, so no two
 * addresses look alike. Migration 0010 holds stored addresses to the same rule.
 */
const LABEL = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
const ADDRESS = new RegExp(`^[a-z0-9.!#$%&'*+/=?^_\`{|}~-]+@${LABEL}(\\.${LABEL})+$`);
export const isEmail = (email: string) => email.length <= 254 && ADDRESS.test(email);
export function normalizeEmail(value: string): string {
  const email = canonicalEmail(value);
  if (!isEmail(email)) throw new Refused("invalid_input");
  return email;
}

async function insertPrincipal(tx: Tx, runtime: Runtime, person: NewPerson): Promise<string> {
  const id = crypto.randomUUID();
  const displayName = person.displayName.trim();
  if (!fits(displayName, LENGTHS.name)) throw new Refused("invalid_input");
  await tx`
    INSERT INTO iam.principals (id, email, display_name, kind, sponsor_id, state,
      expires_at, webauthn_handle, created_at)
    VALUES (${id}, ${normalizeEmail(person.email)}, ${displayName},
      ${person.kind}, ${person.sponsorId ?? null}, 'pending', ${person.expiresAt ?? null},
      ${runtime.random(32)}, ${runtime.now()})`;
  return id;
}

/** Ends every earlier invitation and enrollment attempt, then issues a new secret. */
async function issueInvitation(
  tx: Tx,
  runtime: Runtime,
  principalId: string,
  purpose: Purpose,
  issuedBy: string | null,
): Promise<Issued> {
  const now = runtime.now();
  await abandonSetup(tx, principalId, now);
  const { secret, digest } = newSecret(runtime);
  const expiresAt = after(now, INVITATION_LIFETIME);
  await tx`
    INSERT INTO iam.invitations (id, principal_id, purpose, digest, issued_by, created_at, expires_at)
    VALUES (${crypto.randomUUID()}, ${principalId}, ${purpose}, ${digest}, ${issuedBy}, ${now}, ${expiresAt})`;
  return { principalId, secret, expiresAt };
}

/**
 * Whatever an unfinished setup added goes too, or a leaked invitation could leave a key behind that
 * works once the right person finishes.
 */
async function abandonSetup(tx: Tx, principalId: string, now: Date): Promise<void> {
  await endEnrollment(tx, principalId, now);
  await revokeCredentials(tx, principalId, now);
}

/** Invitations first. A concurrent redemption holds that row, so its session is seen here. */
async function endEnrollment(tx: Tx, principalId: string, now: Date): Promise<void> {
  await tx`UPDATE iam.invitations SET revoked_at = ${now}
    WHERE principal_id = ${principalId} AND redeemed_at IS NULL AND revoked_at IS NULL`;
  await tx`UPDATE iam.sessions SET revoked_at = ${now}
    WHERE principal_id = ${principalId} AND kind = 'enrollment' AND revoked_at IS NULL`;
}

/** Every way a person signs in. A password's secrets are erased, not only marked. */
export async function revokeCredentials(tx: Tx, principalId: string, now: Date): Promise<void> {
  const revoked = await tx<{ id: string; kind: "passkey" | "password" }[]>`
    UPDATE iam.credentials SET revoked_at = ${now}
    WHERE principal_id = ${principalId} AND revoked_at IS NULL RETURNING id, kind`;
  for (const { id, kind } of revoked)
    if (kind === "password") await tx`DELETE FROM iam.password_secrets WHERE credential_id = ${id}`;
}

async function endAllAccess(tx: Tx, principalId: string, now: Date): Promise<void> {
  await lockPrincipal(tx, principalId);
  await endEnrollment(tx, principalId, now);
  await tx`UPDATE iam.sessions SET revoked_at = ${now}
    WHERE principal_id = ${principalId} AND revoked_at IS NULL`;
  await revokeCredentials(tx, principalId, now);
  await tx`UPDATE iam.ceremonies SET claimed_at = coalesce(claimed_at, ${now}), proof_used_at = coalesce(proof_used_at, ${now})
    WHERE principal_id = ${principalId}`;
}

/** Offline role only. Creates the single pending owner of a pristine installation. */
export async function initialize(context: Context, owner: NewOwner): Promise<Issued> {
  const { sql, runtime } = context;
  const event = { type: "installation.initialized", actor: { kind: "operator" } } as const;
  return auditRefusal(context, event, () =>
    sql.begin(async (tx) => {
      await lockAdministration(tx);
      const [existing] = await tx`
      SELECT 1 FROM iam.installation UNION ALL (SELECT 1 FROM iam.principals LIMIT 1)`;
      if (existing) throw new Refused("already_initialized");
      const now = runtime.now();
      await tx`INSERT INTO iam.installation (state, initialized_at) VALUES ('pending', ${now})`;
      const id = await insertPrincipal(tx, runtime, { ...owner, kind: "member" });
      await tx`INSERT INTO iam.owners (principal_id, assigned_at) VALUES (${id}, ${now})`;
      const issued = await issueInvitation(tx, runtime, id, "bootstrap", null);
      await audit(tx, { at: now, ...event, targetId: id });
      return issued;
    }),
  );
}

/** Offline role only. Restarts a bootstrap that was never finished. */
export async function rotateBootstrap(context: Context): Promise<Issued> {
  const { sql, runtime } = context;
  const event = { type: "installation.bootstrap_rotated", actor: { kind: "operator" } } as const;
  return auditRefusal(context, event, () =>
    sql.begin(async (tx) => {
      await lockAdministration(tx);
      const [owner] = await tx<{ id: string }[]>`
      SELECT p.id FROM iam.installation i, iam.owners o JOIN iam.principals p ON p.id = o.principal_id
      WHERE i.state = 'pending' AND p.state <> 'removed'`;
      if (!owner) throw new Refused("not_pending");
      const now = runtime.now();
      await endAllAccess(tx, owner.id, now);
      await tx`UPDATE iam.principals SET state = 'pending', expires_at = NULL,
      session_epoch = session_epoch + 1, version = version + 1 WHERE id = ${owner.id}`;
      const issued = await issueInvitation(tx, runtime, owner.id, "bootstrap", null);
      await audit(tx, { at: now, ...event, targetId: owner.id });
      return issued;
    }),
  );
}

/**
 * Offline role only. Adds an owner with an account of their own. It never promotes someone who is
 * already here, because what they sign in with was set up under weaker rules.
 */
export async function addOwner(context: Context, owner: NewOwner): Promise<Issued> {
  const { sql, runtime } = context;
  const event = { type: "owner.added", actor: { kind: "operator" } } as const;
  return auditRefusal(context, event, async () => {
    try {
      return await sql.begin(async (tx) => {
        await lockAdministration(tx);
        const [active] = await tx`SELECT 1 FROM iam.installation WHERE state = 'active'`;
        if (!active) throw new Refused("not_found");
        const now = runtime.now();
        const id = await insertPrincipal(tx, runtime, { ...owner, kind: "member" });
        await tx`INSERT INTO iam.owners (principal_id, assigned_at) VALUES (${id}, ${now})`;
        const issued = await issueInvitation(tx, runtime, id, "enrollment", null);
        await audit(tx, { at: now, ...event, targetId: id });
        return issued;
      });
    } catch (error) {
      if (isUniqueViolation(error)) throw new Refused("conflict");
      throw error;
    }
  });
}

/** Offline role only. */
export async function ownerAddresses({ sql }: Context): Promise<string[]> {
  const rows = await sql<{ email: string }[]>`SELECT p.email FROM iam.owners o
    JOIN iam.principals p ON p.id = o.principal_id WHERE p.state <> 'removed' ORDER BY p.email`;
  return rows.map(({ email }) => email);
}

/** Offline role only. Restores the same owner after all keys are lost. */
export async function recoverOwner(
  context: Context,
  address: string,
  reason: string,
): Promise<Issued> {
  const email = normalizeEmail(address);
  const note = reason.trim();
  if (!fits(note, LENGTHS.reason)) throw new Refused("invalid_input");
  const { sql, runtime } = context;
  const event = { type: "owner.recovery_started", actor: { kind: "operator" } } as const;
  return auditRefusal(context, event, () =>
    sql.begin(async (tx) => {
      await lockAdministration(tx);
      const [owner] = await tx<{ id: string }[]>`
      SELECT p.id FROM iam.owners o JOIN iam.principals p ON p.id = o.principal_id
      CROSS JOIN iam.installation i
      WHERE lower(p.email) = ${email} AND p.state <> 'removed' AND i.state = 'active'`;
      if (!owner) throw new Refused("not_found");
      const now = runtime.now();
      await endAllAccess(tx, owner.id, now);
      await tx`UPDATE iam.principals SET state = 'recovering', expires_at = NULL,
      session_epoch = session_epoch + 1, version = version + 1 WHERE id = ${owner.id}`;
      await tx`UPDATE iam.installation SET recovery_epoch = recovery_epoch + 1`;
      const issued = await issueInvitation(tx, runtime, owner.id, "recovery", null);
      await enqueue(tx, now, { type: "principal.access_ended", principalId: owner.id });
      await audit(tx, { at: now, ...event, targetId: owner.id, details: { reason: note } });
      return issued;
    }),
  );
}

/**
 * Offline role only. Makes a restored database safe to open. It cannot know what was revoked after
 * the backup, so nobody gets back in with anything from it. Returns how many people that concerns,
 * and the owners who were suspended, because recovering one would end that.
 */
export async function distrustRestored(
  context: Context,
  /** For the load with this mark only, and only once. */
  load?: string,
): Promise<{ count: number; suspendedOwners: string[] }> {
  const { sql, runtime } = context;
  const event = { type: "installation.restored", actor: { kind: "operator" } } as const;
  return auditRefusal(context, event, () =>
    sql.begin(async (tx) => {
      await lockAdministration(tx);
      if (load !== undefined) {
        const loaded = await readLoaded(tx);
        if (loaded.iam !== load || loaded.hydra !== load) throw new Refused("stale_version");
        // Its answer was lost. Whoever has recovered since keeps their keys.
        if (loaded.ended) return endedBefore(tx, load);
      }
      const people = await tx<{ id: string; email: string; suspended_owner: boolean }[]>`
        SELECT id, email, state = 'suspended' AND id IN (SELECT principal_id FROM iam.owners)
          AS suspended_owner FROM iam.principals ORDER BY id FOR NO KEY UPDATE`;
      if (people.length === 0) throw new Refused("not_found");
      const now = runtime.now();
      // Invitations first. A concurrent redemption holds that row, so its session is seen here.
      for (const table of ["invitations", "sessions", "rp_sessions", "credentials", "memberships"])
        await tx`UPDATE ${tx(`iam.${table}`)} SET revoked_at = ${now} WHERE revoked_at IS NULL`;
      await tx`DELETE FROM iam.password_secrets`;
      await tx`UPDATE iam.ceremonies SET claimed_at = coalesce(claimed_at, ${now}),
        proof_used_at = coalesce(proof_used_at, ${now})`;
      // Suspended people stay suspended, so an owner sees that before inviting them. Owners are
      // recovered offline, so the command names those who were.
      const affected = await tx`UPDATE iam.principals p SET session_epoch = session_epoch + 1,
          version = version + 1, state = CASE
            WHEN EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = p.id) THEN 'recovering'
            WHEN state = 'suspended' THEN state ELSE 'pending' END
        WHERE state <> 'removed' RETURNING id`;
      await tx`UPDATE iam.installation SET recovery_epoch = recovery_epoch + 1`;
      // The issuer was restored as well and may remember anyone, also whoever was removed.
      for (const { id } of people)
        await enqueue(tx, now, { type: "principal.access_ended", principalId: id });
      await requeueFailed(tx, now);
      const count = affected.length;
      const suspended = people.filter((person) => person.suspended_owner);
      const ids = suspended.map(({ id }) => id);
      const details = {
        count,
        ...(load === undefined ? {} : { load }),
        ...(ids.length > 0 ? { suspendedOwners: ids } : {}),
      };
      await audit(tx, { at: now, ...event, details });
      return { count, suspendedOwners: suspended.map(({ email }) => email) };
    }),
  );
}

async function endedBefore(tx: Tx, load: string) {
  const [event] = await tx<[{ count: number; owners: string[] }]>`
    SELECT (details->>'count')::int AS count, ARRAY(SELECT p.email FROM iam.principals p
        WHERE p.id::text IN (SELECT jsonb_array_elements_text(coalesce(e.details->'suspendedOwners', '[]'))))
      AS owners
    FROM iam.audit_events e WHERE event_type = 'installation.restored' AND outcome = 'success'
      AND details->>'load' = ${load}`;
  return { count: event.count, suspendedOwners: event.owners };
}

export async function requireActiveOwner(tx: Tx, actorId: string, now: Date): Promise<void> {
  const [owner] = await tx`
    SELECT 1 FROM iam.owners o JOIN iam.principals p ON p.id = o.principal_id
    WHERE p.id = ${actorId} AND p.state = 'active' AND (p.expires_at IS NULL OR p.expires_at > ${now})`;
  if (!owner) throw new Refused("not_authorized");
}

export async function invite(
  context: Context,
  actorId: string,
  person: NewPerson,
): Promise<Issued> {
  const { sql, runtime } = context;
  const actor = { kind: "principal", id: actorId } as const;
  return auditRefusal(context, { type: "principal.invited", actor }, async () => {
    try {
      return await sql.begin(async (tx) => {
        await lockAdministration(tx);
        return inviteWithin(tx, runtime, actorId, person);
      });
    } catch (error) {
      if (isUniqueViolation(error)) throw new Refused("invalid_input");
      throw error;
    }
  });
}

/** A guest's sponsor has to be an active member. */
async function canSponsor(tx: Tx, id: string, now: Date): Promise<boolean> {
  const [sponsor] = await tx`SELECT 1 FROM iam.principals
    WHERE id = ${id} AND kind = 'member' AND state = 'active'
      AND (expires_at IS NULL OR expires_at > ${now})`;
  return Boolean(sponsor);
}

/** Whether a guest's account was over, by its end or its sponsor's. An edit must not revive its sign-ins. */
export const hadEnded = async (
  tx: Tx,
  { sponsor_id: sponsor, expires_at: end }: { sponsor_id: string | null; expires_at: Date | null },
  now: Date,
): Promise<boolean> =>
  sponsor !== null && ((end !== null && end <= now) || !(await canSponsor(tx, sponsor, now)));

export interface PersonEdit {
  principalId: string;
  displayName: string;
  email: string;
  /** For a guest both, for a member neither. */
  sponsorId?: string | undefined;
  expiresAt?: Date | undefined;
  reason: string;
}
/** What the database guarantees about each kind of person. */
type PersonRow = { display_name: string; email: string; state: string } & (
  | { kind: "member"; sponsor_id: null; expires_at: Date | null }
  | { kind: "sponsored_guest"; sponsor_id: string; expires_at: Date }
);
/** Corrects what is known about a person. Runs in a change that holds the administration lock and them. */
export async function editWithin(
  tx: Tx,
  now: Date,
  actorId: string,
  edit: PersonEdit,
): Promise<void> {
  await requireActiveOwner(tx, actorId, now);
  const { principalId: id, sponsorId = null, expiresAt = null } = edit;
  const [was] = await tx<PersonRow[]>`
    SELECT display_name, email, kind, state, sponsor_id, expires_at
    FROM iam.principals WHERE id = ${id} AND state <> 'removed'`;
  if (!was) throw new Refused("not_found");
  const guest = was.kind === "sponsored_guest";
  if (guest !== (sponsorId !== null) || guest !== (expiresAt !== null))
    throw new Refused("invalid_input");
  const ends = was.expires_at?.getTime() !== expiresAt?.getTime();
  const fields = [
    ...(was.display_name !== edit.displayName ? ["name"] : []),
    ...(was.email !== edit.email ? ["email"] : []),
    ...(was.sponsor_id !== sponsorId ? ["sponsor"] : []),
    ...(guest && ends ? ["expiry"] : []),
  ];
  if (fields.length === 0) throw new Refused("unchanged");
  // Offline recovery finds an owner by address. The database refuses this, too.
  const [owner] = await tx`SELECT 1 FROM iam.owners WHERE principal_id = ${id}`;
  if (owner && fields.includes("email")) throw new Refused("invalid_input");
  if (fields.includes("expiry") && expiresAt && expiresAt <= now)
    throw new Refused("invalid_input");
  if (fields.includes("sponsor") && sponsorId && !(await canSponsor(tx, sponsorId, now)))
    throw new Refused("invalid_input");
  // Whatever ended with the account or its sponsor must not come back with the new values.
  const idle = await hadEnded(tx, was, now);
  await tx`UPDATE iam.principals SET display_name = ${edit.displayName}, email = ${edit.email},
      sponsor_id = ${sponsorId}, expires_at = ${guest ? expiresAt : was.expires_at},
      session_epoch = session_epoch + ${idle ? 1 : 0}, version = version + 1 WHERE id = ${id}`;
  // A code may have gone to the wrong address, or have ended with the account or its sponsor.
  if (was.state === "pending" && fields.some((field) => field !== "name"))
    await abandonSetup(tx, id, now);
  if (idle) {
    await tx`UPDATE iam.sessions SET revoked_at = ${now}
      WHERE principal_id = ${id} AND revoked_at IS NULL`;
    await enqueue(tx, now, { type: "principal.access_ended", principalId: id });
  }
  const actor = { kind: "principal", id: actorId } as const;
  // Which fields, not their values, because the log outlives an account that asked to be forgotten.
  const details = { fields, reason: edit.reason };
  await audit(tx, { at: now, type: "principal.edited", actor, targetId: id, details });
}

/** Part of a change that already holds the administration lock. */
export async function inviteWithin(
  tx: Tx,
  runtime: Runtime,
  actorId: string,
  person: NewPerson,
): Promise<Issued> {
  const isGuest = person.kind === "sponsored_guest";
  if (isGuest !== (person.sponsorId !== undefined)) throw new Refused("invalid_input");
  if (isGuest && !person.expiresAt) throw new Refused("invalid_input");
  const now = runtime.now();
  await requireActiveOwner(tx, actorId, now);
  if (person.expiresAt && person.expiresAt <= now) throw new Refused("invalid_input");
  if (person.sponsorId && !(await canSponsor(tx, person.sponsorId, now)))
    throw new Refused("invalid_input");
  const id = await insertPrincipal(tx, runtime, person);
  const issued = await issueInvitation(tx, runtime, id, "enrollment", actorId);
  await audit(tx, {
    at: now,
    type: "principal.invited",
    actor: { kind: "principal", id: actorId },
    targetId: id,
    details: { kind: person.kind },
  });
  return issued;
}

type InvitationChange<T> = (
  tx: Tx,
  runtime: Runtime,
  actorId: string,
  principalId: string,
) => Promise<T>;
/** Runs in a change that already holds the administration lock and the person. */
const onPending =
  <T>(type: EventType, change: InvitationChange<T>): InvitationChange<T> =>
  async (tx, runtime, actorId, principalId) => {
    const now = runtime.now();
    await requireActiveOwner(tx, actorId, now);
    // Owners finish bootstrap or recovery through the offline role only.
    const [pending] = await tx`SELECT 1 FROM iam.principals p WHERE id = ${principalId}
      AND state = 'pending' AND NOT EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = p.id)`;
    if (!pending) throw new Refused("not_found");
    const result = await change(tx, runtime, actorId, principalId);
    const actor = { kind: "principal", id: actorId } as const;
    await audit(tx, { at: now, type, actor, targetId: principalId });
    return result;
  };
export const reissueWithin = onPending("invitation.reissued", (tx, runtime, actorId, id) =>
  issueInvitation(tx, runtime, id, "enrollment", actorId),
);
export const cancelWithin = onPending("invitation.canceled", (tx, runtime, _actorId, id) =>
  abandonSetup(tx, id, runtime.now()),
);
const alone =
  <T>(type: EventType, change: InvitationChange<T>) =>
  (context: Context, actorId: string, principalId: string): Promise<T> => {
    const actor = { kind: "principal", id: actorId } as const;
    return auditRefusal(context, { type, actor, targetId: principalId }, () =>
      context.sql.begin(async (tx) => {
        await lockAdministration(tx);
        await lockPrincipal(tx, principalId);
        return change(tx, context.runtime, actorId, principalId);
      }),
    );
  };
export const reissueInvitation = alone("invitation.reissued", reissueWithin);
export const cancelInvitation = alone("invitation.canceled", cancelWithin);

/**
 * Wipes how someone signs in and invites the same person again, for lost keys or a suspected
 * takeover. Their access ends too, and has to be given back deliberately.
 */
export const resetPerson = (
  context: Context,
  actorId: string,
  principalId: string,
  reason: string,
): Promise<Issued> =>
  alone("principal.reset", (tx, runtime, actor, id) => resetWithin(tx, runtime, actor, id, reason))(
    context,
    actorId,
    principalId,
  );

export async function resetWithin(
  tx: Tx,
  runtime: Runtime,
  actorId: string,
  principalId: string,
  reason: string,
): Promise<Issued> {
  const note = reason.trim();
  if (note.length > 500) throw new Refused("invalid_input");
  const now = runtime.now();
  await requireActiveOwner(tx, actorId, now);
  // Owners recover through the offline role only.
  const [target] = await tx`SELECT 1 FROM iam.principals p WHERE id = ${principalId}
    AND state IN ('active', 'suspended') AND (expires_at IS NULL OR expires_at > ${now})
    AND NOT EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = p.id)`;
  if (!target) throw new Refused("not_found");
  await endAllAccess(tx, principalId, now);
  await tx`UPDATE iam.memberships SET revoked_at = ${now}
    WHERE principal_id = ${principalId} AND revoked_at IS NULL`;
  await tx`UPDATE iam.principals SET state = 'pending', session_epoch = session_epoch + 1,
    version = version + 1 WHERE id = ${principalId}`;
  const issued = await issueInvitation(tx, runtime, principalId, "enrollment", actorId);
  await enqueue(tx, now, { type: "principal.access_ended", principalId });
  const actor = { kind: "principal", id: actorId } as const;
  const details = { reason: note };
  await audit(tx, { at: now, type: "principal.reset", actor, targetId: principalId, details });
  return issued;
}

/** What stands in the place of an erased person's address. No address looks like this. */
export const ERASED = "erased";
/**
 * Replaces the name and address of someone who was removed, and the names of their passkeys. The
 * account itself stays, because the audit log and what they did for others refer to it.
 */
export async function eraseWithin(
  tx: Tx,
  now: Date,
  actorId: string,
  principalId: string,
): Promise<void> {
  await requireActiveOwner(tx, actorId, now);
  // Each sign-in with a name or address leaves them at the issuer, which may store them up to eleven
  // minutes later. They are gone once that consent was ended, or everything of the person after that.
  const [kept] = await tx`SELECT 1 FROM iam.deliveries c WHERE c.principal = ${principalId}
      AND c.event_type = 'consent.ended' AND NOT c.delivered
      AND NOT EXISTS (SELECT 1 FROM iam.deliveries e WHERE e.principal = ${principalId}
        AND e.event_type = 'principal.access_ended'
        AND e.delivered_at >= c.created_at + interval '11 minutes') LIMIT 1`;
  if (kept) throw new Refused("issuer_remembers");
  const name = `Erased person ${principalId.slice(0, 8)}`;
  const [erased] = await tx`UPDATE iam.principals SET display_name = ${name}, email = ${ERASED},
      version = version + 1
    WHERE id = ${principalId} AND state = 'removed' AND email <> ${ERASED} RETURNING id`;
  if (!erased) throw new Refused("not_found");
  await tx`UPDATE iam.credentials SET label = 'Erased' WHERE principal_id = ${principalId}`;
  const actor = { kind: "principal", id: actorId } as const;
  await audit(tx, { at: now, type: "principal.erased", actor, targetId: principalId });
}

/** Exchanges a one-use secret for a session that can only set up ways to sign in. */
export async function redeem(
  context: Context,
  invitation: string,
): Promise<{ session: string; expiresAt: Date }> {
  const { sql, runtime } = context;
  const refusal = { type: "invitation.redeemed", actor: { kind: "anonymous" } } as const;
  return auditRefusal(context, refusal, () =>
    sql.begin(async (tx) => {
      // Parallel redemptions queue here. Later ones match nothing below.
      await tx`SELECT 1 FROM iam.invitations WHERE digest = ${digestOf(invitation)} FOR UPDATE`;
      const now = runtime.now();
      const [redeemed] = await tx<
        { id: string; session_epoch: number; expires_at: Date | null; purpose: Purpose }[]
      >`
      UPDATE iam.invitations i SET redeemed_at = ${now} FROM iam.principals p
      WHERE i.digest = ${digestOf(invitation)} AND i.redeemed_at IS NULL AND i.revoked_at IS NULL
        AND i.expires_at > ${now} AND p.id = i.principal_id AND p.state IN ('pending', 'recovering')
        AND (p.expires_at IS NULL OR p.expires_at > ${now})
        AND (p.sponsor_id IS NULL OR EXISTS (SELECT 1 FROM iam.principals s
          WHERE s.id = p.sponsor_id AND s.state = 'active' AND (s.expires_at IS NULL OR s.expires_at > ${now})))
      RETURNING p.id, p.session_epoch, p.expires_at, i.purpose`;
      if (!redeemed) throw new Refused("invalid_invitation");
      const { secret, digest } = newSecret(runtime);
      const limit = after(now, ENROLLMENT_LIFETIME);
      const expiresAt =
        redeemed.expires_at && redeemed.expires_at < limit ? redeemed.expires_at : limit;
      await tx`
      INSERT INTO iam.sessions (id, digest, kind, principal_id, epoch, created_at, idle_expires_at, absolute_expires_at)
      VALUES (${crypto.randomUUID()}, ${digest}, 'enrollment', ${redeemed.id}, ${redeemed.session_epoch},
        ${now}, ${expiresAt}, ${expiresAt})`;
      await audit(tx, {
        at: now,
        type: "invitation.redeemed",
        actor: { kind: "principal", id: redeemed.id },
        targetId: redeemed.id,
        details: { purpose: redeemed.purpose },
      });
      return { session: secret, expiresAt };
    }),
  );
}
