import { SQL } from "bun";
import { ADMIN_CLIENT } from "./access.ts";
import { audit, auditRefusal, type EventType } from "./audit.ts";
import { requireActiveOwner } from "./enrollment.ts";
import {
  after,
  type Context,
  canonicalDigest,
  isUuid,
  lockAdministration,
  MINUTE,
  Refused,
  type Tx,
} from "./runtime.ts";

const RETRY_WINDOW = 24 * 60 * MINUTE;

/** Who makes the change, and a random key that makes a retry safe. */
export interface Command {
  actorId: string;
  key: string;
}
export interface Changed {
  id: string;
  groupId: string;
  version: number;
}
interface OnGroup {
  groupId: string;
  /** The version the owner was looking at. */
  version: number;
  reason: string;
  /** What one person was given directly. Every other step leaves that alone. */
  direct?: true;
}
interface Window {
  validFrom: Date;
  validUntil?: Date;
}

type Step<Request> = (tx: Tx, now: Date, actorId: string, request: Request) => Promise<Changed>;

export const POSTGRES_REFUSALS: Record<string, "conflict" | "invalid_input"> = {
  "23505": "conflict", // unique label
  "23P01": "conflict", // overlapping assignment
  "23514": "invalid_input", // check
};

/** Makes one step with its audit record, in a transaction that already holds the administration lock. */
async function record<Request extends object>(
  tx: Tx,
  now: Date,
  actorId: string,
  type: EventType,
  request: Request,
  step: Step<Request>,
): Promise<Changed> {
  const result = await step(tx, now, actorId, request);
  const reason = "reason" in request ? { reason: String(request.reason) } : {};
  await audit(tx, {
    at: now,
    type,
    actor: { kind: "principal", id: actorId },
    targetId: result.id,
    details: { group: result.groupId, version: result.version, ...reason },
  });
  return result;
}

/** Locks, checks the owner, replays a finished change or makes it once, with its audit record. */
async function administer<Request extends object>(
  context: Context,
  { actorId, key }: Command,
  type: EventType,
  request: Request,
  step: Step<Request>,
): Promise<Changed> {
  const actor = { kind: "principal", id: actorId } as const;
  if (!isUuid(key)) throw new Refused("invalid_input");
  const digest = canonicalDigest({ type, request });
  return auditRefusal(context, { type, actor }, async () => {
    try {
      return await context.sql.begin(async (tx) => {
        await lockAdministration(tx);
        const now = context.runtime.now();
        await requireActiveOwner(tx, actorId, now);
        const [earlier] = await tx<{ request_digest: Uint8Array; result: Changed }[]>`
          SELECT request_digest, result FROM iam.idempotency
          WHERE actor_id = ${actorId} AND key = ${key} AND expires_at > ${now}`;
        if (earlier) {
          if (!digest.equals(Buffer.from(earlier.request_digest))) throw new Refused("conflict");
          return earlier.result;
        }
        const result = await record(tx, now, actorId, type, request, step);
        await tx`INSERT INTO iam.idempotency (actor_id, key, request_digest, result, expires_at)
          VALUES (${actorId}, ${key}, ${digest}, ${JSON.stringify(result)}::text::jsonb, ${after(now, RETRY_WINDOW)})
          ON CONFLICT (actor_id, key) DO UPDATE SET request_digest = excluded.request_digest,
            result = excluded.result, expires_at = excluded.expires_at`;
        return result;
      });
    } catch (error) {
      const refusal = error instanceof SQL.PostgresError && POSTGRES_REFUSALS[error.errno ?? ""];
      if (refusal) throw new Refused(refusal);
      throw error;
    }
  });
}

/** Moves the group to its next version, unless it changed since the owner looked. */
async function advance(
  tx: Tx,
  { groupId, version, reason, direct = false }: Omit<OnGroup, "direct"> & { direct?: boolean },
): Promise<number> {
  if (reason.trim().length > 500) throw new Refused("invalid_input");
  if (!isUuid(groupId)) throw new Refused("not_found");
  const [group] = await tx<{ version: number }[]>`
    SELECT version FROM iam.groups WHERE id = ${groupId} AND state = 'active'
      AND (principal_id IS NOT NULL) = ${direct}`;
  if (!group) throw new Refused("not_found");
  if (group.version !== version) throw new Refused("stale_version");
  await tx`UPDATE iam.groups SET version = version + 1 WHERE id = ${groupId}`;
  return version + 1;
}
function checkWindow({ validFrom, validUntil }: Window, now: Date): void {
  if (Number.isNaN(Number(validFrom))) throw new Refused("invalid_input");
  // Also refuses an invalid date.
  if (validUntil && !(validUntil > now && validUntil > validFrom))
    throw new Refused("invalid_input");
}

const within =
  <Request extends object>(type: EventType, step: Step<Request>): Step<Request> =>
  (tx, now, actorId, request) =>
    record(tx, now, actorId, type, request, step);
const online =
  <Request extends object>(type: EventType, step: Step<Request>) =>
  (context: Context, command: Command, request: Request) =>
    administer(context, command, type, request, step);

const createGroupIn: Step<{ label: string; reason?: string }> = async (
  tx,
  now,
  _actorId,
  request,
) => {
  const id = crypto.randomUUID();
  await tx`INSERT INTO iam.groups (id, label, created_at) VALUES (${id}, ${request.label.trim()}, ${now})`;
  return { id, groupId: id, version: 1 };
};

const renameGroupIn: Step<OnGroup & { label: string }> = async (tx, _now, _actorId, request) => {
  const { groupId } = request;
  const version = await advance(tx, request);
  await tx`UPDATE iam.groups SET label = ${request.label.trim()} WHERE id = ${groupId}`;
  return { id: groupId, groupId, version };
};

/** Ends every membership and grant of the group. An archived group never returns. */
const archiveGroupIn: Step<OnGroup> = async (tx, now, _actorId, request) => {
  const { groupId } = request;
  const version = await advance(tx, request);
  await tx`UPDATE iam.memberships SET revoked_at = ${now} WHERE group_id = ${groupId} AND revoked_at IS NULL`;
  await tx`UPDATE iam.grants SET revoked_at = ${now} WHERE group_id = ${groupId} AND revoked_at IS NULL`;
  await tx`UPDATE iam.groups SET state = 'archived' WHERE id = ${groupId}`;
  return { id: groupId, groupId, version };
};

const addMembershipIn: Step<OnGroup & Window & { principalId: string }> = async (
  tx,
  now,
  actorId,
  request,
) => {
  const { groupId, principalId, validFrom, validUntil } = request;
  checkWindow(request, now);
  const version = await advance(tx, request);
  if (!isUuid(principalId)) throw new Refused("not_found");
  const [person] = await tx<
    ({ kind: "member"; expires_at: Date | null } | { kind: "sponsored_guest"; expires_at: Date })[]
  >`
    SELECT kind, expires_at FROM iam.principals
      WHERE id = ${principalId} AND state <> 'removed'`;
  if (!person) throw new Refused("not_found");
  // Only members may have open-ended access.
  if (person.kind === "sponsored_guest" && !(validUntil && validUntil <= person.expires_at))
    throw new Refused("invalid_input");
  const id = crypto.randomUUID();
  await tx`INSERT INTO iam.memberships (id, group_id, principal_id, valid_from, valid_until,
        assigned_by, reason, created_at)
      VALUES (${id}, ${groupId}, ${principalId}, ${validFrom}, ${validUntil ?? null},
        ${actorId}, ${request.reason.trim() || null}, ${now})`;
  return { id, groupId, version };
};

const addGrantIn: Step<OnGroup & Window & { permission: string; resourceId: string }> = async (
  tx,
  now,
  actorId,
  request,
) => {
  const { groupId, permission, resourceId, validFrom, validUntil } = request;
  checkWindow(request, now);
  const version = await advance(tx, request);
  if (!isUuid(resourceId)) throw new Refused("invalid_input");
  const [match] = await tx<{ kind: string }[]>`SELECT r.kind FROM iam.resources r
      JOIN iam.permissions p ON p.kind = r.kind JOIN iam.applications a ON a.id = r.application_id
      WHERE r.id = ${resourceId} AND p.key = ${permission} AND a.client_id <> ${ADMIN_CLIENT}
        AND a.removed_at IS NULL`;
  if (!match) throw new Refused("invalid_input");
  const id = crypto.randomUUID();
  await tx`INSERT INTO iam.grants (id, group_id, permission_key, resource_id, kind, valid_from,
        valid_until, issued_by, reason, created_at)
      VALUES (${id}, ${groupId}, ${permission}, ${resourceId}, ${match.kind}, ${validFrom},
        ${validUntil ?? null}, ${actorId}, ${request.reason.trim() || null}, ${now})`;
  return { id, groupId, version };
};

/** Ends one named row of this group and leaves every other path alone. */
const revokeMembershipIn: Step<OnGroup & { membershipId: string }> = async (
  tx,
  now,
  _actorId,
  request,
) => {
  const { groupId, membershipId } = request;
  const version = await advance(tx, request);
  if (!isUuid(membershipId)) throw new Refused("not_found");
  const [ended] = await tx`UPDATE iam.memberships SET revoked_at = ${now}
      WHERE id = ${membershipId} AND group_id = ${groupId} AND revoked_at IS NULL RETURNING id`;
  if (!ended) throw new Refused("not_found");
  return { id: membershipId, groupId, version };
};

const revokeGrantIn: Step<OnGroup & { grantId: string }> = async (tx, now, _actorId, request) => {
  const { groupId, grantId } = request;
  const version = await advance(tx, request);
  if (!isUuid(grantId)) throw new Refused("not_found");
  const [ended] = await tx`UPDATE iam.grants SET revoked_at = ${now}
      WHERE id = ${grantId} AND group_id = ${groupId} AND revoked_at IS NULL RETURNING id`;
  if (!ended) throw new Refused("not_found");
  return { id: grantId, groupId, version };
};

interface Direct {
  principalId: string;
  reason: string;
  /** What it gives in words, for the audit log. */
  access: string[];
}
/** What one person gets by themselves: a group without a name that only they can be in. */
export async function giveDirectly(
  tx: Tx,
  now: Date,
  actorId: string,
  request: Direct & Window & { rights: (Window & { permission: string; resourceId: string })[] },
): Promise<void> {
  const { principalId, reason, access } = request;
  const groupId = crypto.randomUUID();
  await tx`INSERT INTO iam.groups (id, principal_id, created_at) VALUES (${groupId}, ${principalId}, ${now})`;
  const on = { groupId, reason, direct: true as const };
  let { version } = await addMembershipIn(tx, now, actorId, { ...request, ...on, version: 1 });
  for (const right of request.rights)
    ({ version } = await addGrantIn(tx, now, actorId, { ...right, ...on, version }));
  const actor = { kind: "principal", id: actorId } as const;
  const details = { group: groupId, access, reason };
  await audit(tx, { at: now, type: "access.given", actor, targetId: principalId, details });
}
export async function endDirectly(
  tx: Tx,
  now: Date,
  actorId: string,
  { principalId, reason, access, groupId, version }: Direct & OnGroup,
): Promise<void> {
  await archiveGroupIn(tx, now, actorId, { groupId, version, reason, direct: true });
  const actor = { kind: "principal", id: actorId } as const;
  const details = { group: groupId, access, reason };
  await audit(tx, { at: now, type: "access.ended", actor, targetId: principalId, details });
}

/** For the portal, which confirms, locks and checks the owner itself. */
export const groupSteps = {
  createGroup: within("group.created", createGroupIn),
  renameGroup: within("group.renamed", renameGroupIn),
  archiveGroup: within("group.archived", archiveGroupIn),
  addMembership: within("membership.added", addMembershipIn),
  addGrant: within("grant.added", addGrantIn),
  revokeMembership: within("membership.revoked", revokeMembershipIn),
  revokeGrant: within("grant.revoked", revokeGrantIn),
};
export const createGroup = online("group.created", createGroupIn);
export const renameGroup = online("group.renamed", renameGroupIn);
export const archiveGroup = online("group.archived", archiveGroupIn);
export const addMembership = online("membership.added", addMembershipIn);
export const addGrant = online("grant.added", addGrantIn);
export const revokeMembership = online("membership.revoked", revokeMembershipIn);
export const revokeGrant = online("grant.revoked", revokeGrantIn);
