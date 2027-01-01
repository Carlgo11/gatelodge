import { SQL } from "bun";
import { z } from "zod";
import { ADMIN_CLIENT, portalDigest, resolveUsable } from "./access.ts";
import { audit, auditRefusal, type EventType } from "./audit.ts";
import {
  cancelWithin,
  editWithin,
  eraseWithin,
  hadEnded,
  type Issued,
  inviteWithin,
  isEmail,
  normalizeEmail,
  reissueWithin,
  resetWithin,
} from "./enrollment.ts";
import { endDirectly, giveDirectly, groupSteps, POSTGRES_REFUSALS } from "./groups.ts";
import { uncounted } from "./metrics.ts";
import { findProof, useProof } from "./passkeys.ts";
import { isPlain } from "./plain.ts";
import {
  after,
  type Context,
  canonicalDigest,
  isUuid,
  lockAdministration,
  lockPrincipal,
  MINUTE,
  Refused,
  type Runtime,
  type Tx,
} from "./runtime.ts";
import {
  requirePasskey,
  requireSession,
  resumeWithin,
  signOutWithin,
  takeOutWithin,
} from "./sessions.ts";

/** Everything an owner changes in the portal is prepared, shown, confirmed with a passkey and then made. */
const CHANGE_LIFETIME = 5 * MINUTE;
/** Changes one portal session can leave waiting. */
const MAX_WAITING = 20;
/** Kinds of access one change can give. */
const MAX_RIGHTS = 40;

interface Made {
  targetId: string;
  /** Shown once. Never stored, so a lost one has to be replaced. */
  invitation?: Issued;
}
interface Kind<Request> {
  request: z.ZodType<Request>;
  /** Locked before the change, and always listed in what it would do. */
  person?: (request: Request) => string | undefined;
  /** Whoever the change creates, who is in no list before it. */
  creates?: true;
  /** The group whose members a change reaches. */
  group?: (request: Request) => string;
  /** The membership whose person a change reaches. */
  membership?: (request: Request) => string;
  /** Names of what the request points to, so that an owner confirms names and not identifiers. */
  about?: (tx: Tx, request: Request, now: Date) => Promise<Record<string, string>>;
  make(change: Making, request: Request): Promise<Made>;
}
interface Making {
  tx: Tx;
  runtime: Runtime;
  now: Date;
  open: Context["open"];
  actorId: string;
}
const kind = <Request>(definition: Kind<Request>) => definition as Kind<unknown>;

/** What is confirmed must be what it looks like. */
const text = (max: number) => z.string().trim().min(1).max(max).refine(isPlain);
const email = z
  .string()
  .max(254)
  .transform((value, ctx) => {
    try {
      return normalizeEmail(value);
    } catch {
      ctx.addIssue({ code: "custom", message: "not an address" });
      return z.NEVER;
    }
  })
  .refine(isEmail);

const id = z.string().refine(isUuid);
const moment = z.iso.datetime().transform((value) => new Date(value));
/** Nobody has to give one. */
const reason = z.string().trim().max(500).refine(isPlain).default("");
const label = text(100);
const base = { email, displayName: text(200) };
/** Leaving out the end is an error. Access without one has to be asked for with null. */
const period = { validFrom: moment.nullable(), validUntil: moment.nullable(), reason };
const window = (now: Date, request: { validFrom: Date | null; validUntil: Date | null }) => ({
  validFrom: request.validFrom ?? now,
  ...(request.validUntil ? { validUntil: request.validUntil } : {}),
});

type Named = { display_name: string; email: string };
const addressed = (person: Named) => `${person.display_name} <${person.email}>`;
const personName = async (tx: Tx, personId: string) => {
  const [row] = await tx<Named[]>`SELECT display_name, email FROM iam.principals
    WHERE id = ${personId} AND state <> 'removed'`;
  if (!row) throw new Refused("not_found");
  return addressed(row);
};
const groupName = async (tx: Tx, groupId: string) => {
  const [row] = await tx<{ label: string; version: number }[]>`SELECT label, version FROM iam.groups
    WHERE id = ${groupId} AND state = 'active' AND principal_id IS NULL`;
  if (!row) throw new Refused("not_found");
  return row;
};
/** What someone was given directly, which is a group that only they are in. */
const directly = async (
  tx: Tx,
  { principalId, groupId }: { principalId: string; groupId: string },
) => {
  const [row] = await tx<({ version: number } & Span)[]>`
    SELECT k.version, m.valid_from, m.valid_until FROM iam.groups k JOIN iam.memberships m ON m.group_id = k.id
    WHERE k.id = ${groupId} AND k.principal_id = ${principalId} AND k.state = 'active' AND m.revoked_at IS NULL`;
  if (!row) throw new Refused("not_found");
  const given = await tx<
    z.infer<typeof rights>
  >`SELECT resource_id AS "resourceId", permission_key AS permission
    FROM iam.grants WHERE group_id = ${groupId} AND revoked_at IS NULL`;
  return { ...row, access: await rightNames(tx, [...given]) };
};
const minute = (at: string) => {
  const [day, time = ""] = new Date(at).toISOString().split("T");
  return `${day} ${time.slice(0, time.slice(6, 8) === "00" ? 5 : 8)} UTC`;
};
/** Two of the same can differ only in this. */
type Span = { valid_from: Date; valid_until: Date | null };
const spanOf = ({ valid_from: from, valid_until: until }: Span) =>
  `from ${minute(from.toISOString())}${until ? ` until ${minute(until.toISOString())}` : ", no end date"}`;
type RightRow = { app: string; kind: string; resource: string; action: string };
const rightName = (row: RightRow) =>
  row.kind === "application" ? row.app : `${row.app}, ${row.resource}: ${row.action}`;

/** A change to one person that takes a reason. */
const onPerson = (
  act: (
    tx: Tx,
    runtime: Runtime,
    actorId: string,
    request: { principalId: string; reason: string },
  ) => Promise<Issued> | Promise<void>,
  also: (tx: Tx, principalId: string) => Promise<Record<string, string>> = async () => ({}),
) =>
  kind({
    request: z.strictObject({ principalId: id, reason }),
    person: (request) => request.principalId,
    about: async (tx, { principalId }) => ({
      person: await personName(tx, principalId),
      ...(await also(tx, principalId)),
    }),
    async make({ tx, runtime, actorId }, request) {
      const issued = await act(tx, runtime, actorId, request);
      return { targetId: request.principalId, ...(issued ? { invitation: issued } : {}) };
    },
  });
const onInvitation = (act: typeof reissueWithin | typeof cancelWithin) =>
  kind({
    request: z.strictObject({ principalId: id }),
    person: (request) => request.principalId,
    about: async (tx, request) => ({ person: await personName(tx, request.principalId) }),
    async make({ tx, runtime, actorId }, { principalId }) {
      const issued = await act(tx, runtime, actorId, principalId);
      return { targetId: principalId, ...(issued ? { invitation: issued } : {}) };
    },
  });
/** The version was read under the same lock, so it cannot be stale. The preview stands in for it. */
const onGroup = async (tx: Tx, request: { groupId: string; reason: string }) => ({
  groupId: request.groupId,
  version: (await groupName(tx, request.groupId)).version,
  reason: request.reason,
});

const rights = z.array(z.strictObject({ permission: z.string().max(130), resourceId: id }));
type Given = (z.infer<typeof rights>[number] & Partial<Until>)[];
type Until = { validFrom: Date | null; validUntil: Date | null };
/**
 * What is asked for, and opening the application for whatever part of that time the group doesn't
 * open it yet, because nothing inside an application works without it.
 */
async function withAdmission(
  tx: Tx,
  now: Date,
  groupId: string | null,
  request: Until & { rights: Given },
): Promise<Given> {
  const asked = request.rights;
  const ids = tx.array(
    asked.map((right) => right.resourceId),
    "uuid",
  );
  const doors = await tx<z.infer<typeof rights>>`
    SELECT DISTINCT own.id AS "resourceId", p.key AS permission
    FROM iam.resources r JOIN iam.resources own ON own.application_id = r.application_id AND own.kind = 'application'
    JOIN iam.permissions p ON p.kind = 'application'
    WHERE r.id = ANY(${ids}) AND own.id <> ALL(${ids}) ORDER BY own.id`;
  const opens = await tx<{ resource_id: string; valid_from: Date; valid_until: Date | null }[]>`
    SELECT resource_id, valid_from, valid_until FROM iam.grants
    WHERE group_id = ${groupId}::uuid AND permission_key = 'application.open' AND revoked_at IS NULL
      AND (valid_until IS NULL OR valid_until > ${now}) ORDER BY valid_from`;
  const from = (request.validFrom ?? now).toISOString();
  const wanted: Period = [from, request.validUntil?.toISOString() ?? null];
  const missing = doors.flatMap((door) => {
    const open = opens
      .filter((grant) => grant.resource_id === door.resourceId)
      .map(
        (grant): Period => [
          grant.valid_from.toISOString(),
          grant.valid_until?.toISOString() ?? null,
        ],
      );
    return split([wanted], open).outside.map(([start, end]) => ({
      ...door,
      validFrom: start ? new Date(start) : now,
      validUntil: end ? new Date(end) : null,
    }));
  });
  return [...missing, ...asked];
}
/** One line for each, in the order of the catalog, whose names can't contain a line break. */
async function rightNames(tx: Tx, given: Given): Promise<string> {
  const wanted = new Set(given.map((right) => `${right.resourceId} ${right.permission}`));
  const names = [...(await namesOfRights(tx))].filter(([key]) => wanted.has(key));
  if (names.length < wanted.size) throw new Refused("invalid_input");
  return names.map(([, name]) => name).join("\n");
}
/** Gives a group each of these. Every one counts and is recorded as a change of its own. */
async function giveAll(
  { tx, now, actorId }: Making,
  request: Until & { groupId: string; reason: string },
  given: Given,
) {
  const ids = new Map<string, string>();
  for (const right of given) {
    const step = {
      ...(await onGroup(tx, request)),
      ...window(now, { ...request, ...right }),
      permission: right.permission,
      resourceId: right.resourceId,
    };
    const { id } = await groupSteps.addGrant(tx, now, actorId, step);
    ids.set(`${right.resourceId} ${right.permission}`, id);
  }
  return ids;
}

/** Some applications find accounts by address. Whoever gets one that was used gets that account too. */
async function addressNotes(tx: Tx, email: string): Promise<Record<string, string>> {
  const receivers: { name: string }[] = await tx`SELECT name FROM iam.applications
    WHERE removed_at IS NULL AND jsonb_exists(claims, 'email') ORDER BY lower(name), id`;
  if (receivers.length === 0) return {};
  const [before] = await tx`SELECT 1 FROM iam.principals
    WHERE lower(email) = lower(${email}) AND state = 'removed'`;
  return {
    receivers: receivers.map(({ name }) => name).join("\n"),
    ...(before
      ? { usedBefore: "By someone who was removed. An application may open their account" }
      : {}),
  };
}

const KINDS = {
  "person.invite": kind({
    request: z.discriminatedUnion("kind", [
      z.strictObject({ ...base, kind: z.literal("member"), groupId: id.optional() }),
      z.strictObject({
        ...base,
        kind: z.literal("sponsored_guest"),
        sponsorId: id,
        expiresAt: moment,
        groupId: id.optional(),
      }),
    ]),
    creates: true,
    about: async (tx, request): Promise<Record<string, string>> => ({
      ...(request.kind === "sponsored_guest"
        ? { sponsor: await personName(tx, request.sponsorId) }
        : {}),
      ...(request.groupId
        ? {
            group: (await groupName(tx, request.groupId)).label,
            membership: request.kind === "member" ? "No end date" : "Until the account ends",
          }
        : {}),
      ...(await addressNotes(tx, request.email)),
    }),
    async make({ tx, now, runtime, actorId }, { groupId, ...person }) {
      const invitation = await inviteWithin(tx, runtime, actorId, person);
      const { principalId } = invitation;
      if (groupId) {
        const on = await onGroup(tx, { groupId, reason: "Added with the invitation" });
        // A guest is in it for as long as the account lasts.
        const until = person.kind === "sponsored_guest" ? { validUntil: person.expiresAt } : {};
        const step = { ...on, validFrom: now, ...until, principalId };
        await groupSteps.addMembership(tx, now, actorId, step);
      }
      return { targetId: principalId, invitation };
    },
  }),
  "person.edit": kind({
    request: z.strictObject({
      principalId: id,
      ...base,
      reason,
      sponsorId: id.optional(),
      expiresAt: moment.optional(),
    }),
    person: (request) => request.principalId,
    // Both the old and the new value, so that it goes stale if someone else changes them first.
    async about(tx, request, now) {
      const [was] = await tx<
        (Named & { state: string; sponsor_id: string | null; expires_at: Date | null })[]
      >`
        SELECT display_name, email, state, sponsor_id, expires_at FROM iam.principals
        WHERE id = ${request.principalId} AND state <> 'removed'`;
      if (!was) throw new Refused("not_found");
      const about: Record<string, string> = { person: addressed(was) };
      const compare = (name: string, before: string, after: string) => {
        if (before !== after) about[name] = `${after}, was ${before}`;
      };
      compare("name", was.display_name, request.displayName);
      compare("address", was.email, request.email);
      if (about.address) Object.assign(about, await addressNotes(tx, request.email));
      if (request.sponsorId && was.sponsor_id && request.sponsorId !== was.sponsor_id) {
        // The old one may have been removed, which can be why there is a new one.
        const [old] = await tx<[Named]>`
          SELECT display_name, email FROM iam.principals WHERE id = ${was.sponsor_id}`;
        about.sponsor = `${await personName(tx, request.sponsorId)}, was ${addressed(old)}`;
      }
      if (request.expiresAt && was.expires_at)
        compare(
          "ends",
          minute(was.expires_at.toISOString()),
          minute(request.expiresAt.toISOString()),
        );
      const ended = await hadEnded(tx, was, now);
      if (was.state !== "pending") {
        if (ended) about.signIns = "end";
      } else {
        // Someone who used their code has only this session to finish with.
        const [begun] = await tx`SELECT 1 FROM iam.sessions
          WHERE principal_id = ${request.principalId} AND revoked_at IS NULL`;
        if (about.address || about.sponsor || about.ends || (ended && begun))
          about.setup = "Ends. They need a new invitation";
      }
      return about;
    },
    async make({ tx, now, actorId }, request) {
      await editWithin(tx, now, actorId, request);
      return { targetId: request.principalId };
    },
  }),
  "person.reinvite": onInvitation(reissueWithin),
  "person.cancel_invitation": onInvitation(cancelWithin),
  "person.wipe": onPerson(
    (tx, runtime, actorId, request) =>
      resetWithin(tx, runtime, actorId, request.principalId, request.reason),
    async (tx, principalId): Promise<Record<string, string>> => {
      const [held] = await tx`SELECT 1 FROM iam.principals
        WHERE id = ${principalId} AND state = 'suspended'`;
      return held ? { suspension: "ends" } : {};
    },
  ),
  "person.suspend": onPerson((tx, runtime, actorId, { principalId, reason }) =>
    takeOutWithin(tx, runtime.now(), actorId, principalId, "suspended", reason),
  ),
  "person.remove": onPerson((tx, runtime, actorId, { principalId, reason }) =>
    takeOutWithin(tx, runtime.now(), actorId, principalId, "removed", reason),
  ),
  "person.erase": kind({
    request: z.strictObject({ principalId: id }),
    person: (request) => request.principalId,
    async make({ tx, now, actorId }, { principalId }) {
      await eraseWithin(tx, now, actorId, principalId);
      return { targetId: principalId };
    },
  }),
  "person.resume": onPerson((tx, runtime, actorId, { principalId, reason }) =>
    resumeWithin(tx, runtime.now(), actorId, principalId, reason),
  ),
  "person.sign_out": onPerson((tx, runtime, actorId, { principalId, reason }) =>
    signOutWithin(tx, runtime.now(), actorId, principalId, reason),
  ),
  "access.give": kind({
    request: z.strictObject({ principalId: id, rights: rights.min(1).max(MAX_RIGHTS), ...period }),
    person: (request) => request.principalId,
    about: async (tx, request, now) => ({
      access: await rightNames(tx, await withAdmission(tx, now, null, request)),
      person: await personName(tx, request.principalId),
    }),
    async make({ tx, now, actorId }, request) {
      const { principalId } = request;
      const given = await withAdmission(tx, now, null, request);
      const ids = tx.array(
        given.map((right) => right.resourceId),
        "uuid",
      );
      // One for each application, so that each can end alone.
      const applications = await tx<{ resources: string[] }[]>`
        SELECT array_agg(id::text) AS resources FROM iam.resources WHERE id = ANY(${ids}) GROUP BY application_id`;
      for (const { resources } of applications) {
        const inside = given.filter((right) => resources.includes(right.resourceId));
        await giveDirectly(tx, now, actorId, {
          ...window(now, request),
          principalId,
          reason: request.reason,
          access: (await rightNames(tx, inside)).split("\n"),
          rights: inside.map(({ permission, resourceId, ...part }) => ({
            ...{ permission, resourceId },
            ...window(now, { ...request, ...part }),
          })),
        });
      }
      return { targetId: principalId };
    },
  }),
  "access.end": kind({
    request: z.strictObject({ principalId: id, groupId: id, reason }),
    person: (request) => request.principalId,
    async about(tx, request) {
      const { access, ...span } = await directly(tx, request);
      return { person: await personName(tx, request.principalId), access, period: spanOf(span) };
    },
    async make({ tx, now, actorId }, request) {
      const { access, version } = await directly(tx, request);
      await endDirectly(tx, now, actorId, { ...request, version, access: access.split("\n") });
      return { targetId: request.principalId };
    },
  }),
  "group.create": kind({
    // Empty, or with what it gives and the first person in it, so that one confirmation is enough.
    request: z.union([
      z.strictObject({ label }),
      z.strictObject({
        label,
        rights: rights.max(MAX_RIGHTS),
        principalId: id.optional(),
        ...period,
      }),
    ]),
    person: (request) => ("rights" in request ? request.principalId : undefined),
    async about(tx, request, now) {
      const about: Record<string, string> = {};
      if (!("rights" in request)) return about;
      if (request.rights.length > 0)
        about.access = await rightNames(tx, await withAdmission(tx, now, null, request));
      if (request.principalId) about.person = await personName(tx, request.principalId);
      return about;
    },
    async make(making, request) {
      const { tx, now, actorId } = making;
      const { label } = request;
      const { id: groupId } = await groupSteps.createGroup(tx, now, actorId, {
        label,
        ...("reason" in request ? { reason: request.reason } : {}),
      });
      if (!("rights" in request)) return { targetId: groupId };
      const { principalId } = request;
      const given = await withAdmission(tx, now, groupId, request);
      await giveAll(making, { ...request, groupId }, given);
      if (principalId) {
        const on = await onGroup(tx, { groupId, reason: request.reason });
        const step = { ...on, ...window(now, request), principalId };
        await groupSteps.addMembership(tx, now, actorId, step);
      }
      return { targetId: groupId };
    },
  }),
  "group.rename": kind({
    request: z.strictObject({ groupId: id, label, reason }),
    about: async (tx, request) => ({ group: (await groupName(tx, request.groupId)).label }),
    async make({ tx, now, actorId }, request) {
      const step = { ...(await onGroup(tx, request)), label: request.label };
      return { targetId: (await groupSteps.renameGroup(tx, now, actorId, step)).id };
    },
  }),
  "group.archive": kind({
    request: z.strictObject({ groupId: id, reason }),
    group: (request) => request.groupId,
    about: async (tx, request) => ({ group: (await groupName(tx, request.groupId)).label }),
    async make({ tx, now, actorId }, request) {
      const step = await onGroup(tx, request);
      return { targetId: (await groupSteps.archiveGroup(tx, now, actorId, step)).id };
    },
  }),
  "membership.add": kind({
    request: z.strictObject({ groupId: id, principalId: id, ...period }),
    person: (request) => request.principalId,
    about: async (tx, request) => ({
      group: (await groupName(tx, request.groupId)).label,
      person: await personName(tx, request.principalId),
    }),
    async make({ tx, now, actorId }, request) {
      const { principalId } = request;
      const step = { ...(await onGroup(tx, request)), ...window(now, request), principalId };
      return { targetId: (await groupSteps.addMembership(tx, now, actorId, step)).id };
    },
  }),
  "membership.end": kind({
    request: z.strictObject({ groupId: id, membershipId: id, reason }),
    membership: (request) => request.membershipId,
    async about(tx, request) {
      const { label: group } = await groupName(tx, request.groupId);
      const [row] = await tx<({ principal_id: string } & Span)[]>`
        SELECT principal_id, valid_from, valid_until FROM iam.memberships WHERE id = ${request.membershipId} AND group_id = ${request.groupId} AND revoked_at IS NULL`;
      if (!row) throw new Refused("not_found");
      return { group, person: await personName(tx, row.principal_id), period: spanOf(row) };
    },
    async make({ tx, now, actorId }, request) {
      const { membershipId } = request;
      const step = { ...(await onGroup(tx, request)), membershipId };
      return { targetId: (await groupSteps.revokeMembership(tx, now, actorId, step)).id };
    },
  }),
  "grant.add": kind({
    request: z.strictObject({ groupId: id, rights: rights.min(1).max(MAX_RIGHTS), ...period }),
    group: (request) => request.groupId,
    async about(tx, request, now) {
      const { label: group } = await groupName(tx, request.groupId);
      const given = await withAdmission(tx, now, request.groupId, request);
      return { group, access: await rightNames(tx, given) };
    },
    async make(making, request) {
      const given = await withAdmission(making.tx, making.now, request.groupId, request);
      const ids = await giveAll(making, request, given);
      const [first] = request.rights;
      return { targetId: ids.get(`${first?.resourceId} ${first?.permission}`) ?? request.groupId };
    },
  }),
  "grant.end": kind({
    request: z.strictObject({ groupId: id, grantId: id, reason }),
    group: (request) => request.groupId,
    async about(tx, request) {
      const { label: group } = await groupName(tx, request.groupId);
      const [row] = await tx<(RightRow & Span)[]>`
        SELECT g.valid_from, g.valid_until, iam.application_label(a.id) AS app, r.kind, iam.resource_label(r.id) AS resource, p.action
        FROM iam.grants g JOIN iam.resources r ON r.id = g.resource_id
        JOIN iam.applications a ON a.id = r.application_id JOIN iam.permissions p ON p.key = g.permission_key
        WHERE g.id = ${request.grantId} AND g.group_id = ${request.groupId} AND g.revoked_at IS NULL`;
      if (!row) throw new Refused("not_found");
      return { group, access: rightName(row), period: spanOf(row) };
    },
    async make({ tx, now, actorId }, request) {
      const step = { ...(await onGroup(tx, request)), grantId: request.grantId };
      return { targetId: (await groupSteps.revokeGrant(tx, now, actorId, step)).id };
    },
  }),
} satisfies Record<string, Kind<unknown>>;
export type ChangeType = keyof typeof KINDS;
const isChangeType = (type: string): type is ChangeType => Object.hasOwn(KINDS, type);
function kindOf(type: string): { type: ChangeType; definition: Kind<unknown> } {
  if (!isChangeType(type)) throw new Refused("invalid_input");
  return { type, definition: KINDS[type] };
}

export interface PersonEffect {
  person: string;
  gains: string[];
  loses: string[];
  keeps: string[];
  joins: string[];
  leaves: string[];
  /** What starts later or waits for something, with from when or for what. Never left out. */
  willGain: string[];
  willLose: string[];
  /** Later access that this does not touch. */
  stillGets: string[];
}
interface Effects {
  about: Record<string, string>;
  /** Everyone whose access or groups change, up to a page of them. */
  people: PersonEffect[];
  others: number;
  /** Every line that applies to any of those others, so that nothing is only counted. */
  rest: Pick<PersonEffect, "gains" | "loses" | "willGain" | "willLose">;
  /** Covers those who are only counted too. */
  digest: string;
}
const SHOWN = 30;

const WAITING: Record<string, string> = {
  setup: "they have set up their account",
  suspended: "their suspension ends",
  sponsor: "their sponsor is active",
  application: "the application is turned on",
  device: "device checks exist",
};

/** From when until when. No start means now, which is another time once the change is made. */
export type Period = [from: string | null, until: string | null];
interface Entitlement {
  periods: Period[];
  /** What has to happen first. Nothing means that it works in those periods. */
  waiting: string[];
}
/** By identifiers, because names need not be unique. */
type Entitled = Map<string, Entitlement>;
const NOTHING: Entitled = new Map();
interface Standing {
  person: string;
  /** Shared by everyone who has exactly the same. */
  entitled: Entitled;
  /** By membership. */
  groups: Map<string, string>;
}
/**
 * What the groups give these people from now on, before a policy adds its conditions. Most people in
 * a group have the same, so the database puts them together, and each kind is handled only once.
 */
async function snapshot(
  { tx, now, open }: Making,
  people: string[],
): Promise<Map<string, Standing>> {
  const ids = tx.array(people, "uuid");
  const rows = await tx<(Named & { id: string })[]>`
    SELECT id, display_name, email FROM iam.principals WHERE id = ANY(${ids})
    ORDER BY lower(display_name), id`;
  const found = new Map<string, Standing>(
    rows.map((row) => [row.id, { person: addressed(row), entitled: NOTHING, groups: new Map() }]),
  );
  const alike = await tx<{ people: string[]; entitled: Record<string, Entitlement> }[]>`
    WITH rights AS MATERIALIZED (
      SELECT p.principal_id, p.resource_id, p.permission_key, p.periods, p.waiting
        -- The function knows only what the database says.
        || CASE WHEN a.enabled AND a.client_id <> ALL(${tx.array([...open], "text")})
          THEN '{application}'::text[] ELSE '{}' END AS waiting
      FROM iam.access_periods(${ids}, ${now}) p JOIN iam.applications a ON a.id = p.application_id),
    each AS (
      SELECT principal_id, string_agg(resource_id || ' ' || permission_key || waiting::text || periods::text, ';'
        ORDER BY resource_id, permission_key) AS pattern FROM rights GROUP BY principal_id),
    kinds AS (SELECT array_agg(principal_id::text) AS people, min(principal_id::text)::uuid AS one
      FROM each GROUP BY pattern)
    SELECT k.people, jsonb_object_agg(r.resource_id || ' ' || r.permission_key, jsonb_build_object(
      'waiting', r.waiting, 'periods', (
        SELECT jsonb_agg(jsonb_build_array(CASE WHEN lower(x) > ${now} THEN lower(x) END, upper(x)) ORDER BY x)
        FROM unnest(r.periods) x))) AS entitled
    FROM kinds k JOIN rights r ON r.principal_id = k.one GROUP BY k.one, k.people`;
  for (const { entitled, people: those } of alike) {
    const shared: Entitled = new Map(Object.entries(entitled));
    for (const id of those) {
      const standing = found.get(id);
      if (standing) standing.entitled = shared;
    }
  }
  const groups = await tx<{ id: string; principal_id: string; valid_from: Date; label: string }[]>`
    SELECT m.id, m.principal_id, m.valid_from, k.label FROM iam.memberships m
    JOIN iam.groups k ON k.id = m.group_id AND k.principal_id IS NULL
    WHERE m.principal_id = ANY(${ids}) AND m.revoked_at IS NULL
      AND (m.valid_until IS NULL OR m.valid_until > ${now}) ORDER BY k.label, m.valid_from, m.id`;
  for (const { id, principal_id: person, valid_from: from, label } of groups)
    found
      .get(person)
      ?.groups.set(id, from > now ? `${label} from ${minute(from.toISOString())}` : label);
  return found;
}

/** What every right is called, in the order it is listed. Asked once, not for every person. */
async function namesOfRights(tx: Tx): Promise<Map<string, string>> {
  const rows = await tx<(RightRow & { id: string; key: string })[]>`
    SELECT r.id, p.key, r.kind, p.action,
      iam.application_label(r.application_id) AS app, iam.resource_label(r.id) AS resource
    FROM iam.resources r JOIN iam.permissions p ON p.kind = r.kind
    ORDER BY app, r.kind <> 'application', resource, p.action, r.id`;
  return new Map(rows.map((row) => [`${row.id} ${row.key}`, rightName(row)]));
}

const START = Number.NEGATIVE_INFINITY;
const END = Number.POSITIVE_INFINITY;
const startOf = ([from]: Period) => (from ? Date.parse(from) : START);
const endOf = ([, until]: Period) => (until ? Date.parse(until) : END);
/** The parts of these periods that lie inside, or outside, the others. All are apart and in order. */
export function split(
  periods: Period[],
  others: Period[],
): { inside: Period[]; outside: Period[] } {
  const inside: Period[] = [];
  const outside: Period[] = [];
  for (const period of periods) {
    let rest: Period | null = period;
    for (const other of others) {
      if (!rest || endOf(other) <= startOf(rest) || startOf(other) >= endOf(rest)) continue;
      if (startOf(other) > startOf(rest)) outside.push([rest[0], other[0]]);
      const from: string | null = startOf(other) > startOf(rest) ? other[0] : rest[0];
      const ends: boolean = endOf(other) < endOf(rest);
      inside.push([from, ends ? other[1] : rest[1]]);
      rest = ends ? [other[1], rest[1]] : null;
    }
    if (rest) outside.push(rest);
  }
  return { inside, outside };
}

/** The difference in what someone may do, in lines an owner can check. */
function compare(names: Map<string, string>, was: Entitled, is: Entitled) {
  const lines: Lines = {
    gains: [],
    loses: [],
    keeps: [],
    willGain: [],
    willLose: [],
    stillGets: [],
  };
  for (const [key, name] of names) compareRight(lines, name, was.get(key), is.get(key));
  return lines;
}
type Lines = Omit<PersonEffect, "person" | "joins" | "leaves">;
function compareRight(lines: Lines, name: string, before?: Entitlement, after?: Entitlement) {
  const add = (now: string[], later: string[], { waiting }: Entitlement, all: Period[]) => {
    for (const [from, until] of all) {
      const line = `${name}${from ? ` from ${minute(from)}` : ""}${until ? ` until ${minute(until)}` : ""}`;
      const once = waiting.map((what) => WAITING[what] ?? what).join(" and ");
      if (from || once) later.push(line + (once ? `, once ${once}` : ""));
      else now.push(line);
    }
  };
  const had = before?.periods ?? [];
  const has = after?.periods ?? [];
  if (before && after && before.waiting.join() !== after.waiting.join()) {
    // The same periods are worth something else now. What waited and still does is no loss.
    const lost = before.waiting.length === 0 ? had : split(had, has).outside;
    add(lines.loses, lines.willLose, before, lost);
    add(lines.gains, lines.willGain, after, has);
    return;
  }
  if (before) {
    const { inside, outside } = split(had, has);
    add(lines.loses, lines.willLose, before, outside);
    add(lines.keeps, lines.stillGets, before, inside);
  }
  if (after) add(lines.gains, lines.willGain, after, split(has, had).outside);
}

/** Everyone a change can reach: who it names, their guests, and the members of the group it names. */
async function reached(
  tx: Tx,
  now: Date,
  of: { person?: string | undefined; group?: string | undefined; membership?: string | undefined },
): Promise<string[]> {
  const rows = await tx<{ id: string }[]>`
    SELECT principal_id AS id FROM iam.memberships
      WHERE (group_id = ${of.group ?? null}::uuid OR id = ${of.membership ?? null}::uuid)
      AND revoked_at IS NULL AND (valid_until IS NULL OR valid_until > ${now})
    UNION SELECT id FROM iam.principals WHERE state <> 'removed'
      AND (id = ${of.person ?? null}::uuid OR sponsor_id = ${of.person ?? null}::uuid)`;
  return rows.map((row) => row.id);
}

/** Makes the change and reports what became different. The caller decides whether that stays. */
async function makeAndCompare(
  definition: Kind<unknown>,
  change: Making,
  request: unknown,
): Promise<{ effects: Effects; made: Made }> {
  const { tx, now } = change;
  const about = (await definition.about?.(tx, request, now)) ?? {};
  const people = await reached(tx, now, {
    person: definition.person?.(request),
    group: definition.group?.(request),
    membership: definition.membership?.(request),
  });
  // Others wait for the locks this holds, for five seconds at most. Something far too large gives up.
  await tx`SET LOCAL statement_timeout = '3s'`;
  const before = await snapshot(change, people);
  const made = await definition.make(change, request);
  const after = await snapshot(change, definition.creates ? [...people, made.targetId] : people);
  const names = await namesOfRights(tx);
  /** The same for everyone who had and has exactly the same. */
  type Compared = { lines: Lines; digest: string };
  const compared = new Map<Entitled, Map<Entitled, Compared>>();
  const between = (was: Entitled, is: Entitled): Compared => {
    const known = compared.get(was) ?? new Map<Entitled, Compared>();
    compared.set(was, known);
    const result = known.get(is) ?? {
      lines: compare(names, was, is),
      digest: canonicalDigest([[...was].sort(), [...is].sort()]).toString("hex"),
    };
    known.set(is, result);
    return result;
  };
  const less = (from: Standing["groups"], what: Standing["groups"]) =>
    [...from].filter(([key]) => !what.has(key));
  const identified: unknown[] = [];
  const changed: PersonEffect[] = [];
  // Someone new had nothing. Their identifier differs between the trial run and the change itself.
  const created = definition.creates ? after.get(made.targetId) : undefined;
  const nobody: Standing = { person: created?.person ?? "", entitled: NOTHING, groups: new Map() };
  const all: [string, Standing, Standing | undefined][] = [...before].map(([id, was]) => [
    id,
    was,
    after.get(id),
  ]);
  if (created) all.push(["new", nobody, created]);
  for (const [id, was, is] of all) {
    const { lines, digest } = between(was.entitled, is?.entitled ?? NOTHING);
    const joins = less(is?.groups ?? new Map(), was.groups).map(([, label]) => label);
    const left = less(was.groups, is?.groups ?? new Map());
    const leaves = left.map(([, label]) => label);
    const { keeps: _, stillGets: __, ...different } = lines;
    if (Object.values({ ...different, joins, leaves }).every((part) => part.length === 0)) continue;
    changed.push({ person: was.person, ...lines, joins, leaves });
    // Identifiers too, because names can be the same. A new membership gets its own only when made.
    identified.push([id, was.person, digest, joins, left]);
  }
  const others = changed.slice(SHOWN);
  const every = (what: keyof Effects["rest"]) => [...new Set(others.flatMap((one) => one[what]))];
  const effects = {
    about,
    people: changed.slice(0, SHOWN),
    others: others.length,
    rest: {
      gains: every("gains"),
      loses: every("loses"),
      willGain: every("willGain"),
      willLose: every("willLose"),
    },
    digest: canonicalDigest(identified).toString("hex"),
  };
  return { effects, made };
}

/** Undoes the trial run and carries its result out. */
class Undo extends Error {
  constructor(readonly effects: Effects) {
    super("undo");
  }
}
/** What the change would do, by doing it and taking it back. */
async function preview(
  definition: Kind<unknown>,
  change: Making,
  request: unknown,
): Promise<Effects> {
  try {
    await change.tx.savepoint(async (inner) => {
      const { effects } = await uncounted(() =>
        makeAndCompare(definition, { ...change, tx: inner }, request),
      );
      throw new Undo(effects);
    });
  } catch (error) {
    if (error instanceof Undo) return error.effects;
    throw error;
  }
  throw new Error("The trial run was not undone");
}

/** In one order for everyone, so that two changes never wait for each other. */
async function lockPeople(tx: Tx, ids: string[]): Promise<void> {
  for (const id of [...new Set(ids)].sort()) await lockPrincipal(tx, id);
}
const asRefusal = (error: unknown) => {
  // Someone else was faster, or the database knows a rule the request breaks.
  const errno = error instanceof SQL.PostgresError ? (error.errno ?? "") : "";
  const code = ["57014", "55P03"].includes(errno) ? "too_slow" : POSTGRES_REFUSALS[errno];
  return code ? new Refused(code) : error;
};

export interface PreparedChange {
  id: string;
  type: ChangeType;
  request: unknown;
  effects: Effects;
  expiresAt: Date;
}

/**
 * Runs what a portal session has to be live for. If the session is over, or its owner no longer is one,
 * the refusal goes on their record. A secret that was never a session only reaches the service log, or
 * anyone could fill the audit log and hide the others.
 */
export async function onRecord<T>(
  context: Context,
  reference: string,
  event: { type: EventType; change?: string | undefined },
  action: () => Promise<T>,
): Promise<T> {
  const [known] = await context.sql<{ principal_id: string }[]>`
    SELECT r.principal_id FROM iam.rp_sessions r
    JOIN iam.applications a ON a.id = r.application_id
    WHERE a.client_id = ${ADMIN_CLIENT} AND r.digest = ${portalDigest(reference)}`;
  if (!known) return action();
  const details = event.change && isUuid(event.change) ? { change: event.change } : {};
  const actor = { kind: "principal", id: known.principal_id } as const;
  return auditRefusal(context, { type: event.type, actor, details }, action);
}
const admitted = (
  context: Context,
  reference: string,
  event: { type: EventType; change?: string | undefined },
) =>
  onRecord(context, reference, event, () =>
    resolveUsable(context.sql, context.runtime.now(), context.open, ADMIN_CLIENT, reference),
  );

/** Checks a change and keeps it until the owner has confirmed exactly that. Changes nothing yet. */
export async function prepareChange(
  context: Context,
  reference: string,
  asked: string,
  input: unknown,
): Promise<PreparedChange> {
  const { sql, runtime } = context;
  const { principalId, sessionId } = await admitted(context, reference, {
    type: "change.prepared",
  });
  const actor = { kind: "principal", id: principalId } as const;
  return auditRefusal(context, { type: "change.prepared", actor }, async () => {
    // Only the SSO session this portal session came from can confirm. If it has ended for new
    // sign-ins, the owner has to sign in to the portal again first.
    const at = runtime.now();
    const [open] = await sql`SELECT 1 FROM iam.sessions
      WHERE id = ${sessionId} AND idle_expires_at > ${at} AND absolute_expires_at > ${at}`;
    if (!open) throw new Refused("proof_required");
    const { type, definition } = kindOf(asked);
    const parsed = definition.request.safeParse(input);
    if (!parsed.success) throw new Refused("invalid_input");
    const request = parsed.data;
    try {
      return await sql.begin(async (tx) => {
        // The trial run needs what the real one needs.
        await lockAdministration(tx);
        await lockPeople(tx, [principalId, definition.person?.(request) ?? principalId]);
        const now = runtime.now();
        const owner = await resolveUsable(tx, now, context.open, ADMIN_CLIENT, reference);
        const [waiting] = await tx<[{ changes: number }]>`
          SELECT count(*)::int AS changes FROM iam.changes
          WHERE rp_session_id = ${owner.id} AND applied_at IS NULL AND expires_at > ${now}`;
        if (waiting.changes >= MAX_WAITING) throw new Refused("too_many_operations");
        const making = { tx, runtime, now, open: context.open, actorId: principalId };
        const effects = await preview(definition, making, request);
        const id = crypto.randomUUID();
        const expiresAt = after(now, CHANGE_LIFETIME);
        const stored = JSON.stringify(request);
        await tx`INSERT INTO iam.changes (id, rp_session_id, type, request, effects, created_at, expires_at)
          VALUES (${id}, ${owner.id}, ${type}, ${stored}::text::jsonb,
            ${JSON.stringify(effects)}::text::jsonb, ${now}, ${expiresAt})`;
        return named(tx, { id, type, request: JSON.parse(stored), effects, expiresAt });
      });
    } catch (error) {
      throw asRefusal(error);
    }
  });
}

/** What an application asked the person to confirm, in the words of the catalog. */
export interface AskedOperation {
  clientId: string;
  application: string;
  resource: string;
  action: string;
  change: Record<string, string>;
  expiresAt: Date;
}
export async function describeOperation(
  context: Context,
  loginSession: string,
  id: string,
): Promise<AskedOperation> {
  const session = requirePasskey(await requireSession(context, loginSession, "login"));
  if (!isUuid(id)) throw new Refused("invalid_operation");
  const now = context.runtime.now();
  const [row] = await context.sql<AskedOperation[]>`
    SELECT a.client_id AS "clientId", a.name AS application,
      iam.resource_label(e.id) AS resource, p.action, o.change, o.expires_at AS "expiresAt" FROM iam.operations o
    JOIN iam.live_application_sessions(${now}) r ON r.id = o.rp_session_id
    JOIN iam.applications a ON a.id = r.application_id JOIN iam.resources e ON e.id = o.resource_id
    JOIN iam.permissions p ON p.key = o.permission_key
    WHERE a.enabled AND a.client_id = ANY(${context.sql.array([...context.open], "text")})
      AND o.id = ${id} AND r.session_id = ${session.id} AND o.applied_at IS NULL AND o.expires_at > ${now}`;
  if (!row) throw new Refused("invalid_operation");
  return { ...row };
}

/** An erasure is stored without the name, or the record of it would keep what it erases. */
async function named<Change extends Pick<PreparedChange, "type" | "request" | "effects">>(
  sql: SQL | Tx,
  change: Change,
): Promise<Change> {
  if (change.type !== "person.erase") return change;
  const { principalId } = KINDS["person.erase"].request.parse(change.request) as {
    principalId: string;
  };
  const [row] = await sql<Named[]>`SELECT display_name, email FROM iam.principals
    WHERE id = ${principalId}`;
  if (!row) throw new Refused("not_found");
  const effects = { ...change.effects, about: { person: addressed(row) } };
  return { ...change, effects };
}

/** One of the owner's own changes that has not been made, and whether a passkey confirmed it. */
export async function showChange(
  { sql, runtime, open }: Context,
  reference: string,
  id: string,
): Promise<PreparedChange & { confirmed: boolean }> {
  const now = runtime.now();
  const owner = await resolveUsable(sql, now, open, ADMIN_CLIENT, reference);
  if (!isUuid(id)) throw new Refused("not_found");
  const [row] = await sql<Omit<PreparedChange, "id">[]>`
    SELECT type, request, effects, expires_at AS "expiresAt" FROM iam.changes
    WHERE id = ${id} AND rp_session_id = ${owner.id} AND applied_at IS NULL AND expires_at > ${now}`;
  if (!row) throw new Refused("not_found");
  const confirmed = await findProof(sql, now, { id: owner.sessionId }, "operation", id).then(
    () => true,
    (error) => {
      if (error instanceof Refused) return false;
      throw error;
    },
  );
  return { id, ...(await named(sql, row)), confirmed };
}

/** What the confirmation page on the login site shows. Only in the session the change belongs to. */
export async function describeChange(
  context: Context,
  loginSession: string,
  id: string,
): Promise<PreparedChange> {
  const session = requirePasskey(await requireSession(context, loginSession, "login"));
  if (!isUuid(id)) throw new Refused("invalid_operation");
  const now = context.runtime.now();
  const [row] = await context.sql<Omit<PreparedChange, "id">[]>`
    SELECT c.type, c.request, c.effects, c.expires_at AS "expiresAt" FROM iam.changes c
    JOIN iam.live_application_sessions(${now}) r ON r.id = c.rp_session_id
    WHERE c.id = ${id} AND r.session_id = ${session.id} AND c.applied_at IS NULL AND c.expires_at > ${now}`;
  if (!row) throw new Refused("invalid_operation");
  return { id, ...(await named(context.sql, row)) };
}

const reasonOf = (request: unknown) =>
  typeof request === "object" && request && "reason" in request
    ? { reason: String(request.reason) }
    : {};

/** Makes one confirmed change, once, from the stored copy. The confirmation is spent with it. */
export async function applyChange(context: Context, reference: string, id: string): Promise<Made> {
  const { sql, runtime } = context;
  const { principalId } = await admitted(context, reference, {
    type: "change.applied",
    change: id,
  });
  const actor = { kind: "principal", id: principalId } as const;
  const about = isUuid(id) ? { details: { change: id } } : {};
  return auditRefusal(context, { type: "change.applied", actor, ...about }, async () => {
    if (!isUuid(id)) throw new Refused("invalid_operation");
    try {
      return await sql.begin(async (tx) => {
        await lockAdministration(tx);
        const [planned] = await tx<{ type: string; request: unknown }[]>`
          SELECT type, request FROM iam.changes WHERE id = ${id}`;
        if (!planned) throw new Refused("invalid_operation");
        const { definition } = kindOf(planned.type);
        const request = definition.request.parse(planned.request);
        await lockPeople(tx, [principalId, definition.person?.(request) ?? principalId]);
        // Every wait comes before the clock is read. An owner or session that ended does not count.
        const now = runtime.now();
        const owner = await resolveUsable(tx, now, context.open, ADMIN_CLIENT, reference);
        const [change] = await tx<{ type: ChangeType; effects: Effects }[]>`
          UPDATE iam.changes SET applied_at = ${now}
          WHERE id = ${id} AND rp_session_id = ${owner.id} AND applied_at IS NULL AND expires_at > ${now}
          RETURNING type, effects`;
        if (!change) throw new Refused("invalid_operation");
        const proof = await findProof(tx, now, { id: owner.sessionId }, "operation", id);
        await useProof(tx, now, proof.id);
        const making = { tx, runtime, now, open: context.open, actorId: principalId };
        const { effects, made } = await makeAndCompare(definition, making, request);
        if (!Bun.deepEquals(effects, change.effects)) throw new Refused("stale_version");
        await audit(tx, {
          at: now,
          type: "change.applied",
          actor,
          targetId: made.targetId,
          details: { change: id, kind: change.type, ...reasonOf(request) },
        });
        return made;
      });
    } catch (error) {
      throw asRefusal(error);
    }
  });
}
