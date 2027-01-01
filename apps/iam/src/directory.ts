import { SQL } from "bun";
import { ADMIN_CLIENT, type Reference, resolveUsable } from "./access.ts";
import type { Claims } from "./claims.ts";
import { compare, type readEntries } from "./registry.ts";
import { after, type Context, isUuid, MINUTE, Refused, type Tx } from "./runtime.ts";

/**
 * Everything the portal shows. Each read checks the session and ownership itself, in the same
 * snapshot as the answer, so no page can forget to. Nothing here decides access.
 */
const asOwner = <T>(
  { sql, runtime, open }: Context,
  reference: string,
  read: (tx: Tx, now: Date, owner: Reference) => Promise<T>,
): Promise<T> =>
  sql.begin("isolation level repeatable read read only", async (tx) => {
    const now = runtime.now();
    return read(tx, now, await resolveUsable(tx, now, open, ADMIN_CLIENT, reference));
  });
/** Whether the application "a" of a query works. The functions in the database can't see the settings. */
const opened = (tx: Tx, { open }: Context) =>
  tx`(a.enabled AND a.client_id = ANY(${tx.array([...open], "text")}))`;
const tooSlow = (error: unknown): never => {
  const stopped = error instanceof SQL.PostgresError && error.errno === "57014";
  throw stopped ? new Refused("too_slow") : error;
};
const known = (id: string) => {
  if (!isUuid(id)) throw new Refused("not_found");
  return id;
};

export const showNeeded = (context: Context, reference: string) =>
  asOwner(context, reference, async (tx) => {
    const [found] = await tx<[{ needed: number }]>`SELECT iam.needed_owner_keys()::int AS needed`;
    return found.needed;
  });
export interface Overview {
  at: Date;
  /** Passkeys of whoever asks, and how many an owner needs. */
  keys: number;
  needed: number;
  owners: number;
  /** Works, not messages. Of those that wait, the newest thousand messages are counted. */
  sent: { waiting: number; failed: number };
  /** Without the portal. */
  applications: { clientId: string; name: string; enabled: boolean }[];
  done: { application: boolean; group: boolean; person: boolean; session: boolean };
  recent: Pick<AuditRow, "type" | "at" | "actor" | "target" | "details">[];
}
/** Sign-outs that the issuer has not confirmed. Of those that wait, the newest thousand messages count. */
async function countSignOuts(tx: Tx): Promise<{ waiting: number; failed: number }> {
  const [sent] = await tx<[{ waiting: number; failed: number }]>`
    SELECT (SELECT count(DISTINCT (event_type, principal, work, created_at))::int FROM iam.deliveries
        WHERE failed_at IS NOT NULL) AS failed,
      -- Each is sent twice, and one of them is enough.
      (SELECT count(DISTINCT (event_type, principal, work, created_at))::int FROM (
          SELECT * FROM iam.deliveries WHERE NOT delivered AND failed_at IS NULL
            -- These are for much later, and nobody is signed in because of them.
            AND event_type <> 'consent.ended'
          ORDER BY created_at DESC LIMIT 1000) d
        WHERE NOT EXISTS (SELECT 1 FROM iam.deliveries s WHERE s.principal = d.principal
          AND s.created_at = d.created_at AND s.work = d.work AND s.delivered)) AS waiting`;
  return sent;
}
/** For the metrics, which belong to nobody. Says how many, and nothing about whom. */
export const signOutStates = (context: Context) =>
  context.sql.begin("read only", async (tx) => {
    await tx`SET LOCAL statement_timeout = '2s'`;
    return countSignOuts(tx);
  });
export const showOverview = (context: Context, reference: string): Promise<Overview> =>
  asOwner(context, reference, async (tx, now, { principalId }) => {
    await tx`SET LOCAL statement_timeout = '5s'`;
    const [facts] = await tx<[Pick<Overview, "keys" | "needed" | "owners" | "done">]>`
      SELECT iam.usable_keys(${principalId})::int AS keys, iam.needed_owner_keys()::int AS needed,
        (SELECT count(*)::int FROM iam.owners o JOIN iam.principals p ON p.id = o.principal_id
          WHERE p.state = 'active') AS owners,
        -- Also what is over, or a running installation would be new again.
        jsonb_build_object(
          'application', EXISTS (SELECT 1 FROM iam.applications
            WHERE client_id <> ${ADMIN_CLIENT}),
          'group', EXISTS (SELECT 1 FROM iam.grants g JOIN iam.resources r ON r.id = g.resource_id
            JOIN iam.groups k ON k.id = g.group_id AND k.principal_id IS NULL),
          'person', EXISTS (SELECT 1 FROM iam.principals p WHERE p.state <> 'pending' AND p.id <> ${principalId}
            AND EXISTS (SELECT 1 FROM iam.credentials c WHERE c.principal_id = p.id)),
          'session', EXISTS (SELECT 1 FROM iam.rp_sessions s JOIN iam.applications a ON a.id = s.application_id
            WHERE a.client_id <> ${ADMIN_CLIENT})) AS done`;
    const applications = await tx<Overview["applications"]>`
      SELECT a.client_id AS "clientId", a.name, ${opened(tx, context)} AS enabled FROM iam.applications a
      WHERE a.client_id <> ${ADMIN_CLIENT} AND a.removed_at IS NULL ORDER BY lower(a.name), a.client_id`;
    // Decisions can be very many, so this looks no further back than it can quickly.
    const recent = await tx<Overview["recent"]>`
      SELECT e.event_type AS type, e.occurred_at AS at, e.details,
        coalesce(actor.display_name, e.actor_kind) AS actor,
        coalesce(target.display_name, k.label, a.name, about.label, '') AS target
      FROM (SELECT * FROM iam.audit_events ORDER BY sequence DESC LIMIT 5000) e
      LEFT JOIN iam.principals actor ON actor.id = e.actor_id
      LEFT JOIN iam.principals target ON target.id = e.target_id
      LEFT JOIN iam.groups k ON k.id = e.target_id LEFT JOIN iam.applications a ON a.id = e.target_id
      LEFT JOIN iam.groups about ON about.id::text = e.details->>'group'
      WHERE e.outcome = 'success' AND e.event_type ~
        '^(application|grant|group|installation|invitation|membership|owner|principal|revocation)[.]|^access[.](given|ended)$'
      ORDER BY e.sequence DESC LIMIT 5`;
    return {
      ...facts,
      at: now,
      sent: await countSignOuts(tx),
      applications: [...applications],
      recent: [...recent],
    };
  }).catch(tooSlow);
export const showOwner = (context: Context, reference: string) =>
  asOwner(context, reference, async (tx, _now, { principalId }) => {
    const [owner] = await tx<[Portrait & { email: string }]>`
      SELECT id, display_name AS name, email FROM iam.principals WHERE id = ${principalId}`;
    return owner;
  });
export interface Portrait {
  id: string;
  name: string;
}

/** Longer lists are cut here. The page says how many there are. */
export const LISTED = 200;
/** People and groups come in pages of this many. */
export const PAGE = 50;
export const PERSON_STATES = [
  "active",
  "pending",
  "suspended",
  "recovering",
  "expired",
  "removed",
] as const;
export type PersonState = (typeof PERSON_STATES)[number];
export interface PersonRow {
  id: string;
  name: string;
  email: string;
  state: PersonState;
  guest: boolean;
  owner: boolean;
  /** How many they are in, or will be. */
  groups: number;
}
export interface Right {
  application: string;
  /** Empty for opening the application itself. */
  resource: string;
  action: string;
}
/** The same in the names that policies use. */
interface Named {
  clientId: string;
  kind: string;
  key: string;
}
/** One thing a policy is asked about. */
export type PolicyRight = Named & { action: string };
export interface Period {
  from: Date;
  until: Date | null;
}

/** With how many there are before the list is cut. */
type Counted<Row> = Row & { total: number };

export const listPeople = (
  context: Context,
  reference: string,
  {
    search = "",
    state,
    page = 1,
  }: { search?: string; state?: PersonState | undefined; page?: number } = {},
): Promise<{ people: PersonRow[]; total: number }> =>
  asOwner(context, reference, async (tx, now) => {
    const rows = await tx<Counted<PersonRow>[]>`
      SELECT p.id, p.display_name AS name, p.email, p.kind = 'sponsored_guest' AS guest, s.state,
        EXISTS (SELECT 1 FROM iam.owners o WHERE o.principal_id = p.id) AS owner,
        (SELECT count(DISTINCT m.group_id)::int FROM iam.memberships m
          JOIN iam.groups k ON k.id = m.group_id AND k.principal_id IS NULL WHERE m.principal_id = p.id
          AND m.revoked_at IS NULL AND (m.valid_until IS NULL OR m.valid_until > ${now})) AS groups,
        count(*) OVER ()::int AS total
      FROM iam.principals p CROSS JOIN LATERAL (SELECT
        CASE WHEN p.state <> 'removed' AND p.expires_at <= ${now} THEN 'expired' ELSE p.state END AS state) s
      WHERE CASE WHEN ${state ?? null}::text IS NULL THEN s.state <> 'removed' ELSE s.state = ${state ?? null}::text END
        AND (${search} = '' OR strpos(lower(p.display_name || ' ' || p.email), lower(${search})) > 0)
      ORDER BY lower(p.display_name), p.id LIMIT ${PAGE} OFFSET ${(page - 1) * PAGE}`;
    return {
      total: rows[0]?.total ?? 0,
      people: rows.map(({ total: _, ...row }) => row),
    };
  });

/** Everyone who can answer for a guest. Inviting one checks the same again. */
const possibleSponsors = async (tx: Tx, now: Date, search = ""): Promise<Sponsor[]> => [
  ...(await tx<Sponsor[]>`SELECT id, display_name AS name, email FROM iam.principals
    WHERE kind = 'member' AND state = 'active' AND (expires_at IS NULL OR expires_at > ${now})
      AND (${search} = '' OR strpos(lower(display_name || ' ' || email), lower(${search})) > 0)
    ORDER BY lower(display_name), id LIMIT ${LISTED + 1}`),
];
export type Sponsor = Pick<PersonRow, "id" | "name" | "email">;

const everyone = async (tx: Tx, search = ""): Promise<Sponsor[]> => [
  ...(await tx<Sponsor[]>`SELECT id, display_name AS name, email FROM iam.principals
    WHERE state <> 'removed'
      AND (${search} = '' OR strpos(lower(display_name || ' ' || email), lower(${search})) > 0)
    ORDER BY lower(display_name), id LIMIT ${LISTED + 1}`),
];
export type Giveable = Right & Named & { permission: string; resourceId: string };
/** Everything that could be granted, in one application or in all. */
const everyRight = async (tx: Tx, application?: string): Promise<Giveable[]> => [
  ...(await tx<Giveable[]>`
    SELECT iam.application_label(a.id) AS application, p.action, p.key AS permission, r.id AS "resourceId",
      a.client_id AS "clientId", r.kind, r.key,
      CASE WHEN r.kind = 'application' THEN '' ELSE iam.resource_label(r.id) END AS resource
    FROM iam.resources r JOIN iam.applications a ON a.id = r.application_id
    JOIN iam.permissions p ON p.kind = r.kind WHERE a.client_id <> ${ADMIN_CLIENT} AND a.removed_at IS NULL
      AND (${application ?? null}::uuid IS NULL OR a.id = ${application ?? null}::uuid)
    ORDER BY lower(a.name), r.kind <> 'application', r.label, p.action`),
];
export interface Choices {
  people: Sponsor[];
  sponsors: Sponsor[];
  /** With the names of the applications each gives something in. */
  groups: { id: string; label: string; gives: string[]; rights: PolicyRight[] }[];
  rights: Giveable[];
}
/** What the group "k" gives, now or later. */
const rightsOfGroup = (tx: Tx, now: Date) => tx`(
  SELECT coalesce(jsonb_agg(DISTINCT jsonb_build_object(
    'clientId', a.client_id, 'kind', r.kind, 'key', r.key, 'action', p.action)), '[]')
  FROM iam.grants g JOIN iam.resources r ON r.id = g.resource_id
  JOIN iam.applications a ON a.id = r.application_id JOIN iam.permissions p ON p.key = g.permission_key
  WHERE g.group_id = k.id AND g.revoked_at IS NULL AND (g.valid_until IS NULL OR g.valid_until > ${now}))`;
const everyGroup = async (tx: Tx, now: Date, search = ""): Promise<Choices["groups"]> => [
  ...(await tx<Choices["groups"]>`
    SELECT k.id, k.label, ARRAY(SELECT DISTINCT iam.application_label(r.application_id)
      FROM iam.grants g JOIN iam.resources r ON r.id = g.resource_id
      WHERE g.group_id = k.id AND g.revoked_at IS NULL
        AND (g.valid_until IS NULL OR g.valid_until > ${now}) ORDER BY 1) AS gives,
      ${rightsOfGroup(tx, now)} AS rights
    FROM iam.groups k WHERE k.state = 'active' AND k.principal_id IS NULL
      AND (${search} = '' OR strpos(lower(k.label), lower(${search})) > 0)
    ORDER BY lower(k.label), k.id LIMIT ${LISTED + 1}`),
];
/**
 * What the forms can offer. A list with more than LISTED entries is incomplete, and the rest has to
 * be searched for. Making a change checks everything again.
 */
export const listChoices = (context: Context, reference: string): Promise<Choices> =>
  asOwner(context, reference, async (tx, now) => ({
    people: await everyone(tx),
    sponsors: await possibleSponsors(tx, now),
    rights: await everyRight(tx),
    groups: await everyGroup(tx, now),
  }));

interface Choice {
  id: string;
  name: string;
  detail: string;
  /** Of a group. */
  rights?: PolicyRight[];
}
/** Those a form didn't list, by part of a name or address. */
export const findChoices = (
  context: Context,
  reference: string,
  kind: string,
  search: string,
): Promise<Choice[]> =>
  asOwner(context, reference, async (tx, now) => {
    const found = async (): Promise<Choice[]> => {
      if (kind === "groups")
        return (await everyGroup(tx, now, search)).map(({ id, label, gives, rights }) => ({
          id,
          name: label,
          detail: gives.join(", "),
          rights,
        }));
      if (kind !== "people" && kind !== "sponsors") throw new Refused("not_found");
      const people = kind === "people" ? everyone(tx, search) : possibleSponsors(tx, now, search);
      return (await people).map(({ id, name, email }) => ({ id, name, detail: email }));
    };
    return (await found()).slice(0, LISTED);
  });

interface Path {
  groupId: string;
  /** Given to this person alone, for a reason. Otherwise the group has a name. */
  direct: boolean;
  group: string | null;
  reason: string | null;
}
interface ApplicationAccess {
  clientId: string;
  name: string;
  /** What it learns about the person. */
  claims: Claims;
  /** What the person can do now. A policy may still ask for a new passkey check or refuse. */
  can: (Right & { until: Date | null })[];
  /** Every path that gives something, also if it has no effect now. */
  paths: (Right & Named & Period & Path)[];
  /** Why the paths are worth less than they say. Empty when nothing stands in the way. */
  blocked: string[];
}
export interface PersonDetail extends Omit<PersonRow, "groups"> {
  expiresAt: Date | null;
  sponsor: { id: string; name: string } | null;
  invitationUntil: Date | null;
  credentials: { label: string; kind: string; createdAt: Date; lastUsedAt: Date | null }[];
  memberships: ({ id: string; groupId: string; group: string; reason: string | null } & Period)[];
  /** Who could answer for this guest. Empty for a member. */
  sponsors: Sponsor[];
  access: ApplicationAccess[];
  sessions: { signedInAt: Date; until: Date; applications: string[] }[];
}

/** The database lets a guest, and only a guest, have a sponsor. */
type PersonFacts = Omit<PersonRow, "groups"> & {
  expires_at: Date | null;
  sponsor_live: boolean;
  invited: Date | null;
} & (
    | { guest: true; sponsor_id: string; sponsor: string; sponsor_email: string }
    | { guest: false; sponsor_id: null; sponsor: null; sponsor_email: null }
  );
type OfApplication = { application_id: string };

export const showPerson = (
  context: Context,
  reference: string,
  id: string,
): Promise<PersonDetail> =>
  asOwner(context, reference, async (tx, now) => {
    const [person] = await tx<PersonFacts[]>`
      SELECT p.id, p.display_name AS name, p.email, p.expires_at,
        p.kind = 'sponsored_guest' AS guest, p.sponsor_id, s.display_name AS sponsor, s.email AS sponsor_email,
        CASE WHEN p.state <> 'removed' AND p.expires_at <= ${now} THEN 'expired' ELSE p.state END AS state,
        s.id IS NULL OR (s.state = 'active' AND (s.expires_at IS NULL OR s.expires_at > ${now})) AS sponsor_live,
        EXISTS (SELECT 1 FROM iam.owners o WHERE o.principal_id = p.id) AS owner,
        (SELECT max(i.expires_at) FROM iam.invitations i WHERE i.principal_id = p.id
          AND i.redeemed_at IS NULL AND i.revoked_at IS NULL AND i.expires_at > ${now}) AS invited
      FROM iam.principals p LEFT JOIN iam.principals s ON s.id = p.sponsor_id WHERE p.id = ${known(id)}`;
    if (!person) throw new Refused("not_found");
    const credentials = await tx<PersonDetail["credentials"]>`
      SELECT label, kind, created_at AS "createdAt",
        last_used_at AS "lastUsedAt" FROM iam.credentials
      WHERE principal_id = ${id} AND revoked_at IS NULL ORDER BY created_at, id`;
    const memberships = await tx<PersonDetail["memberships"]>`
      SELECT m.id, k.id AS "groupId", k.label AS "group", m.reason,
        m.valid_from AS "from", m.valid_until AS until
      FROM iam.memberships m JOIN iam.groups k ON k.id = m.group_id AND k.principal_id IS NULL
      WHERE m.principal_id = ${id} AND m.revoked_at IS NULL
        AND (m.valid_until IS NULL OR m.valid_until > ${now}) ORDER BY lower(k.label), m.valid_from`;
    const sponsors = person.guest ? await possibleSponsors(tx, now) : [];
    if (person.guest && person.sponsor_live && !sponsors.some(({ id }) => id === person.sponsor_id))
      sponsors.unshift({
        id: person.sponsor_id,
        name: person.sponsor,
        email: person.sponsor_email,
      });
    const applications = await tx<
      {
        id: string;
        clientId: string;
        name: string;
        enabled: boolean;
        portal: boolean;
        device: boolean;
        claims: Claims;
      }[]
    >`
      SELECT id, client_id AS "clientId", iam.application_label(id) AS name, ${opened(tx, context)} AS enabled, client_id = ${ADMIN_CLIENT} AS portal,
        requires_device_evidence AS device, claims FROM iam.applications a ORDER BY lower(name)`;
    const can = await tx<(ApplicationAccess["can"][number] & OfApplication)[]>`
      SELECT e.application_id, iam.application_label(a.id) AS application, e.valid_until AS until, p.action,
        CASE WHEN r.kind = 'application' THEN '' ELSE iam.resource_label(r.id) END AS resource
      FROM iam.effective_rights(${now}) e JOIN iam.resources r ON r.id = e.resource_id
      JOIN iam.applications a ON a.id = e.application_id JOIN iam.permissions p ON p.key = e.permission_key
      WHERE e.principal_id = ${id} AND ${opened(tx, context)} ORDER BY r.kind <> 'application', r.label, p.action`;
    // Later ones too, so an owner sees why someone has no access yet.
    const paths = await tx<(ApplicationAccess["paths"][number] & OfApplication)[]>`
      SELECT r.application_id, iam.application_label(a.id) AS application, p.action, k.id AS "groupId",
        a.client_id AS "clientId", r.kind, r.key, k.principal_id IS NOT NULL AS direct, CASE WHEN k.principal_id IS NOT NULL THEN m.reason END AS reason,
        CASE WHEN r.kind = 'application' THEN '' ELSE iam.resource_label(r.id) END AS resource, k.label AS "group",
        greatest(m.valid_from, g.valid_from) AS "from", least(m.valid_until, g.valid_until) AS until
      FROM iam.memberships m JOIN iam.groups k ON k.id = m.group_id AND k.state = 'active'
      JOIN iam.grants g ON g.group_id = k.id JOIN iam.resources r ON r.id = g.resource_id
      JOIN iam.applications a ON a.id = r.application_id JOIN iam.permissions p ON p.key = g.permission_key
      WHERE m.principal_id = ${id} AND m.revoked_at IS NULL AND g.revoked_at IS NULL
        AND (m.valid_until IS NULL OR m.valid_until > ${now}) AND (g.valid_until IS NULL OR g.valid_until > ${now})
        AND greatest(m.valid_from, g.valid_from) < coalesce(least(m.valid_until, g.valid_until), 'infinity')
      ORDER BY k.principal_id IS NULL, CASE WHEN k.principal_id IS NOT NULL THEN k.created_at END,
        CASE WHEN k.principal_id IS NOT NULL THEN k.id END, r.kind <> 'application', r.label, p.action, k.label`;
    const sessions = await tx<PersonDetail["sessions"]>`SELECT e.occurred_at AS "signedInAt",
        greatest(s.absolute_expires_at, open.until) AS until, open.names AS applications
      FROM iam.sessions s JOIN iam.principals p ON p.id = s.principal_id
      JOIN iam.credentials c ON c.id = s.credential_id
      JOIN iam.authentication_events e ON e.id = s.authentication_event_id
      CROSS JOIN LATERAL (SELECT coalesce(array_agg(DISTINCT a.name), '{}') AS names,
          max(r.absolute_expires_at) AS until
        FROM iam.live_application_sessions(${now}) r JOIN iam.applications a ON a.id = r.application_id
        WHERE r.session_id = s.id) open
      WHERE s.principal_id = ${id} AND s.kind = 'login' AND s.revoked_at IS NULL
        AND s.epoch = p.session_epoch AND c.revoked_at IS NULL
        AND ((s.idle_expires_at > ${now} AND s.absolute_expires_at > ${now}) OR open.until IS NOT NULL)
      ORDER BY e.occurred_at DESC LIMIT 100`;

    const own = <T extends OfApplication>(rows: T[], application: string) =>
      rows
        .filter((row) => row.application_id === application)
        .map(({ application_id: _, ...row }) => row);
    const access = applications.map((app): ApplicationAccess => {
      const mine = own(paths, app.id);
      const opens = mine.filter((path) => path.resource === "");
      const tried = app.portal ? person.owner : mine.length > 0;
      const blocked: [boolean, string][] = [
        [person.state !== "active", `account_${person.state}`],
        [!person.sponsor_live, "sponsor_inactive"],
        [!app.enabled, "application_disabled"],
        [app.device, "device_evidence_missing"],
        [!app.portal && !opens.some((path) => path.from <= now), "not_admitted"],
      ];
      return {
        clientId: app.clientId,
        name: app.name,
        claims: app.claims,
        can: own(can, app.id),
        paths: mine,
        blocked: tried ? blocked.filter(([applies]) => applies).map(([, why]) => why) : [],
      };
    });
    return {
      id,
      name: person.name,
      email: person.email,
      state: person.state,
      guest: person.guest,
      owner: person.owner,
      expiresAt: person.expires_at,
      sponsor: person.guest ? { id: person.sponsor_id, name: person.sponsor } : null,
      invitationUntil: person.invited,
      credentials: [...credentials],
      memberships: [...memberships],
      sponsors,
      access: access.filter(
        (item) => item.can.length + item.paths.length + item.blocked.length > 0,
      ),
      sessions: [...sessions],
    };
  });

export interface GroupRow {
  id: string;
  label: string;
  members: number;
  grants: number;
}
export const listGroups = (
  context: Context,
  reference: string,
  { search = "", page = 1 }: { search?: string; page?: number } = {},
): Promise<{ groups: GroupRow[]; total: number }> =>
  asOwner(context, reference, async (tx, now) => {
    const rows = await tx<Counted<GroupRow>[]>`SELECT k.id, k.label, count(*) OVER ()::int AS total,
        (SELECT count(DISTINCT principal_id)::int FROM iam.memberships WHERE group_id = k.id
          AND revoked_at IS NULL AND (valid_until IS NULL OR valid_until > ${now})) AS members,
        (SELECT count(*)::int FROM iam.grants WHERE group_id = k.id
          AND revoked_at IS NULL AND (valid_until IS NULL OR valid_until > ${now})) AS grants
      FROM iam.groups k WHERE k.state = 'active' AND k.principal_id IS NULL
        AND (${search} = '' OR strpos(lower(k.label), lower(${search})) > 0)
      ORDER BY lower(k.label), k.id LIMIT ${PAGE} OFFSET ${(page - 1) * PAGE}`;
    return {
      total: rows[0]?.total ?? 0,
      groups: rows.map(({ total: _, ...row }) => row),
    };
  });

export interface GroupDetail {
  id: string;
  label: string;
  archived: boolean;
  members: ({
    id: string;
    personId: string;
    name: string;
    email: string;
    reason: string | null;
  } & Period)[];
  /** How many there are. The rest are found through People. */
  total: number;
  grants: (Right & Named & Period & { id: string; reason: string | null })[];
  /** Everyone who could be added. */
  people: Sponsor[];
  rights: Giveable[];
}
export const showGroup = (context: Context, reference: string, id: string): Promise<GroupDetail> =>
  asOwner(context, reference, async (tx, now) => {
    const [group] = await tx<Pick<GroupDetail, "id" | "label" | "archived">[]>`
      SELECT id, label, state = 'archived' AS archived
      FROM iam.groups WHERE id = ${known(id)} AND principal_id IS NULL`;
    if (!group) throw new Refused("not_found");
    const members = await tx<Counted<GroupDetail["members"][number]>[]>`
      SELECT m.id, p.id AS "personId", p.display_name AS name, p.email, m.reason,
        m.valid_from AS "from", m.valid_until AS until, count(*) OVER ()::int AS total
      FROM iam.memberships m JOIN iam.principals p ON p.id = m.principal_id
      WHERE m.group_id = ${id} AND m.revoked_at IS NULL AND (m.valid_until IS NULL OR m.valid_until > ${now})
      ORDER BY lower(p.display_name), m.valid_from, m.id LIMIT ${LISTED}`;
    const grants = await tx<GroupDetail["grants"]>`
      SELECT g.id, iam.application_label(a.id) AS application, p.action, g.reason,
        a.client_id AS "clientId", r.kind, r.key,
        CASE WHEN r.kind = 'application' THEN '' ELSE iam.resource_label(r.id) END AS resource,
        g.valid_from AS "from", g.valid_until AS until
      FROM iam.grants g JOIN iam.resources r ON r.id = g.resource_id
      JOIN iam.applications a ON a.id = r.application_id JOIN iam.permissions p ON p.key = g.permission_key
      WHERE g.group_id = ${id} AND g.revoked_at IS NULL AND (g.valid_until IS NULL OR g.valid_until > ${now})
      ORDER BY lower(a.name), r.kind <> 'application', r.label, p.action`;
    return {
      ...group,
      total: members[0]?.total ?? 0,
      members: members.map(({ total: _, ...member }) => member),
      grants: [...grants],
      people: await everyone(tx),
      rights: await everyRight(tx),
    };
  });

export interface ApplicationRow {
  name: string;
  clientId: string;
  enabled: boolean;
  /** How many can open it now. */
  people: number;
  /** Of one that is off: how many could open it once it is on. Nobody has this access now. */
  kept: number;
  /** How many groups give something in it, now or later. */
  groups: number;
}
/**
 * What works now, as in iam.effective_rights, and what waits for nothing but its application to be on.
 * The same rules of the database, so there is no second way to say who has access.
 */
const rightsOnceOn = (tx: Tx, now: Date) => tx`(
  SELECT e.principal_id, e.application_id, e.resource_id, e.permission_key
  FROM iam.access_periods(NULL, ${now}) e
  WHERE array_remove(e.waiting, 'application') = '{}' AND e.periods @> ${now}::timestamptz) e`;
export const listApplications = (context: Context, reference: string): Promise<ApplicationRow[]> =>
  asOwner(context, reference, async (tx, now) => [
    ...(await tx<ApplicationRow[]>`
      WITH reach AS (SELECT application_id, count(DISTINCT principal_id)::int AS people
          FROM ${rightsOnceOn(tx, now)} GROUP BY application_id)
      SELECT a.name, a.client_id AS "clientId", ${opened(tx, context)} AS enabled,
        CASE WHEN ${opened(tx, context)} THEN coalesce(reach.people, 0) ELSE 0 END AS people,
        CASE WHEN ${opened(tx, context)} THEN 0 ELSE coalesce(reach.people, 0) END AS kept,
        (SELECT count(DISTINCT g.group_id)::int FROM iam.grants g JOIN iam.resources r ON r.id = g.resource_id
          JOIN iam.groups k ON k.id = g.group_id AND k.state = 'active' AND k.principal_id IS NULL
          WHERE r.application_id = a.id AND g.revoked_at IS NULL
            AND (g.valid_until IS NULL OR g.valid_until > ${now})) AS groups
      FROM iam.applications a LEFT JOIN reach ON reach.application_id = a.id
      WHERE a.removed_at IS NULL
      ORDER BY lower(a.name), a.client_id`),
  ]);

type Holder = { id: string; rights: Omit<Right, "application">[] };
export interface ApplicationDetail extends Omit<ApplicationRow, "people" | "kept" | "groups"> {
  methods: string[];
  absoluteMinutes: number;
  idleMinutes: number;
  /** The oldest sign-in it accepts. Null accepts any that is still live. */
  verifiedMinutes: number | null;
  needsDevice: boolean;
  nonce: string;
  challenge: string;
  claims: Claims;
  /** `all` is what a group gives in every application. */
  groups: (Holder & { label: string; all: PolicyRight[] })[];
  people: (Holder & { name: string })[];
  /** Of one that is off, instead: who gets this back once it is on, unless it is changed before. */
  kept: ApplicationDetail["people"];
  /** How many there are of either. */
  total: number;
  /** What could be given in it, to which groups. Empty for the portal, which no group can open. */
  rights: Giveable[];
  everyGroup: Choices["groups"];
  groupTotal: number;
  /** Everyone who could be added to a group. */
  everyone: Sponsor[];
}
type ApplicationFacts = { id: string } & Omit<
  ApplicationDetail,
  "groups" | "people" | "kept" | "total" | "rights" | "everyGroup" | "groupTotal" | "everyone"
>;
export const showApplication = (
  context: Context,
  reference: string,
  clientId: string,
): Promise<ApplicationDetail> =>
  asOwner(context, reference, async (tx, now) => {
    const [found] = await tx<ApplicationFacts[]>`SELECT id, name, client_id AS "clientId",
        ${opened(tx, context)} AS enabled,
        allowed_methods AS methods, session_absolute_minutes AS "absoluteMinutes",
        session_idle_minutes AS "idleMinutes", max_authentication_age_minutes AS "verifiedMinutes",
        requires_device_evidence AS "needsDevice", nonce, challenge, claims
        FROM iam.applications a
        WHERE client_id = ${clientId} AND removed_at IS NULL`;
    if (!found) throw new Refused("not_found");
    const { id, ...application } = found;
    const groups = await tx<Counted<ApplicationDetail["groups"][number]>[]>`
      SELECT k.id, k.label, jsonb_agg(DISTINCT jsonb_build_object(
          'resource', CASE WHEN r.kind = 'application' THEN '' ELSE iam.resource_label(r.id) END,
          'action', p.action)) AS rights, ${rightsOfGroup(tx, now)} AS "all",
        count(*) OVER ()::int AS total
      FROM iam.grants g JOIN iam.groups k ON k.id = g.group_id
        AND k.state = 'active' AND k.principal_id IS NULL
      JOIN iam.resources r ON r.id = g.resource_id JOIN iam.permissions p ON p.key = g.permission_key
      WHERE r.application_id = ${id} AND g.revoked_at IS NULL
        AND (g.valid_until IS NULL OR g.valid_until > ${now})
      GROUP BY k.id ORDER BY lower(k.label), k.id LIMIT ${LISTED}`;
    const holders = await tx<Counted<ApplicationDetail["people"][number]>[]>`
      WITH named AS MATERIALIZED (
          SELECT id, kind, iam.resource_label(id) AS label FROM iam.resources WHERE application_id = ${id})
      SELECT p.id, p.display_name AS name, count(*) OVER ()::int AS total,
        jsonb_agg(jsonb_build_object('resource', CASE WHEN r.kind = 'application' THEN '' ELSE r.label END,
          'action', a.action) ORDER BY r.kind <> 'application', r.label, a.action) AS rights
      FROM ${rightsOnceOn(tx, now)} JOIN iam.principals p ON p.id = e.principal_id
      JOIN named r ON r.id = e.resource_id JOIN iam.permissions a ON a.key = e.permission_key
      WHERE e.application_id = ${id} GROUP BY p.id ORDER BY lower(p.display_name), p.id LIMIT ${LISTED}`;
    const portal = clientId === ADMIN_CLIENT;
    const listed = holders.map(({ total: _, ...person }) => person);
    return {
      ...application,
      rights: portal ? [] : await everyRight(tx, id),
      everyGroup: portal ? [] : await everyGroup(tx, now),
      everyone: portal ? [] : await everyone(tx),
      groupTotal: groups[0]?.total ?? 0,
      total: holders[0]?.total ?? 0,
      groups: groups.map(({ total: _, ...group }) => group),
      people: application.enabled ? listed : [],
      kept: application.enabled ? [] : listed,
    };
  });

export type Catalog = ReturnType<typeof readEntries>;
/** Requests about it that were refused in the last seven days. Looks at the newest 10,000 of all. */
export const countRefused = (
  context: Context,
  reference: string,
  clientId: string,
): Promise<{ refused: number; whole: boolean }> =>
  asOwner(context, reference, async (tx, now) => {
    const [found] = await tx<[{ refused: number; whole: boolean }]>`
      WITH denied AS MATERIALIZED (SELECT target_id, details->>'client' AS client FROM iam.audit_events
        WHERE event_type = 'access.decided' AND outcome = 'denied'
          AND occurred_at > ${after(now, -7 * 24 * 60 * MINUTE)}
        ORDER BY occurred_at DESC LIMIT 10001)
      SELECT (SELECT count(*) FROM denied) <= 10000 AS whole,
        (SELECT count(*)::int FROM denied WHERE client = ${clientId} OR target_id IN (SELECT r.id FROM iam.resources r
          JOIN iam.applications a ON a.id = r.application_id WHERE a.client_id = ${clientId})) AS refused`;
    return found;
  });
/** What is registered against the files. Empty if they agree, null if the files don't say. */
export const showDifferences = (
  context: Context,
  reference: string,
  { entries, held }: Catalog,
  clientId: string,
): Promise<{ what: string; refused: boolean }[] | null> =>
  asOwner(context, reference, async (tx) => {
    const entry = entries.find((one) => one.clientId === clientId);
    if (!entry) return null;
    const { content, rules } = await compare(tx, entry, held);
    return [...content, ...rules];
  });
export interface Difference {
  clientId: string;
  name: string;
  /**
   * "apply" can be finished with one command, "new" too. "stuck" asks for what can't be, "gone" was
   * removed for good but is in the files again, and "unfinished" is removed in its file only.
   */
  kind: "apply" | "new" | "stuck" | "gone" | "unfinished";
}
/** Which applications are not registered as their files say. `removed` are those the files end. */
export const listDifferences = (
  context: Context,
  reference: string,
  { entries, held }: Catalog,
  removed: string[],
): Promise<Difference[]> =>
  asOwner(context, reference, async (tx) => {
    const found: Difference[] = [];
    for (const entry of entries) {
      const { known, content, rules } = await compare(tx, entry, held);
      if (content.length + rules.length > 0)
        found.push({
          clientId: entry.clientId,
          name: entry.name,
          kind: known?.removed
            ? "gone"
            : [...content, ...rules].some(({ refused }) => refused)
              ? "stuck"
              : known
                ? "apply"
                : "new",
        });
    }
    const left = await tx<{ clientId: string; name: string }[]>`
      SELECT client_id AS "clientId", name FROM iam.applications
      WHERE client_id = ANY(${tx.array(removed, "text")}) AND removed_at IS NULL ORDER BY name`;
    return [...found, ...left.map((one) => ({ ...one, kind: "unfinished" as const }))];
  });
/** Also one that was removed, because its ID is never used again. */
export const isRegistered = (context: Context, reference: string, clientId: string) =>
  asOwner(context, reference, async (tx) => {
    const found = await tx`SELECT 1 FROM iam.applications WHERE client_id = ${clientId}`;
    return found.length > 0;
  });

export interface AuditRow {
  sequence: string;
  at: Date;
  type: string;
  actor: string;
  target: string;
  /** Which resource, if it is one, in the names that policies use. */
  resource: (Named & { application: string }) | null;
  denied: boolean;
  reason: string | null;
  details: Record<string, unknown>;
  reference: string;
}
export interface Delivery {
  type: string;
  person: string;
  at: Date;
  status: "waiting" | "repeating" | "delivered" | "failed";
}
export const AUDIT_VIEWS = ["changes", "refusals", "decisions", "all"] as const;
export interface AuditQuery {
  view?: (typeof AUDIT_VIEWS)[number];
  person?: string;
  /** Only what is about this application: itself, what it holds and who was given that. */
  application?: string;
  /**
   * Part of the name of whoever or whatever an event is about, or of what happened. The reference
   * someone was given finds everything about that request instead, whatever the view.
   */
  search?: string;
  /** Kinds of event the search also stands for. */
  types?: string[];
  /** Only older events than this one. */
  before?: string;
  from?: Date;
  /** Not included. */
  until?: Date;
}
const AUDIT_PAGE = 50;
export const showAudit = (
  context: Context,
  reference: string,
  {
    view = "changes",
    person,
    application,
    search = "",
    types = [],
    before,
    from,
    until,
  }: AuditQuery = {},
): Promise<{ events: AuditRow[]; older: string | null; deliveries: Delivery[] }> =>
  asOwner(context, reference, async (tx) => {
    const about = person ? known(person) : null;
    const typed = search.trim().toLowerCase();
    const request = isUuid(typed) ? typed : null;
    if (before !== undefined && !/^[0-9]{1,18}$/.test(before)) throw new Refused("invalid_input");
    // A search with few matches reads the whole log, however long it has become.
    await tx`SET LOCAL statement_timeout = '5s'`;
    const isIn = (
      e: SQL.Query<unknown>,
    ) => tx`(${before ?? null}::bigint IS NULL OR ${e}.sequence < ${before ?? null}::bigint)
        AND CASE ${request ? "all" : view}::text WHEN 'changes' THEN ${e}.event_type NOT IN ('access.decided', 'change.prepared', 'change.applied') AND ${e}.outcome = 'success'
          WHEN 'refusals' THEN ${e}.outcome = 'denied' WHEN 'decisions' THEN ${e}.event_type = 'access.decided'
          ELSE true END`;
    // The newest of each thing by the index, because a busy application has a long history.
    const source = application
      ? tx`(SELECT x.* FROM (
          SELECT a.id FROM iam.applications a WHERE a.client_id = ${application}
          UNION SELECT r.id FROM iam.resources r JOIN iam.applications a ON a.id = r.application_id WHERE a.client_id = ${application}
          UNION SELECT g.id FROM iam.grants g JOIN iam.resources r ON r.id = g.resource_id
            JOIN iam.applications a ON a.id = r.application_id WHERE a.client_id = ${application}) part
          CROSS JOIN LATERAL (SELECT y.* FROM iam.audit_events y WHERE y.target_id = part.id AND ${isIn(tx`y`)}
            ORDER BY y.sequence DESC LIMIT ${AUDIT_PAGE + 1}) x)`
      : tx`iam.audit_events`;
    const events = await tx<AuditRow[]>`
      SELECT e.sequence::text, e.occurred_at AS at, e.event_type AS type,
        coalesce(actor.display_name, e.actor_kind) AS actor, e.outcome = 'denied' AS denied,
        coalesce(target.display_name, k.label, a.name, r.label, about.label, '') AS target,
        CASE WHEN r.id IS NOT NULL THEN jsonb_build_object('application', around.name,
          'clientId', around.client_id, 'kind', r.kind, 'key', r.key) END AS resource,
        e.reason_code AS reason, e.details,
        e.correlation_id::text AS reference
      FROM ${source} e LEFT JOIN iam.principals actor ON actor.id = e.actor_id
      LEFT JOIN iam.principals target ON target.id = e.target_id LEFT JOIN iam.groups k ON k.id = e.target_id
      LEFT JOIN iam.applications a ON a.id = e.target_id LEFT JOIN iam.resources r ON r.id = e.target_id
      -- A membership or grant has no name, but its group does.
      LEFT JOIN iam.groups about ON about.id::text = e.details->>'group'
      LEFT JOIN iam.applications around ON around.id = r.application_id
      WHERE ${isIn(tx`e`)}
        AND (${about}::uuid IS NULL OR e.actor_id = ${about}::uuid OR e.target_id = ${about}::uuid)
        AND (${from ?? null}::timestamptz IS NULL OR e.occurred_at >= ${from ?? null}::timestamptz)
        AND (${until ?? null}::timestamptz IS NULL OR e.occurred_at < ${until ?? null}::timestamptz)
        AND (${request}::uuid IS NULL OR e.correlation_id = ${request}::uuid)
        AND (${search} = '' OR ${request}::uuid IS NOT NULL OR e.event_type = ANY(${tx.array(types, "text")}) OR strpos(lower(concat_ws(' ', translate(e.event_type, '._', '  '), actor.display_name,
          actor.email, target.display_name, target.email, k.label, a.name, r.label, about.label, around.name)),
          lower(${search})) > 0)
      ORDER BY e.sequence DESC LIMIT ${AUDIT_PAGE + 1}`;
    // Each one is two rows. Those that failed count, however old they are.
    const of = about ? tx`AND principal = ${about}` : tx``;
    const deliveries = await tx<Delivery[]>`
      WITH rows AS (
        (SELECT * FROM iam.deliveries WHERE failed_at IS NOT NULL ${of} ORDER BY failed_at DESC LIMIT 40)
        UNION ALL
        (SELECT * FROM iam.deliveries WHERE event_type <> 'consent.ended' ${of} ORDER BY created_at DESC, work LIMIT 40)
      ), sent AS (
        SELECT event_type, principal, created_at, CASE WHEN bool_or(failed_at IS NOT NULL) THEN 'failed'
          WHEN bool_and(delivered) THEN 'delivered' WHEN bool_or(delivered) THEN 'repeating' ELSE 'waiting' END AS status
        FROM rows GROUP BY event_type, principal, work, created_at)
      SELECT s.event_type AS type, coalesce(p.display_name, '') AS person, s.created_at AS at, s.status
      FROM sent s LEFT JOIN iam.principals p
        ON p.id = CASE WHEN pg_input_is_valid(s.principal, 'uuid') THEN s.principal::uuid END
      ORDER BY s.status = 'failed' DESC, s.created_at DESC LIMIT 20`;
    const shown = events.slice(0, AUDIT_PAGE);
    return {
      events: [...shown],
      older: events.length > AUDIT_PAGE ? (shown.at(-1)?.sequence ?? null) : null,
      deliveries: [...deliveries],
    };
  }).catch(tooSlow);
