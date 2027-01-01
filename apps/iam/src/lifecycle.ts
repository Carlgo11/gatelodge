// The life of an application: what the settings and the database say about it, and the steps between
// enabled, disabled and removed that only the offline role can take.
import { ADMIN_CLIENT } from "./access.ts";
import { audit, auditRefusal } from "./audit.ts";
import type { MethodId } from "./authentication.ts";
import type { Configured } from "./config.ts";
import type { ApplicationAnswer, ApplicationState } from "./operator-answers.ts";
import {
  applyEntry,
  type CatalogEntry,
  CatalogError,
  checkCatalog,
  compare,
  type Difference,
  explained,
  readEntries,
} from "./registry.ts";
import { type Context, lockAdministration, lockPolicies, Refused, type Tx } from "./runtime.ts";

/** Everything the settings say about applications, as the operator program reads it. */
export interface Settings {
  configured: readonly Configured[];
  catalog: unknown;
  /** The sign-in methods this installation has turned on. */
  methods: readonly MethodId[];
}
type Counts = { openSessions: number; grants: number };
/** The plan shows these and enabling compares them, so there is one way to count. */
async function count(
  tx: Tx,
  now: Date,
): Promise<Map<string, { state: ApplicationState } & Counts>> {
  const rows: ({ clientId: string; state: ApplicationState } & Counts)[] = await tx`
    SELECT a.client_id AS "clientId",
      CASE WHEN a.removed_at IS NOT NULL THEN 'removed' WHEN a.enabled THEN 'enabled' ELSE 'disabled' END AS state,
      (SELECT count(*)::int FROM iam.live_application_sessions(${now}) s WHERE s.application_id = a.id) AS "openSessions",
      (SELECT count(*)::int FROM iam.grants g JOIN iam.resources r ON r.id = g.resource_id
        WHERE r.application_id = a.id AND g.revoked_at IS NULL
          AND (g.valid_until IS NULL OR g.valid_until > ${now})) AS grants
    FROM iam.applications a`;
  return new Map(rows.map(({ clientId, ...row }) => [clientId, row]));
}

interface Plan {
  applications: ApplicationAnswer[];
  /** Another one means that applying the settings would do something else than was shown. */
  digest: string;
}
/** Every application that the settings or the database know. Changes nothing. */
async function describe(
  tx: Tx,
  now: Date,
  { configured, catalog, methods }: Settings,
  only?: string,
): Promise<Plan> {
  const registered = await count(tx, now);
  const { entries, problems, held, ids: listed } = checkCatalog(configured, catalog, methods);
  const answers: ApplicationAnswer[] = [];
  const ids = new Set([
    ...configured.map(({ clientId }) => clientId),
    ...registered.keys(),
    // An entry may be in the catalog only.
    ...listed,
  ]);
  for (const clientId of [...ids].sort()) {
    if (only !== undefined && clientId !== only) continue;
    const row = registered.get(clientId);
    const entry = entries.find((one) => one.clientId === clientId);
    const changes: Difference[] = problems
      .filter(({ application }) => application === clientId)
      .map(({ path, message }) => ({ what: [...path, message].join(" "), refused: true }));
    if (entry) {
      const { content, rules } = await compare(tx, entry, held);
      changes.push(...content, ...rules);
    }
    answers.push({
      clientId,
      settings: configured.find((one) => one.clientId === clientId)?.state ?? null,
      database: row?.state ?? null,
      changes,
      openSessions: row?.openSessions ?? 0,
      grants: row?.grants ?? 0,
    });
  }
  // The whole entries too, so that it holds more than what the words of a change can say. Numbers of
  // sessions and grants are left out, because they change all the time and applying does not use them.
  const applying = answers.map(({ openSessions: _, grants: __, ...rest }) => rest);
  const digest = new Bun.CryptoHasher("sha256")
    .update(JSON.stringify([applying, entries, held]))
    .digest("hex");
  return { applications: answers, digest };
}
export const planApplications = async (context: Context, settings: Settings) =>
  (await planChanges(context, settings)).applications;
export const planChanges = ({ sql, runtime }: Context, settings: Settings): Promise<Plan> =>
  sql.begin("isolation level repeatable read read only", (tx) =>
    describe(tx, runtime.now(), settings),
  );

export interface Outcome {
  result: "done" | "nothing";
  applications: ApplicationAnswer[];
  digest?: string;
}
/**
 * Makes everything that is registered what the settings say, names, resources and actions too. An
 * application with a difference that can't be made stays as it is, and the others go on. Never turns
 * one on or off, and never takes away a resource or action.
 */
export function applyApplications(
  { sql, runtime }: Context,
  settings: Settings,
  /** The digest of the plan that somebody agreed to. */
  expected?: string,
): Promise<Outcome> {
  const { entries, held } = readEntries(settings.configured, settings.catalog, settings.methods);
  return sql.begin(async (tx) => {
    await lockAdministration(tx);
    if (expected && (await describe(tx, runtime.now(), settings)).digest !== expected)
      throw new CatalogError(
        "The settings or the database are not what the plan showed any more. Nothing changed",
      );
    let result: Outcome["result"] = "nothing";
    for (const entry of entries) {
      const found = await compare(tx, entry, held);
      const all = [...found.content, ...found.rules];
      if (all.length === 0 || all.some(({ refused }) => refused)) continue;
      await applyEntry(tx, runtime, entry, found);
      result = "done";
    }
    const { applications } = await describe(tx, runtime.now(), settings);
    return { result, applications };
  });
}

const eventOf = (type: "application.enabled" | "application.disabled" | "application.removed") =>
  ({ type, actor: { kind: "operator" } }) as const;

/** Pauses an application. Everything it asks is denied at once. */
export async function disableApplication(
  context: Context,
  clientId: string,
): Promise<Outcome["result"]> {
  if (clientId === ADMIN_CLIENT)
    throw new CatalogError("The portal can't be turned off. Nothing changed");
  const event = eventOf("application.disabled");
  return auditRefusal(context, event, () =>
    context.sql.begin(async (tx) => {
      await lockAdministration(tx);
      const [known] =
        await tx`SELECT id, enabled FROM iam.applications WHERE client_id = ${clientId}`;
      if (!known) throw new Refused("not_found");
      if (!known.enabled) return "nothing";
      await tx`UPDATE iam.applications SET enabled = false WHERE id = ${known.id}`;
      await audit(tx, { at: context.runtime.now(), ...event, targetId: known.id });
      return "done";
    }),
  );
}

/** The entry of one application, if nothing is wrong with it. The mistakes of others do not matter. */
function entryOf({ configured, catalog, methods }: Settings, clientId: string): CatalogEntry {
  const isIt = (one: unknown) => (one as { clientId?: unknown } | null)?.clientId === clientId;
  const all: unknown[] = Array.isArray(catalog) ? catalog : [];
  const own = all.filter(isIt);
  // Of two that do not fit together the later one is named, so this one follows each of the others.
  const checked = [[], ...all.filter((one) => !isIt(one)).map((one) => [one])].map((before) =>
    checkCatalog(configured, [...before, ...own], methods),
  );
  const problems = checked.flatMap((one) =>
    explained(one.problems.filter(({ application }) => application === clientId)),
  );
  const entry = checked[0]?.entries.find((one) => one.clientId === clientId);
  if (problems.length > 0 || !entry)
    throw new CatalogError(
      `Invalid catalog: ${[...new Set(problems)].join("; ")}. Nothing changed`,
    );
  return entry;
}

/**
 * Brings an application back with whatever sessions and grants it still has. What the settings changed
 * meanwhile is applied with it, because it must not return under older, looser rules. One that is
 * enabled already gets the rules that are still missing.
 */
export async function enableApplication(
  context: Context,
  { configured, catalog, methods }: Settings,
  clientId: string,
  /** What a plan showed. Refused if more or less would come back. Of an open one nothing does. */
  expected?: Counts,
): Promise<Outcome["result"]> {
  const event = eventOf("application.enabled");
  const refuse = (why: string) => {
    throw new CatalogError(`${clientId}: ${why}. Nothing changed`);
  };
  return auditRefusal(context, event, () =>
    context.sql.begin(async (tx) => {
      await lockAdministration(tx);
      const now = context.runtime.now();
      const row = (await count(tx, now)).get(clientId);
      if (!row) throw new Refused("not_found");
      if (row.state === "removed") refuse("it was removed, and its ID is not used again");
      const state = configured.find((one) => one.clientId === clientId)?.state;
      if (state !== "enabled")
        refuse(
          state ? `the settings say ${state}. Change them first` : "it is not in the settings",
        );
      const entry = entryOf({ configured, catalog, methods }, clientId);
      const found = await compare(tx, entry);
      if (row.state === "enabled") {
        if (found.rules.length === 0) return "nothing";
        await applyEntry(tx, context.runtime, entry, { ...found, content: [] });
        return "done";
      }
      if (
        expected &&
        (expected.openSessions !== row.openSessions || expected.grants !== row.grants)
      )
        refuse(
          `it now has ${row.openSessions} open sessions and ${row.grants} grants, which is not what was expected`,
        );
      const refused = [...found.content, ...found.rules].filter((one) => one.refused);
      if (refused.length > 0) refuse(refused.map(({ what }) => what).join(", "));
      await applyEntry(tx, context.runtime, entry, found);
      const [changed] = await tx`UPDATE iam.applications SET enabled = true
        WHERE client_id = ${clientId} RETURNING id`;
      await audit(tx, { at: now, ...event, targetId: changed.id });
      return "done";
    }),
  );
}

/**
 * Ends an application for good: what was given in it, to groups and to single people, and its sessions.
 * Only once the settings say so, or the next deployment would want it back. Deleting its client at the
 * issuer is a step of its own. Repeating this ends whatever is left.
 */
export async function removeApplication(
  context: Context,
  configured: readonly Configured[],
  clientId: string,
): Promise<{ result: Outcome["result"]; sessions: number; grants: number }> {
  const state = configured.find((one) => one.clientId === clientId)?.state;
  if (clientId === ADMIN_CLIENT || state !== "removed")
    throw new CatalogError(
      `${clientId}: the settings have to say state: removed first. Nothing changed`,
    );
  const event = eventOf("application.removed");
  return context.sql.begin(async (tx) => {
    await lockAdministration(tx);
    // Waits for sessions being opened, and stops new ones until this is done. Like a change of the rules,
    // it takes nobody's lock after this one.
    await lockPolicies(tx, "change");
    const now = context.runtime.now();
    const [known] =
      await tx`SELECT id, removed_at FROM iam.applications WHERE client_id = ${clientId}`;
    if (!known) return { result: "nothing", sessions: 0, grants: 0 };
    const { id } = known;
    const grants = await tx`UPDATE iam.grants SET revoked_at = ${now}
      WHERE resource_id IN (SELECT id FROM iam.resources WHERE application_id = ${id})
        AND revoked_at IS NULL AND (valid_until IS NULL OR valid_until > ${now}) RETURNING id`;
    const sessions = await tx`UPDATE iam.rp_sessions SET revoked_at = ${now}
      WHERE application_id = ${id} AND revoked_at IS NULL RETURNING id`;
    const ended = { sessions: sessions.length, grants: grants.length };
    if (known.removed_at && ended.sessions + ended.grants === 0)
      return { result: "nothing", ...ended };
    if (!known.removed_at)
      await tx`UPDATE iam.applications SET enabled = false, removed_at = ${now} WHERE id = ${id}`;
    await audit(tx, { at: now, ...event, targetId: id, details: ended });
    return { result: "done", ...ended };
  });
}

/**
 * For the log at every start: what the settings closed but nobody ended, what they do not have, and
 * whether the portal is off. Nothing here turns it on, because somebody may have meant it.
 */
export async function unfinishedApplications(
  { sql }: Pick<Context, "sql">,
  configured: readonly Configured[],
): Promise<{ removedInSettingsOnly: string[]; notInSettings: string[]; portalDisabled: boolean }> {
  const rows: { client_id: string; enabled: boolean }[] =
    await sql`SELECT client_id, enabled FROM iam.applications
      WHERE removed_at IS NULL ORDER BY client_id`;
  const ids = rows.map((row) => row.client_id).filter((id) => id !== ADMIN_CLIENT);
  const state = (id: string) => configured.find(({ clientId }) => clientId === id)?.state;
  return {
    removedInSettingsOnly: ids.filter((id) => state(id) === "removed"),
    notInSettings: ids.filter((id) => state(id) === undefined),
    portalDisabled: rows.some((row) => row.client_id === ADMIN_CLIENT && !row.enabled),
  };
}
