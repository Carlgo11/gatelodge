import { SQL } from "bun";
import { z } from "zod";
import { ADMIN_CLIENT } from "./access.ts";
import { audit, auditRefusal } from "./audit.ts";
import { METHOD_IDS, METHODS, type MethodId } from "./authentication.ts";
import { type Claims, claimsSchema, describeClaims, MOST_ROLES, ROLE, sends } from "./claims.ts";
import type { Configured } from "./config.ts";
import { APPLICATION_STATES } from "./operator-answers.ts";
import { isPlain } from "./plain.ts";
import {
  type Context,
  lockAdministration,
  lockPolicies,
  Refused,
  type Runtime,
  type Tx,
} from "./runtime.ts";

const policySchema = z
  .strictObject({
    /** Limits of this application's own sessions. Independent of the SSO session's limits. */
    absoluteMinutes: z.int().min(1).max(43_200).default(480),
    idleMinutes: z.int().min(1).default(30),
    /** An older passkey verification sends the person back for a new one when signing in. */
    maxAuthenticationAgeMinutes: z.int().min(1).max(43_200).nullable().default(null),
    /** The sign-in methods this application accepts. Order and repetition mean nothing. */
    methods: z
      .array(z.enum(METHOD_IDS))
      .min(1)
      .default(["passkey"])
      .transform((methods) => METHOD_IDS.filter((id) => methods.includes(id))),
    /** No source of device evidence exists yet, so this refuses everyone. */
    requiresDeviceEvidence: z.boolean().default(false),
  })
  .refine((v) => v.idleMinutes <= v.absoluteMinutes, "idleMinutes must not exceed absoluteMinutes");
/** How people sign in to one application and how long that lasts. Unknown requirements are refused. */
export type ApplicationPolicy = z.input<typeof policySchema>;
function parsePolicy(policy: ApplicationPolicy) {
  const parsed = policySchema.safeParse(policy);
  if (!parsed.success) throw new Refused("invalid_input");
  return parsed.data;
}

/**
 * Whether an application may leave out the nonce. Then only PKCE protects its sign-in, so this is an
 * exception that the catalog has to name for each application.
 */
const nonceSchema = z.enum(["required", "optional"]);
type Nonce = z.infer<typeof nonceSchema>;
/**
 * How often a code challenge works in an application without a nonce: once, or again within the one
 * sign-in to this service that used it first.
 */
const challengeSchema = z.enum(["once", "session"]);
type Challenge = z.infer<typeof challengeSchema>;

/** The portal takes passkeys only and has nothing of its own that a group could be given. */
function requireAdministrationRules(clientId: string, methods: readonly MethodId[], extras = 0) {
  if (clientId === ADMIN_CLIENT && (extras > 0 || !Bun.deepEquals(methods, ["passkey"])))
    throw new Refused("invalid_input");
}

const summary = (policy: object, nonce: Nonce, challenge: Challenge, claims: Claims) =>
  Object.entries({ ...policy, nonce, challenge, claims: describeClaims(claims) }).map(
    ([name, value]) => `${name}=${value}`,
  );

interface Registered {
  id: string;
  admission: string;
  resources: Record<string, string>;
}
const REGISTERED = { type: "application.registered", actor: { kind: "operator" } } as const;
/** Offline role only. Registers an application with its admission resource and catalog entries. */
export const registerApplication = (
  context: Context,
  definition: ApplicationDefinition,
): Promise<Registered> =>
  auditRefusal(context, REGISTERED, () =>
    context.sql.begin((tx) => register(tx, context.runtime, definition)),
  );
export async function register(
  tx: Tx,
  runtime: Runtime,
  definition: ApplicationDefinition,
): Promise<Registered> {
  const policy = parsePolicy(definition.policy ?? {});
  const extras = definition.resources.length + Object.keys(definition.actions).length;
  requireAdministrationRules(definition.clientId, policy.methods, extras);
  const nonce = nonceSchema.parse(definition.nonce ?? "required");
  const challenge = challengeSchema.parse(definition.challenge ?? "once");
  const claims = claimsSchema.parse(definition.claims ?? {});
  await lockAdministration(tx);
  const now = runtime.now();
  const [taken] = await tx`
        SELECT 1 FROM iam.applications WHERE client_id = ${definition.clientId}`;
  const kinds = Object.keys(definition.actions);
  if (taken || kinds.includes("application")) throw new Refused("conflict");
  if (definition.resources.some((resource) => !kinds.includes(resource.kind)))
    throw new Refused("invalid_input");
  const id = crypto.randomUUID();
  await tx`INSERT INTO iam.applications (id, client_id, name, session_absolute_minutes,
          session_idle_minutes, max_authentication_age_minutes, allowed_methods, requires_device_evidence, nonce, challenge, claims, created_at)
        VALUES (${id}, ${definition.clientId}, ${definition.name}, ${policy.absoluteMinutes},
          ${policy.idleMinutes}, ${policy.maxAuthenticationAgeMinutes}, ${tx.array(policy.methods, "text")},
          ${policy.requiresDeviceEvidence}, ${nonce}, ${challenge}, ${JSON.stringify(claims)}::text::jsonb, ${now})`;
  for (const [kind, actions] of Object.entries(definition.actions))
    for (const action of actions)
      await tx`INSERT INTO iam.permissions (key, kind, action)
            VALUES (${`${kind}.${action}`}, ${kind}, ${action}) ON CONFLICT DO NOTHING`;
  const add = async (kind: string, key: string, label: string, known?: string) => {
    const resource = known ?? crypto.randomUUID();
    await tx`INSERT INTO iam.resources (id, application_id, kind, key, label)
          VALUES (${resource}, ${id}, ${kind}, ${key}, ${label})`;
    return resource;
  };
  const admission = await add("application", "self", definition.name);
  const resources: Record<string, string> = {};
  for (const { id: known, kind, key, label } of definition.resources)
    resources[key] = await add(kind, key, label, known);
  await audit(tx, {
    at: now,
    ...REGISTERED,
    targetId: id,
    details: { policy: summary(policy, nonce, challenge, claims) },
  });
  return { id, admission, resources };
}

/**
 * Offline role only. Replaces an application's policy. Shorter limits, and methods no longer
 * accepted, apply to its open sessions at once. Longer ones apply to new sessions and later
 * activity, and never revive an ended session.
 */
export const setApplicationPolicy = (
  context: Context,
  clientId: string,
  policy: ApplicationPolicy,
): Promise<void> =>
  auditRefusal(context, POLICY_CHANGED, () =>
    context.sql.begin((tx) => changePolicy(tx, context.runtime, clientId, policy)),
  );
const POLICY_CHANGED = {
  type: "application.policy_changed",
  actor: { kind: "operator" },
} as const;
export async function changePolicy(
  tx: Tx,
  runtime: Runtime,
  clientId: string,
  policy: ApplicationPolicy,
  /** They stay as they are unless given. */
  {
    nonce = null,
    challenge = null,
    claims = null,
  }: { nonce?: Nonce | null; challenge?: Challenge | null; claims?: Claims | null } = {},
): Promise<void> {
  const next = parsePolicy(policy);
  requireAdministrationRules(clientId, next.methods);
  await lockAdministration(tx);
  // Waits for sessions being opened or extended under the old policy.
  await lockPolicies(tx, "change");
  const [changed] = await tx`UPDATE iam.applications SET
          session_absolute_minutes = ${next.absoluteMinutes}, session_idle_minutes = ${next.idleMinutes},
          max_authentication_age_minutes = ${next.maxAuthenticationAgeMinutes}, allowed_methods = ${tx.array(next.methods, "text")},
          requires_device_evidence = ${next.requiresDeviceEvidence}, nonce = coalesce(${nonce}, nonce),
          challenge = coalesce(${challenge}, challenge),
          claims = coalesce(${claims && JSON.stringify(claims)}::text::jsonb, claims)
        WHERE client_id = ${clientId} RETURNING id, nonce, challenge, claims`;
  if (!changed) throw new Refused("not_found");
  await tx`UPDATE iam.rp_sessions r SET absolute_expires_at = l.absolute, idle_expires_at = l.idle
        FROM (SELECT id, least(absolute_expires_at, created_at + make_interval(mins => ${next.absoluteMinutes}::int)) AS absolute,
            least(idle_expires_at, absolute_expires_at, created_at + make_interval(mins => ${next.absoluteMinutes}::int),
              last_active_at + make_interval(mins => ${next.idleMinutes}::int)) AS idle
          FROM iam.rp_sessions WHERE application_id = ${changed.id} AND revoked_at IS NULL) l
        WHERE r.id = l.id AND (r.absolute_expires_at, r.idle_expires_at) <> (l.absolute, l.idle)`;
  const at = runtime.now();
  // Sessions opened with a method that is no longer accepted. For good, even if it returns.
  const events = next.methods.map((method) => METHODS[method].event);
  await tx`UPDATE iam.rp_sessions r SET absolute_expires_at = least(r.absolute_expires_at, ${at}::timestamptz),
          idle_expires_at = least(r.idle_expires_at, ${at}::timestamptz)
        FROM iam.authentication_events e
        WHERE r.application_id = ${changed.id} AND r.revoked_at IS NULL
          AND e.id = r.authentication_event_id AND e.method <> ALL(${tx.array(events, "text")})`;
  await audit(tx, {
    at,
    ...POLICY_CHANGED,
    targetId: changed.id,
    details: { policy: summary(next, changed.nonce, changed.challenge, changed.claims) },
  });
}

const name = z.string().regex(/^[a-z][a-z0-9_]{0,62}$/);
const HIDDEN = "must not hold hidden characters";
const clientId = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/);
const entrySchema = z.strictObject({
  clientId,
  /** The same as in the configuration. A removed one is read by the schema below. */
  state: z.enum(APPLICATION_STATES).default("enabled"),
  name: z.string().min(1).max(200).refine(isPlain, HIDDEN),
  policy: policySchema.prefault({}),
  nonce: nonceSchema.default("required"),
  challenge: challengeSchema.default("once"),
  /** What the ID token says about a person beyond their ID. */
  claims: claimsSchema.default({}),
  resources: z.array(
    z.strictObject({
      /** Applications refer to a resource by its ID, so a deployment may fix it in advance. */
      id: z.uuid().optional(),
      kind: name,
      key: z.string().min(1).max(200),
      label: z.string().min(1).max(200).refine(isPlain, HIDDEN),
    }),
  ),
  /** Actions each kind supports, for example { project: ["read", "deploy"] }. */
  actions: z.record(name, z.array(name).min(1)),
});
/** Whatever else its file still says is not read, because nothing uses it any more. */
const removedSchema = z.looseObject({ clientId, state: z.literal("removed") });
const isRemoved = (entry: unknown) =>
  z.object({ state: z.literal("removed") }).safeParse(entry).success;
type ApplicationDefinition = z.input<typeof entrySchema>;
export type CatalogEntry = z.output<typeof entrySchema>;
/** The reviewed catalog and the installation do not fit together. Safe to show. */
export class CatalogError extends Error {
  override readonly name = "CatalogError";
}

/** Of the service itself. The database refuses them too. */
const RESERVED_KINDS = ["application", "administration", "owner", "iam"];
interface CatalogProblem {
  /** The entry, by client ID where it has one. */
  application: string;
  /** Where in the entry. */
  path: string[];
  message: string;
}
export const explained = (problems: CatalogProblem[]) =>
  problems.map(({ application, path, message }) =>
    path.length > 0 ? `${application}: ${path.join(".")} ${message}` : `${application} ${message}`,
  );

/**
 * What is wrong with a catalog by itself. Only the database knows whether it fits what is registered.
 * "held" is what keeps a closed application from being changed, because one that is open needs it otherwise.
 */
export function checkCatalog(
  configured: readonly Configured[],
  input: unknown,
  /** The methods this installation has turned on. */
  enabled: readonly MethodId[],
) {
  const problems: CatalogProblem[] = [];
  const held: CatalogProblem[] = [];
  const wrong = (application: string, path: string[], message: string, list = problems) =>
    list.push({ application, path, message });
  const given = z.array(z.unknown()).safeParse(input);
  if (!given.success) wrong("The catalog", [], "is not a list");
  /** Those that can be read, without the removed ones. */
  const entries: CatalogEntry[] = [];
  const states = new Map<string, Configured["state"]>();
  for (const [index, one] of (given.data ?? []).entries()) {
    const { data } = z.object({ clientId: z.string() }).safeParse(one);
    const label = data?.clientId ?? String(index);
    if (states.has(label)) wrong(label, [], "appears twice");
    const removed = isRemoved(one);
    const parsed = (removed ? removedSchema : entrySchema).safeParse(one);
    for (const { path, message } of parsed.error?.issues ?? [])
      wrong(label, path.map(String), message);
    states.set(label, removed ? "removed" : "enabled");
    if (removed || !parsed.success) continue;
    const entry = parsed.data as CatalogEntry;
    states.set(label, entry.state);
    entries.push(entry);
  }
  for (const { clientId: id, state } of configured) {
    const listed = states.get(id);
    if (!listed) wrong(id, [], "is not in the catalog");
    else if (listed !== state && !problems.some(({ application }) => application === id))
      wrong(id, ["state"], "is another one in the configuration");
  }
  for (const id of states.keys())
    if (!configured.some((known) => known.clientId === id))
      wrong(id, [], "is not in the configuration");
  // Actions belong to a kind of resource, whichever application has it.
  const kinds = new Map<string, { clientId: string; names: string }>();
  const owners = new Map<string, string>();
  const isOpen = ({ state }: CatalogEntry) => state === "enabled";
  // Those that are open come first, so that a closed one is never in the way of them.
  const inOrder = [...entries.filter(isOpen), ...entries.filter((entry) => !isOpen(entry))];
  for (const { clientId, state, policy, nonce, challenge, claims, resources, actions } of inOrder) {
    const between = state === "enabled" ? problems : held;
    // One that is closed stops nobody. To open it, this has to be right again.
    for (const method of policy.methods)
      if (state === "enabled" && !enabled.includes(method))
        wrong(clientId, ["policy", "methods"], `${method} is not turned on in the configuration`);
    if (clientId === ADMIN_CLIENT && !Bun.deepEquals(policy.methods, ["passkey"]))
      wrong(clientId, ["policy", "methods"], "the portal accepts passkeys only");
    if (clientId === ADMIN_CLIENT && nonce !== "required")
      wrong(clientId, ["nonce"], "the portal always needs a nonce");
    if (challenge === "session" && nonce !== "optional")
      wrong(clientId, ["challenge"], "session goes only with nonce: optional");
    if (clientId === ADMIN_CLIENT && Object.keys(claims).length > 0)
      wrong(clientId, ["claims"], "the portal gets none");
    const roles = resources.filter(({ kind }) => kind === ROLE.kind).length;
    if (sends(claims, "roles") && !(roles > 0 && actions[ROLE.kind]?.includes(ROLE.action)))
      wrong(
        clientId,
        ["claims"],
        "send roles, so it needs resources of kind role, and hold as its action",
      );
    if (sends(claims, "roles") && roles > MOST_ROLES)
      wrong(clientId, ["claims"], `can send ${MOST_ROLES} roles at most`);
    if (clientId === ADMIN_CLIENT && resources.length + Object.keys(actions).length > 0)
      wrong(clientId, ["resources"], "the portal has none");
    for (const [kind, names] of Object.entries(actions)) {
      if (RESERVED_KINDS.includes(kind)) wrong(clientId, ["actions", kind], "is a reserved kind");
      const first = kinds.get(kind) ?? { clientId, names: listed(names) };
      if (first.names !== listed(names))
        wrong(clientId, ["actions", kind], `lists other actions than ${first.clientId}`, between);
      kinds.set(kind, first);
    }
    const keys = new Set<string>();
    for (const [at, { id, kind, key }] of resources.entries()) {
      const place = ["resources", String(at)];
      if (!Object.hasOwn(actions, kind))
        wrong(clientId, [...place, "kind"], "needs an entry in actions");
      const itself = JSON.stringify([kind, key]);
      if (keys.has(itself)) wrong(clientId, [...place, "key"], "appears twice for its kind");
      keys.add(itself);
      const fixed = id?.toLowerCase();
      if (!fixed) continue;
      const owner = owners.get(fixed);
      const taken = `belongs to another resource of ${owner}`;
      if (owner) wrong(clientId, [...place, "id"], taken, owner === clientId ? problems : between);
      owners.set(fixed, owner ?? clientId);
    }
  }
  return { entries, problems, held, ids: [...states.keys()] };
}
const listed = (actions: string[]) => [...new Set(actions)].sort().join(", ");

export interface Difference {
  what: string;
  /** Nothing here can make it so. */
  refused: boolean;
}
interface Compared {
  /** Null if it was never registered. */
  known: { id: string; enabled: boolean; removed: boolean } | null;
  /** Everything but the rules, which registration may change by itself. */
  content: Difference[];
  rules: Difference[];
}
const REMOVED = "was removed, and its ID is not used again. Give it a new one";

/** What is registered for one application, against what the catalog wants. */
export async function compare(
  tx: Tx,
  entry: CatalogEntry,
  held: CatalogProblem[] = [],
): Promise<Compared> {
  const content: Difference[] = held
    .filter(({ application }) => application === entry.clientId)
    .map(({ path, message }) => ({ what: `${path.join(".")} ${message}`, refused: true }));
  const rules: Difference[] = [];
  const differs = (what: string, refused = false) => content.push({ what, refused });
  const [row] =
    await tx`SELECT id, name, enabled, removed_at IS NOT NULL AS removed, nonce, challenge, claims,
      session_absolute_minutes AS "absoluteMinutes", session_idle_minutes AS "idleMinutes",
      max_authentication_age_minutes AS "maxAuthenticationAgeMinutes", allowed_methods AS methods,
      requires_device_evidence AS "requiresDeviceEvidence"
    FROM iam.applications WHERE client_id = ${entry.clientId}`;
  const known = row ? { id: row.id, enabled: row.enabled, removed: row.removed } : null;
  if (known?.removed) return { known, content: [{ what: REMOVED, refused: true }], rules };
  if (!row) differs("is registered");
  else if (row.name !== entry.name) differs(`its name changes from ${row.name} to ${entry.name}`);

  const stored: { id: string; kind: string; key: string; label: string }[] = row
    ? await tx`SELECT id, kind, key, label FROM iam.resources
        WHERE application_id = ${row.id} AND kind <> 'application' ORDER BY kind, key`
    : [];
  const same = (a: { kind: string; key: string }, b: { kind: string; key: string }) =>
    a.kind === b.kind && a.key === b.key;
  for (const wanted of entry.resources) {
    const called = `the resource ${wanted.kind} ${wanted.key}`;
    const there = stored.find((one) => same(one, wanted));
    if (!there) {
      const [taken] = wanted.id
        ? await tx`SELECT 1 FROM iam.resources r
            JOIN iam.applications a ON a.id = r.application_id WHERE r.id = ${wanted.id}`
        : [];
      if (taken) differs(`the ID of ${called} belongs to another one`, true);
      else if (row) differs(`${called} is added`);
    } else if (wanted.id && wanted.id.toLowerCase() !== there.id)
      differs(`${called} is registered with another ID`, true);
    else if (there.label !== wanted.label)
      differs(`${called} changes its name from ${there.label} to ${wanted.label}`);
  }
  // Grants and the history refer to them, and actions are shared by every application with that kind.
  const leave = "is registered but missing here, and can't be taken out. Put it back";
  for (const one of stored)
    if (!entry.resources.some((wanted) => same(one, wanted)))
      differs(`the resource ${one.kind} ${one.key} ${leave}`, true);
  for (const [kind, names] of Object.entries(entry.actions)) {
    const rows: { action: string }[] =
      await tx`SELECT action FROM iam.permissions WHERE kind = ${kind} ORDER BY action`;
    const actions = rows.map(({ action }) => action);
    for (const action of new Set(names))
      if (row && !actions.includes(action)) differs(`the action ${kind}.${action} is added`);
    for (const action of actions)
      if (!names.includes(action)) differs(`the action ${kind}.${action} ${leave}`, true);
  }
  if (row)
    for (const [rule, wanted] of Object.entries({
      ...entry.policy,
      nonce: entry.nonce,
      challenge: entry.challenge,
    }))
      if (!Bun.deepEquals(row[rule], wanted))
        rules.push({ what: `${rule} changes from ${row[rule]} to ${wanted}`, refused: false });
  if (row && !Bun.deepEquals(row.claims, entry.claims)) {
    const [was, next] = [row.claims, entry.claims].map(describeClaims);
    const isNew = sends(entry.claims, "email") && !sends(row.claims, "email");
    const note = isNew ? ". It will get addresses that nobody proved" : "";
    rules.push({ what: `claims change from ${was} to ${next}${note}`, refused: false });
  }
  return { known, content, rules };
}

/** Makes one application what the catalog says. Only after "compare" found nothing that is refused. */
export async function applyEntry(
  tx: Tx,
  runtime: Runtime,
  entry: CatalogEntry,
  { known, content, rules }: Compared,
): Promise<void> {
  try {
    if (!known) {
      await register(tx, runtime, entry);
      return;
    }
    if (rules.length > 0) await changePolicy(tx, runtime, entry.clientId, entry.policy, entry);
    if (content.length === 0) return;
    await tx`UPDATE iam.applications SET name = ${entry.name} WHERE id = ${known.id}`;
    await tx`UPDATE iam.resources SET label = ${entry.name}
      WHERE application_id = ${known.id} AND kind = 'application'`;
    for (const { id, kind, key, label } of entry.resources)
      await tx`INSERT INTO iam.resources (id, application_id, kind, key, label)
        VALUES (${id ?? crypto.randomUUID()}, ${known.id}, ${kind}, ${key}, ${label})
        ON CONFLICT (application_id, kind, key) DO UPDATE SET label = excluded.label`;
    for (const [kind, actions] of Object.entries(entry.actions))
      for (const action of actions)
        await tx`INSERT INTO iam.permissions (key, kind, action)
          VALUES (${`${kind}.${action}`}, ${kind}, ${action}) ON CONFLICT DO NOTHING`;
    await audit(tx, {
      at: runtime.now(),
      type: "application.changed",
      actor: { kind: "operator" },
      targetId: known.id,
      details: { changes: content.map(({ what }) => what) },
    });
  } catch (error) {
    // Rules only the database knows.
    if (error instanceof Refused)
      throw new CatalogError(`${entry.clientId}: refused as ${error.code}`);
    if (error instanceof SQL.PostgresError && error.errno?.startsWith("23"))
      throw new CatalogError(`${entry.clientId}: refused by the rule ${error.constraint}`);
    throw error;
  }
}

/** The catalog, if nothing in it is wrong. */
export function readEntries(
  configured: readonly Configured[],
  input: unknown,
  enabled: readonly MethodId[],
): { entries: CatalogEntry[]; held: CatalogProblem[] } {
  const { entries, problems, held } = checkCatalog(configured, input, enabled);
  if (problems.length > 0)
    throw new CatalogError(`Invalid catalog: ${explained(problems).join("; ")}`);
  return { entries, held };
}

export interface Registration {
  clientId: string;
  change: string;
  /** The settings ask for what can't be. The others were registered all the same. */
  refused?: true;
}
/**
 * Offline role only. Makes the registry match a reviewed file: new applications are registered and
 * changed policies applied, all together. Any other difference stops the run and nothing changes.
 * A new one that does not fit is left out alone, because nothing depends on it yet.
 * One that is disabled or removed, here or in the settings, never stops the others, and this never
 * turns one on or off. One that the settings disable gets its rules whatever else differs, because
 * they have to be there before the settings open it again.
 */
export async function applyCatalog(
  context: Context,
  configured: readonly Configured[],
  input: unknown,
  enabled: readonly MethodId[] = ["passkey"],
): Promise<Registration[]> {
  const { entries, held } = readEntries(configured, input, enabled);
  const ids = configured.map(({ clientId }) => clientId);

  return context.sql.begin(async (tx) => {
    // Nothing else may change between what is compared here and what is written.
    await lockAdministration(tx);
    const mismatch: string[] = [];
    const strangers = await tx`SELECT client_id FROM iam.applications
      WHERE enabled AND NOT (client_id = ANY(${tx.array(ids, "text")}))`;
    for (const { client_id: id } of strangers) mismatch.push(`${id} is registered but not listed`);
    const results: Registration[] = [];
    const work: (() => Promise<void>)[] = [];
    for (const entry of entries) {
      const { clientId, state } = entry;
      const found = await compare(tx, entry, held);
      const { known, content, rules } = found;
      const say = (change: string) => results.push({ clientId, change });
      const differs = content.map(({ what }) => what).join(", ");
      if (known?.removed) results.push({ clientId, change: REMOVED, refused: true });
      else if (known && !known.enabled)
        say("disabled by an operator, so nothing changed. Only enable-application ends that");
      else if (state === "disabled" && content.some(({ refused }) => refused || known)) {
        const first = rules.length > 0 ? "policy changed. The rest is " : "";
        say(`${first}left as it is, because ${differs}. Use apply-applications`);
        if (rules.length > 0)
          work.push(() => applyEntry(tx, context.runtime, entry, { ...found, content: [] }));
      } else if (!known && content.some(({ refused }) => refused))
        results.push({ clientId, change: differs, refused: true });
      else if (content.length > 0 && known) mismatch.push(`${clientId}: ${differs}`);
      else {
        say(!known ? "registered" : rules.length > 0 ? "policy changed" : "unchanged");
        if (!known || rules.length > 0)
          work.push(() => applyEntry(tx, context.runtime, entry, found));
      }
    }
    if (mismatch.length > 0)
      throw new CatalogError(
        `${mismatch.join("; ")}. Nothing changed. Use plan-applications and apply-applications for what differs`,
      );
    for (const apply of work) await apply();
    for (const { clientId, state } of configured) {
      if (state !== "removed") continue;
      const [left] = await tx`SELECT 1 FROM iam.applications
        WHERE client_id = ${clientId} AND removed_at IS NULL`;
      const change = left ? "closed by the settings. Use remove-application to end it" : "removed";
      results.push({ clientId, change });
    }
    return results;
  });
}

/**
 * Sessions opened with a method go on until the application stops accepting it, so turning one off
 * takes effect only once the catalog says so too. Until then the application stays closed, and the
 * others go on. Nothing works without the portal, so that one stops the start.
 */
export async function openWithMethods(
  { sql, open }: Pick<Context, "sql" | "open">,
  enabled: readonly MethodId[],
): Promise<{ open: string[]; closed: string[] }> {
  const rows: { client_id: string; allowed_methods: MethodId[] }[] =
    await sql`SELECT client_id, allowed_methods FROM iam.applications
      WHERE enabled AND client_id = ANY(${sql.array([...open], "text")}) ORDER BY client_id`;
  const left = rows.flatMap(({ client_id: id, allowed_methods: methods }) => {
    const off = methods.filter((method) => !enabled.includes(method));
    return off.length > 0 ? [{ id, off }] : [];
  });
  const portal = left.find(({ id }) => id === ADMIN_CLIENT);
  if (portal)
    throw new Error(`admin accepts ${portal.off.join(", ")}, which the configuration turns off`);
  const closed = left.map(({ id }) => id);
  return { open: open.filter((id) => !closed.includes(id)), closed };
}
