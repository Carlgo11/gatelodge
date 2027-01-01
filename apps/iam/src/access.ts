import type { SQL } from "bun";
import { audit, auditRefusal, type EventType } from "./audit.ts";
import { type AuthenticationContext, contextOf, methodOf } from "./authentication.ts";
import { type Claims, ROLE, sends } from "./claims.ts";
import { PORTAL_CLIENT } from "./config.ts";
import { enqueueLater } from "./outbox.ts";
import { findProof, useProof } from "./passkeys.ts";
import { type PolicyEvaluator, type PolicyInput, PolicyUnavailable } from "./policy.ts";
import { askWithStep, betterEvidence } from "./policy-step.ts";
import {
  after,
  type Context,
  canonicalDigest,
  digestOf,
  isUuid,
  lockAdministration,
  lockPolicies,
  lockPrincipal,
  MINUTE,
  newSecret,
  Refused,
  type Tx,
} from "./runtime.ts";
import { holdSession, requireSession } from "./sessions.ts";
import { readSignals, type SignalSettings, type Signals } from "./signals.ts";

/** The administration portal. Its admission is ownership, which no group can give. */
export const ADMIN_CLIENT = PORTAL_CLIENT;
const OPERATION_LIFETIME = 5 * MINUTE;
/** Different changes one sign-in can leave waiting for verification in one application. */
const MAX_WAITING = 20;

export interface Target {
  action: string;
  resourceId: string;
  /** What exactly will change, for actions that need fresh verification. */
  change?: Record<string, string> | undefined;
}
interface Path {
  membership: string;
  grant: string;
}
interface Subject {
  /** Known even when access is refused, so a denial can name what was asked for. */
  resourceId?: string | undefined;
  permission?: string | undefined;
}
type Facts = Subject &
  (
    | { eligible: false; reason: string }
    | {
        eligible: true;
        input: Omit<PolicyInput, "boundProof" | "signals">;
        permission: string;
        paths: Path[];
      }
  );
interface FactsRow {
  enabled: boolean;
  requires_device_evidence: boolean;
  resource_id: string | null;
  kind: string | null;
  key: string | null;
  permission: string | null;
  account_live: boolean;
  sponsor_live: boolean;
  administration: boolean;
  is_owner: boolean;
  admitted: boolean;
  matches: Path[];
}

/**
 * Reads every fact in one statement at one time. Vetoes come first, then admission to the
 * application, then a path of membership, same group, grant, exact resource and action.
 */
export async function gatherFacts(
  sql: SQL | Tx,
  now: Date,
  open: readonly string[],
  subject: { principalId: string; clientId: string },
  { action, resourceId }: Target,
): Promise<Facts> {
  const [row]: FactsRow[] = await sql`
    WITH paths AS (SELECT membership, "grant", permission_key, resource_id
      FROM iam.live_paths(${now}) WHERE principal_id = ${subject.principalId})
    SELECT a.enabled AND a.client_id = ANY(${sql.array([...open], "text")}) AS enabled, a.requires_device_evidence, r.id AS resource_id, r.kind, r.key, c.key AS permission,
      p.state = 'active' AND (p.expires_at IS NULL OR p.expires_at > ${now}) AS account_live,
      p.sponsor_id IS NULL OR EXISTS (SELECT 1 FROM iam.principals s
        WHERE s.id = p.sponsor_id AND s.state = 'active' AND (s.expires_at IS NULL OR s.expires_at > ${now})) AS sponsor_live,
      a.client_id = ${ADMIN_CLIENT} AS administration,
      EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = p.id) AS is_owner,
      EXISTS (SELECT 1 FROM paths JOIN iam.resources e ON e.id = paths.resource_id
        WHERE e.application_id = a.id AND paths.permission_key = 'application.open') AS admitted,
      (SELECT coalesce(jsonb_agg(jsonb_build_object('membership', membership, 'grant', "grant")
          ORDER BY membership, "grant"), '[]') FROM paths
        WHERE paths.resource_id = r.id AND paths.permission_key = c.key) AS matches
    FROM iam.applications a CROSS JOIN iam.principals p
    LEFT JOIN iam.resources r ON r.id = ${isUuid(resourceId) ? resourceId : null}::uuid AND r.application_id = a.id
    LEFT JOIN iam.permissions c ON c.kind = r.kind AND c.action = ${action}
    WHERE a.client_id = ${subject.clientId} AND p.id = ${subject.principalId}`;
  if (!row) return { eligible: false, reason: "application_disabled" };
  const { resource_id: id, kind, key, permission } = row;
  const veto = (reason: string): Facts => ({
    eligible: false,
    reason,
    resourceId: id ?? undefined,
    permission: permission ?? undefined,
  });
  if (!row.enabled) return veto("application_disabled");
  if (!row.account_live) return veto("account_inactive");
  if (!row.sponsor_live) return veto("sponsor_inactive");
  if (row.requires_device_evidence !== false) return veto("device_evidence_missing");
  if (!id || !kind || !key || !permission) return veto("unknown_operation");
  if (row.administration) {
    // Owners only, and only to open it. Grants say nothing here, even if one exists.
    if (!row.is_owner || permission !== "application.open") return veto("not_owner");
  } else {
    if (!row.admitted) return veto("not_admitted");
    if (!(row.matches.length > 0)) return veto("no_grant");
  }
  return {
    eligible: true,
    resourceId: id,
    permission,
    input: {
      resource: { kind, application: subject.clientId, key },
      action,
      actionsHere: [action],
    },
    paths: row.administration ? [] : row.matches,
  };
}

export type Decision =
  | { id: string; outcome: "allow" | "deny" | "unavailable" }
  | { id: string; outcome: "step_up"; operation: string; expiresAt: Date };
type Verdict = { outcome: Decision["outcome"]; reason: string };

async function evaluate(
  evaluator: PolicyEvaluator,
  facts: Facts,
  signals: Signals,
  better: Parameters<typeof askWithStep>[2],
): Promise<Verdict> {
  if (!facts.eligible) return { outcome: "deny", reason: facts.reason };
  const plain = { ...facts.input, boundProof: false, signals };
  try {
    const outcome = await askWithStep(evaluator, plain, better);
    const reasons = { allow: "granted", step_up: "proof_needed", deny: "policy" } as const;
    return { outcome, reason: reasons[outcome] };
  } catch (error) {
    if (!(error instanceof PolicyUnavailable)) throw error;
    return { outcome: "unavailable", reason: "policy_unavailable" };
  }
}

export interface Reference {
  id: string;
  eventId: string;
  sessionId: string;
  principalId: string;
}

/**
 * How the portal's sessions are stored once its browser has them. What the issuer passed on never
 * matches this, so it opens nothing, even if the browser never brought it.
 */
export const portalDigest = (secret: string) => digestOf(`portal:${secret}`);

/**
 * The application's own session. Another application's reference never matches. Reading it extends
 * nothing, neither here nor in the SSO session.
 */
async function resolveReference(
  sql: SQL | Tx,
  now: Date,
  clientId: string,
  secret: string,
  digest = clientId === ADMIN_CLIENT ? portalDigest(secret) : digestOf(secret),
): Promise<Reference> {
  const [reference]: Reference[] = await sql`
    SELECT r.id, r.authentication_event_id AS "eventId", r.session_id AS "sessionId",
      r.principal_id AS "principalId"
    FROM iam.live_application_sessions(${now}) r JOIN iam.applications a ON a.id = r.application_id
    WHERE r.digest = ${digest} AND a.client_id = ${clientId}`;
  if (!reference) throw new Refused("invalid_session");
  return reference;
}

/**
 * For questions about the session itself. An application may treat the answer as "signed in", so it
 * holds only while the person could open the application right now, with evidence this build knows.
 */
export async function resolveUsable(
  sql: SQL | Tx,
  now: Date,
  open: readonly string[],
  clientId: string,
  secret: string,
  digest?: ReturnType<typeof digestOf>,
): Promise<Reference> {
  const reference = await resolveReference(sql, now, clientId, secret, digest);
  const [event] =
    await sql`SELECT * FROM iam.authentication_events WHERE id = ${reference.eventId}`;
  if (!methodOf(event)) throw new Refused("invalid_session");
  const [admission] = await sql`SELECT r.id FROM iam.resources r
    JOIN iam.applications a ON a.id = r.application_id
    WHERE a.client_id = ${clientId} AND r.kind = 'application'`;
  const target = { action: "open", resourceId: admission?.id ?? "" };
  const subject = { principalId: reference.principalId, clientId };
  if (!(await gatherFacts(sql, now, open, subject, target)).eligible)
    throw new Refused("invalid_session");
  return reference;
}

/**
 * The reference passed through the issuer. The portal's browser gets a new secret instead, so that
 * nothing the issuer stored can open the portal.
 */
export async function adoptPortalSession(
  { sql, runtime, open }: Context,
  secret: string,
  subject: string,
): Promise<string> {
  return sql.begin(async (tx) => {
    const given = digestOf(secret);
    const { id, principalId } = await resolveUsable(
      tx,
      runtime.now(),
      open,
      ADMIN_CLIENT,
      secret,
      given,
    );
    if (principalId !== subject) throw new Refused("invalid_session");
    const next = newSecret(runtime);
    const [adopted] = await tx`UPDATE iam.rp_sessions SET digest = ${portalDigest(next.secret)}
      WHERE id = ${id} AND digest = ${given} AND revoked_at IS NULL RETURNING id`;
    if (!adopted) throw new Refused("invalid_session");
    return next.secret;
  });
}

export interface ApplicationSession {
  authentication: AuthenticationContext;
  idleExpiresAt: Date;
  expiresAt: Date;
}
/** The limits and evidence of an application's own session. Reading them extends nothing. */
export async function describeApplicationSession(
  { sql, runtime, open }: Context,
  clientId: string,
  secret: string,
): Promise<ApplicationSession> {
  const { id } = await resolveUsable(sql, runtime.now(), open, clientId, secret);
  const [row] =
    await sql`SELECT r.idle_expires_at, r.absolute_expires_at, to_jsonb(e) AS event, e.occurred_at
    FROM iam.rp_sessions r JOIN iam.authentication_events e ON e.id = r.authentication_event_id
    WHERE r.id = ${id}`;
  return {
    authentication: contextOf({ ...row.event, occurred_at: row.occurred_at }),
    idleExpiresAt: row.idle_expires_at,
    expiresAt: row.absolute_expires_at,
  };
}

/**
 * An application reports that a person used it. IAM cannot tell a person from a timer, so this moves
 * only that application's own idle limit, never past its absolute limit.
 */
export async function recordApplicationActivity(
  context: Context,
  clientId: string,
  secret: string,
): Promise<ApplicationSession> {
  await context.sql.begin(async (tx) => {
    await lockPolicies(tx, "read");
    const [application] = await tx`SELECT session_idle_minutes FROM iam.applications
      WHERE client_id = ${clientId}`;
    const now = context.runtime.now();
    const { id } = await resolveUsable(tx, now, context.open, clientId, secret);
    const idle = after(now, application.session_idle_minutes * MINUTE);
    await tx`UPDATE iam.rp_sessions SET last_active_at = ${now},
        idle_expires_at = least(${idle}::timestamptz, absolute_expires_at)
      WHERE id = ${id} AND revoked_at IS NULL AND last_active_at <= ${now}`;
  });
  return describeApplicationSession(context, clientId, secret);
}

/** Signs the person out of one application. The SSO session and other applications go on. */
export async function endApplicationSession(
  context: Context,
  clientId: string,
  secret: string,
): Promise<void> {
  const { sql, runtime } = context;
  const { id, principalId } = await resolveReference(sql, runtime.now(), clientId, secret);
  await sql.begin(async (tx) => {
    // Waits for a change being applied for this person, like every sign-out.
    await lockPrincipal(tx, principalId);
    const at = runtime.now();
    const [ended] = await tx`UPDATE iam.rp_sessions SET revoked_at = ${at}
      WHERE id = ${id} AND revoked_at IS NULL RETURNING id`;
    if (!ended) throw new Refused("invalid_session");
    await audit(tx, {
      at,
      type: "application_session.ended",
      actor: { kind: "principal", id: principalId },
      targetId: id,
      details: { client: clientId },
    });
  });
}

/** What the application was told besides who it is. Names and IDs only. */
interface Told {
  claims?: string[];
  roles?: string[];
  refusedRoles?: string[];
}
interface DecisionRecord {
  told?: Told | undefined;
  id: string;
  at: Date;
  clientId: string;
  principalId: string;
  target: Target;
  facts: Facts;
  verdict: Verdict;
  policy: Policy;
  operation?: string | undefined;
  signals?: Signals | undefined;
  /** Seconds since the person verified with a passkey. */
  evidenceAge?: number | undefined;
}
/** The full explanation stays in restricted audit data. Callers get the outcome and the id. */
async function recordDecision(tx: Tx, entry: DecisionRecord): Promise<void> {
  const { facts, verdict, target } = entry;
  await audit(tx, {
    at: entry.at,
    type: "access.decided",
    actor: { kind: "principal", id: entry.principalId },
    ...(facts.resourceId ? { targetId: facts.resourceId } : {}),
    outcome: verdict.outcome === "allow" ? "success" : "denied",
    reason: verdict.reason,
    correlationId: entry.id,
    details: {
      client: entry.clientId,
      decision: verdict.outcome,
      // What this service was configured for. Nothing verified what the policy service loaded.
      expectedPolicy: entry.policy.revision,
      expectedPolicyDigest: entry.policy.digest,
      // Text from a caller is recorded only when it names something in the catalog.
      ...(facts.permission ? { permission: facts.permission } : {}),
      ...(entry.operation ? { operation: entry.operation } : {}),
      // Only their names. The values can be personal.
      ...(entry.signals ? { signals: Object.keys(entry.signals) } : {}),
      ...(entry.evidenceAge === undefined ? {} : { evidenceAge: entry.evidenceAge }),
      ...(facts.eligible ? { paths: facts.paths.map((p) => `${p.membership}/${p.grant}`) } : {}),
      ...(!facts.resourceId && isUuid(target.resourceId)
        ? { unknownResource: target.resourceId }
        : {}),
      ...entry.told,
      requested: target.action.slice(0, 63).replace(/[^a-z0-9_]/g, "?"),
    },
  });
}

/** What decides: the evaluator, and the policies it is expected to have. */
export interface Policy extends SignalSettings {
  evaluator: PolicyEvaluator;
  revision: string;
  /** Of the service's own copy of the files. */
  digest: string;
}
const requestDigest = ({ action, resourceId, change }: Target) =>
  canonicalDigest({ action, resourceId, change: change ?? {} });

const unknownReference = (clientId: string) =>
  ({
    type: "access.decided",
    actor: { kind: "anonymous" },
    details: { client: clientId },
  }) as const;

/** Time passes while waiting for a lock, and a policy may have weighed the time. */
const ANSWER_LIFETIME = 5000;

/** What the answer was about. The policy is not told which resource, so that is compared here. */
const askedAbout = ({ resourceId, permission, input }: Extract<Facts, { eligible: true }>) => ({
  resourceId,
  permission,
  input,
});

/** Facts as they are now. The policy's answer counts only if they are what it was asked about. */
async function confirm(
  tx: Tx,
  now: Date,
  open: readonly string[],
  subject: { principalId: string; clientId: string },
  target: Target,
  asked: Facts,
  { now: askedAt }: Pick<Signals, "now">,
  verdict: Verdict,
): Promise<{ facts: Facts; verdict: Verdict }> {
  if (verdict.outcome !== "allow" && verdict.outcome !== "step_up")
    return { facts: asked, verdict };
  const facts = await gatherFacts(tx, now, open, subject, target);
  if (!facts.eligible) return { facts, verdict: { outcome: "deny", reason: facts.reason } };
  if (!asked.eligible || !Bun.deepEquals(askedAbout(facts), askedAbout(asked)))
    return { facts, verdict: { outcome: "deny", reason: "facts_changed" } };
  if (now.getTime() - new Date(askedAt).getTime() > ANSWER_LIFETIME)
    return { facts, verdict: { outcome: "unavailable", reason: "policy_answer_too_old" } };
  return { facts, verdict };
}

/** Who is asking and about what, for refusals after the reference has been accepted. */
const refusalBy = (type: EventType, principalId: string, clientId: string, details: object) => ({
  type,
  actor: { kind: "principal", id: principalId } as const,
  details: { client: clientId, ...details },
});
/** Identifiers only. Anything else a caller typed stays out of the audit log. */
const named = (names: Record<string, string>) =>
  Object.fromEntries(Object.entries(names).filter(([, value]) => isUuid(value)));

/** Decides one action for the person behind an application's session reference. */
export async function check(
  context: Context,
  policy: Policy,
  clientId: string,
  secret: string,
  target: Target,
): Promise<Decision> {
  const { principalId, sessionId, eventId } = await auditRefusal(
    context,
    unknownReference(clientId),
    () => resolveReference(context.sql, context.runtime.now(), clientId, secret),
  );
  const about = named({ resource: target.resourceId });
  const refusal = refusalBy("access.decided", principalId, clientId, about);
  return auditRefusal(context, refusal, async () => {
    const subject = { principalId, clientId };
    const asked = await gatherFacts(
      context.sql,
      context.runtime.now(),
      context.open,
      subject,
      target,
    );
    const about = { ...subject, sessionId, now: context.runtime.now() };
    const signals = await readSignals(context.sql, policy, about, eventId);
    const answer = await evaluate(policy.evaluator, asked, signals, { boundProof: true });
    const id = crypto.randomUUID();
    return context.sql.begin(async (tx): Promise<Decision> => {
      // One at a time for each sign-in and application, so the count of waiting changes is exact.
      // Taken before the clock is read, because time passes while waiting.
      if (answer.outcome === "step_up")
        await tx`SELECT pg_advisory_xact_lock(hashtextextended(${`${sessionId}/${clientId}`}, 0))`;
      const at = context.runtime.now();
      const reference = await resolveReference(tx, at, clientId, secret);
      const { facts, verdict } = await confirm(
        tx,
        at,
        context.open,
        subject,
        target,
        asked,
        signals,
        answer,
      );
      const entry = { id, at, clientId, principalId, target, facts, verdict, policy, signals };
      if (verdict.outcome !== "step_up" || !facts.eligible) {
        await recordDecision(tx, entry);
        return { id, outcome: verdict.outcome === "step_up" ? "deny" : verdict.outcome };
      }
      const offered = await offerOperation(tx, at, reference, facts.permission, target);
      await recordDecision(tx, { ...entry, operation: offered.operation });
      return { id, outcome: "step_up", ...offered };
    });
  });
}

/** The operation to verify. Asking again soon offers the same one, so questions do not pile up. */
async function offerOperation(
  tx: Tx,
  at: Date,
  reference: Reference,
  permission: string,
  target: Target,
): Promise<{ operation: string; expiresAt: Date }> {
  const digest = requestDigest(target);
  const [open] = await tx`SELECT id, expires_at FROM iam.operations
    WHERE rp_session_id = ${reference.id} AND request_digest = ${digest} AND applied_at IS NULL
      AND expires_at > ${after(at, OPERATION_LIFETIME / 2)} ORDER BY expires_at DESC LIMIT 1`;
  if (open) return { operation: open.id, expiresAt: open.expires_at };
  const [waiting]: [{ operations: number }] =
    await tx`SELECT count(*)::int AS operations FROM iam.operations o
      JOIN iam.rp_sessions r ON r.id = o.rp_session_id
      JOIN iam.rp_sessions mine ON mine.session_id = r.session_id AND mine.application_id = r.application_id
    WHERE mine.id = ${reference.id} AND o.applied_at IS NULL AND o.expires_at > ${at}`;
  if (waiting.operations >= MAX_WAITING) throw new Refused("too_many_operations");
  const operation = crypto.randomUUID();
  const expiresAt = after(at, OPERATION_LIFETIME);
  await tx`INSERT INTO iam.operations (id, rp_session_id, permission_key, resource_id,
      request_digest, change, created_at, expires_at)
    VALUES (${operation}, ${reference.id}, ${permission}, ${target.resourceId}, ${digest},
      ${JSON.stringify(target.change ?? {})}::text::jsonb, ${at}, ${expiresAt})`;
  return { operation, expiresAt };
}

/**
 * Applies one verified operation once. The policy is asked first, so no lock is held while waiting.
 * Under the lock every fact is read again, and the answer counts only if nothing changed.
 */
export async function applyOperation(
  context: Context,
  policy: Policy,
  clientId: string,
  secret: string,
  operation: string,
  target: Target,
): Promise<Decision> {
  const { sql, runtime } = context;
  const reference = await auditRefusal(context, unknownReference(clientId), () =>
    resolveReference(sql, runtime.now(), clientId, secret),
  );
  const { principalId } = reference;
  const about = named({ resource: target.resourceId, operation });
  const refusal = refusalBy("operation.applied", principalId, clientId, about);
  return auditRefusal(context, refusal, async () => {
    const isPending = async (from: SQL | Tx, now: Date) => {
      if (!isUuid(operation)) return false;
      const [pending] = await from`SELECT 1 FROM iam.operations
        WHERE id = ${operation} AND rp_session_id = ${reference.id}
          AND request_digest = ${requestDigest(target)} AND applied_at IS NULL AND expires_at > ${now}`;
      return pending !== undefined;
    };
    if (!(await isPending(sql, runtime.now()))) throw new Refused("invalid_operation");
    const subject = { principalId, clientId };
    const before = await gatherFacts(sql, runtime.now(), context.open, subject, target);
    let verdict: Verdict = { outcome: "deny", reason: "policy" };
    let signals: Signals | undefined;
    if (!before.eligible) verdict = { outcome: "deny", reason: before.reason };
    else {
      await findProof(sql, runtime.now(), { id: reference.sessionId }, "operation", operation);
      try {
        const about = { ...subject, sessionId: reference.sessionId, now: runtime.now() };
        signals = await readSignals(sql, policy, about, reference.eventId);
        const answer = await policy.evaluator({ ...before.input, boundProof: true, signals });
        if (answer === "allow") verdict = { outcome: "allow", reason: "granted" };
      } catch (error) {
        if (!(error instanceof PolicyUnavailable)) throw error;
        verdict = { outcome: "unavailable", reason: "policy_unavailable" };
      }
    }
    const id = crypto.randomUUID();
    const entry = { id, clientId, principalId, target, policy, operation, signals };
    return sql.begin(async (tx): Promise<Decision> => {
      const finish = async (at: Date, facts: Facts, final: Verdict, evidenceAge?: number) => {
        await recordDecision(tx, { ...entry, at, facts, verdict: final, evidenceAge });
        return { id, outcome: final.outcome === "step_up" ? "deny" : final.outcome } as const;
      };
      // Only a change takes the locks that everyone else needs.
      if (verdict.outcome !== "allow" || !signals) return finish(runtime.now(), before, verdict);
      await lockAdministration(tx);
      await lockPrincipal(tx, principalId);
      // Every wait comes before the clock is read. Access that ends meanwhile must not count.
      await tx`SELECT 1 FROM iam.operations WHERE id = ${operation} FOR UPDATE`;
      const now = runtime.now();
      await resolveReference(tx, now, clientId, secret);
      const confirmed = await confirm(
        tx,
        now,
        context.open,
        subject,
        target,
        before,
        signals,
        verdict,
      );
      if (confirmed.verdict.outcome !== "allow")
        return finish(now, confirmed.facts, confirmed.verdict);
      const proof = await findProof(tx, now, { id: reference.sessionId }, "operation", operation);
      await useProof(tx, now, proof.id);
      if (!(await isPending(tx, now))) throw new Refused("invalid_operation");
      const [applied] = await tx`UPDATE iam.operations SET applied_at = ${now}
        WHERE id = ${operation} AND applied_at IS NULL RETURNING id`;
      if (!applied) throw new Refused("invalid_operation");
      await audit(tx, { at: now, ...refusal, targetId: operation, correlationId: id });
      const age = Math.round((now.getTime() - proof.verifiedAt.getTime()) / 1000);
      return finish(now, confirmed.facts, confirmed.verdict, age);
    });
  });
}

/** This application has used this code challenge before, in another request or sign-in. */
export class RepeatedChallenge extends Error {
  override readonly name = "RepeatedChallenge";
}
/** How a sign-in is protected: its PKCE challenge, and the issuer's name for this one request. */
export interface Protection {
  codeChallenge: string;
  hasNonce: boolean;
  request: string;
  /** The issuer's name for what it keeps of this sign-in, to delete it later. */
  consentId: string;
}
async function useChallenge(
  tx: Tx,
  applicationId: string,
  { codeChallenge, request }: Protection,
  /** Where the same sign-in may use it again. A challenge that everybody shares still shows. */
  sessionId: string | null,
) {
  const [challenge, answered] = [digestOf(codeChallenge), digestOf(request)];
  // Waits for another request that is using it right now.
  await tx`INSERT INTO iam.used_challenges (application_id, challenge_digest, request_digest, session_id)
    VALUES (${applicationId}, ${challenge}, ${answered}, ${sessionId}) ON CONFLICT DO NOTHING`;
  const [mine] = await tx`SELECT 1 FROM iam.used_challenges WHERE application_id = ${applicationId}
    AND challenge_digest = ${challenge} 
      AND (request_digest = ${answered} OR session_id = ${sessionId}::uuid)`;
  if (!mine) throw new RepeatedChallenge();
}

interface AskedRole {
  key: string;
  target: Target;
  facts: Facts;
  answer: Verdict;
}
/** What the policies say about each role that the person holds in this application. */
async function askRoles(
  { sql, open }: Context,
  policy: Policy,
  applicationId: string,
  subject: { principalId: string; clientId: string },
  now: Date,
  signals: Signals,
): Promise<AskedRole[]> {
  const roles: { id: string; key: string }[] = await sql`SELECT id, key FROM iam.resources
    WHERE application_id = ${applicationId} AND kind = ${ROLE.kind} ORDER BY key COLLATE "C"`;
  const asked = await Promise.all(
    roles.map(async ({ id, key }) => {
      const target = { action: ROLE.action, resourceId: id };
      const facts = await gatherFacts(sql, now, open, subject, target);
      if (!facts.eligible) return [];
      return [
        { key, target, facts, answer: await evaluate(policy.evaluator, facts, signals, null) },
      ];
    }),
  );
  return asked.flat();
}

/** Admits a signed-in person and opens a session of the application's own, with its own reference. */
export async function openApplication(
  context: Context,
  policy: Policy,
  loginSession: string,
  clientId: string,
  /** The login this came from. Defaults to the newest one of the session. */
  eventId?: string,
  /** Whether this request can be answered with a passkey at all. */
  passkeyFits = true,
  protection?: Protection,
): Promise<{
  decision: Decision;
  reference?: string;
  /** What the ID token says about the person beyond their ID. Only with a reference. */
  claims?: Record<string, unknown>;
  /** Refused now, but the policy would allow it right after a new passkey check. */
  signInAgain?: boolean;
}> {
  const session = await requireSession(context, loginSession, "login");
  const { principalId } = session;
  const now = context.runtime.now();
  const [admission] = await context.sql`
    SELECT r.id, r.application_id, a.claims FROM iam.resources r JOIN iam.applications a ON a.id = r.application_id
    WHERE a.client_id = ${clientId} AND r.kind = 'application'`;
  const target = { action: "open", resourceId: admission?.id ?? "" };
  const subject = { principalId, clientId };
  const claims: Claims = admission?.claims ?? {};
  const asked = await gatherFacts(context.sql, now, context.open, subject, target);
  const [login] = await context.sql`SELECT s.authentication_event_id AS event,
      (SELECT 'passkey' = ANY(allowed_methods) FROM iam.applications WHERE client_id = ${clientId}) AS passkey
    FROM iam.sessions s WHERE s.id = ${session.id}`;
  const about = { ...subject, sessionId: session.id, now };
  const event = eventId ?? login.event;
  const signals = await readSignals(context.sql, policy, about, event);
  // Here the better evidence is a new sign-in, if this application takes one with a passkey.
  const better = passkeyFits && login.passkey ? betterEvidence("application", signals) : null;
  const answer = await evaluate(policy.evaluator, asked, signals, better);
  const roles =
    answer.outcome === "allow" && sends(claims, "roles")
      ? await askRoles(context, policy, admission.application_id, subject, now, signals)
      : [];
  const id = crypto.randomUUID();
  return context.sql.begin(async (tx) => {
    await holdSession(tx, context, session);
    // Holds the application's policy still, so a change to it cannot miss this session.
    await lockPolicies(tx, "read");
    // The last wait is over, so check once more with the time as it is now.
    const at = await holdSession(tx, context, session);
    const confirmed = await confirm(tx, at, context.open, subject, target, asked, signals, answer);
    const { facts } = confirmed;
    let { verdict } = confirmed;
    const held: string[] = [];
    const told: Required<Pick<Told, "roles" | "refusedRoles">> = { roles: [], refusedRoles: [] };
    for (const role of verdict.outcome === "allow" ? roles : []) {
      const now = await confirm(
        tx,
        at,
        context.open,
        subject,
        role.target,
        role.facts,
        signals,
        role.answer,
      );
      // Leaving it out would look as if it had been taken away.
      if (now.verdict.outcome === "unavailable") verdict = now.verdict;
      if (now.verdict.outcome === "allow") {
        held.push(role.key);
        told.roles.push(role.target.resourceId);
      } else if (role.answer.outcome === "deny") told.refusedRoles.push(role.target.resourceId);
    }
    const [current] = await tx`SELECT claims FROM iam.applications
      WHERE id = ${admission?.application_id ?? null}::uuid`;
    // What was asked about is not what would be sent.
    if (verdict.outcome === "allow" && !Bun.deepEquals(current?.claims, claims))
      throw new Refused("invalid_session");
    const names = Object.keys(claims).sort();
    const entry = {
      ...{ id, at, clientId, principalId, target, facts, verdict, policy, signals },
      told:
        verdict.outcome === "allow" && names.length > 0
          ? { claims: names, ...(sends(claims, "roles") ? told : {}) }
          : undefined,
    };
    await recordDecision(tx, entry);
    const { outcome } = verdict;
    if (outcome === "step_up")
      return { decision: { id, outcome: "deny" as const }, signInAgain: true };
    if (outcome !== "allow") return { decision: { id, outcome } };
    const [limits] =
      await tx`SELECT a.session_absolute_minutes AS absolute, a.session_idle_minutes AS idle,
        a.max_authentication_age_minutes AS age, a.allowed_methods AS methods, a.nonce, a.challenge,
        (SELECT to_jsonb(e) FROM iam.sessions s JOIN iam.authentication_events e
            ON e.id = coalesce(${eventId ?? null}::uuid, s.authentication_event_id) AND e.principal_id = s.principal_id
          WHERE s.id = ${session.id}) AS event,
        p.expires_at AS account_ends, p.display_name AS name, p.email
      FROM iam.applications a JOIN iam.principals p ON p.id = ${principalId}
      WHERE a.id = ${admission.application_id}`;
    const evidence = contextOf({
      ...limits.event,
      occurred_at: new Date(limits.event?.occurred_at),
    });
    // The rules may have changed since the caller looked.
    const oldest = limits.age === null ? null : after(at, -limits.age * MINUTE);
    if (!limits.methods.includes(evidence.method) || (oldest && evidence.time < oldest))
      throw new Refused("invalid_session");
    if (protection && !protection.hasNonce && limits.nonce !== "optional")
      throw new Refused("invalid_session");
    const earliest = (...ends: (Date | null)[]) =>
      new Date(Math.min(...ends.filter((d) => d !== null).map(Number)));
    const absolute = earliest(after(at, limits.absolute * MINUTE), limits.account_ends);
    const { secret, digest } = newSecret(context.runtime);
    await tx`INSERT INTO iam.rp_sessions (id, digest, application_id, session_id, principal_id,
        authentication_event_id, created_at, last_active_at, idle_expires_at, absolute_expires_at)
      VALUES (${crypto.randomUUID()}, ${digest}, ${admission.application_id}, ${session.id},
        ${principalId}, ${evidence.eventId}, ${at}, ${at},
        ${earliest(after(at, limits.idle * MINUTE), absolute)}, ${absolute})`;
    // Last, so that only a sign-in that is complete uses it up, and nothing remains of one refused here.
    // With a nonce too, because whoever writes the link could add one to get around this.
    if (protection && limits.nonce === "optional") {
      const again = limits.challenge === "session" ? session.id : null;
      await useChallenge(tx, admission.application_id, protection, again);
    }
    if (protection && names.length > 0)
      await enqueueLater(tx, at, session.expiresAt, {
        type: "consent.ended",
        principalId,
        consentId: protection.consentId,
      });
    const values = { name: limits.name, email: limits.email, roles: held };
    return {
      decision: { id, outcome },
      reference: secret,
      claims: Object.fromEntries([
        ...Object.entries(claims).map(([name, source]) => [name, values[source]]),
        // An owner typed the address, and nobody proved it. Left out, each application would guess.
        ...(sends(claims, "email") ? [["email_verified", false]] : []),
      ]),
    };
  });
}
