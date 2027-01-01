import {
  type AuthenticationResponseJSON,
  generateAuthenticationOptions,
  generateRegistrationOptions,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import type { SQL } from "bun";
import { audit, auditRefusal } from "./audit.ts";
import { ASSURANCE_VERSION } from "./authentication.ts";
import { correlation } from "./correlation.ts";
import { enqueue } from "./outbox.ts";
import { isPlain } from "./plain.ts";
import {
  after,
  type Context,
  digestOf,
  isUniqueViolation,
  isUuid,
  lockAdministration,
  MINUTE,
  newSecret,
  Refused,
  type Tx,
} from "./runtime.ts";
import {
  type Established,
  establishSession,
  findPrevious,
  holdSession,
  type Login,
  type Previous,
  requirePasskey,
  requireSession,
  type SessionView,
  type SsoLimits,
  shareForSignIn,
} from "./sessions.ts";

const CEREMONY_LIFETIME = 2 * MINUTE;
const PROOF_LIFETIME = 5 * MINUTE;
/** Well past any use of a ceremony or its proof. The audit log is the lasting record. */
const CEREMONY_RETENTION = 60 * MINUTE;
const OWNER_KEYS = 2;

export interface Site {
  readonly loginOrigin: string;
  readonly rpId: string;
  sessions: SsoLimits;
}
export type StepUp =
  | { purpose: "add_key" }
  | { purpose: "revoke_key"; credentialId: string }
  | { purpose: "operation"; operationId: string };
export interface Assertion {
  ceremony: string;
  response: AuthenticationResponseJSON;
}

interface Ceremony {
  kind: "registration" | "authentication";
  purpose: "enroll" | "add_key" | "login" | "revoke_key" | "operation";
  binding: string;
  session?: SessionView;
  targetId?: string | undefined;
  proofId?: string | undefined;
  /** The issuer's login request that this check answers. */
  loginChallenge?: string | undefined;
}

async function recordCeremony(context: Context, challenge: string, ceremony: Ceremony) {
  const id = crypto.randomUUID();
  const now = context.runtime.now();
  // Each new attempt clears a few finished ones, so abandoned attempts cannot pile up.
  await context.sql`DELETE FROM iam.ceremonies WHERE id IN (
    SELECT id FROM iam.ceremonies c WHERE created_at <= ${after(now, -CEREMONY_RETENTION)}
      AND NOT EXISTS (SELECT 1 FROM iam.ceremonies WHERE proof_id = c.id)
    ORDER BY created_at LIMIT 10 FOR UPDATE SKIP LOCKED)`;
  await context.sql`
    INSERT INTO iam.ceremonies (id, kind, purpose, challenge_digest, binding_digest, session_id,
      principal_id, target_id, proof_id, login_request_digest, created_at, expires_at)
    VALUES (${id}, ${ceremony.kind}, ${ceremony.purpose}, ${digestOf(challenge)},
      ${digestOf(ceremony.binding)}, ${ceremony.session?.id ?? null},
      ${ceremony.session?.principalId ?? null}, ${ceremony.targetId ?? null},
      ${ceremony.proofId ?? null}, ${ceremony.loginChallenge ? digestOf(ceremony.loginChallenge) : null},
      ${now}, ${after(now, CEREMONY_LIFETIME)})`;
  return id;
}

interface ClaimedRow {
  id: string;
  purpose: Ceremony["purpose"];
  challenge_digest: Uint8Array;
  target_id: string | null;
  proof_id: string | null;
}
/** Spends the ceremony before anything is verified, so every attempt needs a new challenge. */
async function claimCeremony(
  { sql, runtime }: Context,
  id: string,
  kind: Ceremony["kind"],
  binding: string,
  sessionId: string | null,
  loginChallenge?: string,
): Promise<ClaimedRow> {
  if (!isUuid(id)) throw new Refused("invalid_ceremony");
  const now = runtime.now();
  const [ceremony] = await sql<ClaimedRow[]>`
    UPDATE iam.ceremonies SET claimed_at = ${now}
    WHERE id = ${id} AND kind = ${kind} AND binding_digest = ${digestOf(binding)}
      AND session_id IS NOT DISTINCT FROM ${sessionId}::uuid
      AND login_request_digest IS NOT DISTINCT FROM ${loginChallenge ? digestOf(loginChallenge) : null}::bytea
      AND claimed_at IS NULL AND expires_at > ${now}
    RETURNING id, purpose, challenge_digest, target_id, proof_id`;
  if (!ceremony) throw new Refused("invalid_ceremony");
  return ceremony;
}

const expectations = (site: Site, challengeDigest: Uint8Array) => ({
  expectedChallenge: (challenge: string) =>
    digestOf(challenge).equals(Buffer.from(challengeDigest)),
  expectedOrigin: site.loginOrigin,
  expectedRPID: site.rpId,
  requireUserVerification: true,
});
const freshChallenge = (context: Context) => new Uint8Array(context.runtime.random(32));

/** An unused step-up from this session, verified within the last five minutes. */
export async function findProof(
  sql: SQL | Tx,
  now: Date,
  session: { id: string },
  purpose: StepUp["purpose"],
  targetId: string | null,
): Promise<{ id: string; verifiedAt: Date }> {
  const [proof] = await sql<{ id: string; verified_at: Date }[]>`
    SELECT id, verified_at FROM iam.ceremonies
    WHERE session_id = ${session.id} AND kind = 'authentication' AND purpose = ${purpose}
      AND target_id IS NOT DISTINCT FROM ${targetId}::uuid
      AND verified_at > ${after(now, -PROOF_LIFETIME)} AND proof_used_at IS NULL
    ORDER BY verified_at DESC LIMIT 1`;
  if (!proof) throw new Refused("proof_required");
  return { id: proof.id, verifiedAt: proof.verified_at };
}

/** Spends a proof inside the transaction that makes the change. */
export async function useProof(tx: Tx, now: Date, proofId: string | null): Promise<void> {
  const [used] = await tx`
    UPDATE iam.ceremonies SET proof_used_at = ${now}
    WHERE id = ${proofId} AND verified_at > ${after(now, -PROOF_LIFETIME)} AND proof_used_at IS NULL
    RETURNING id`;
  if (!used) throw new Refused("proof_required");
}

export async function beginRegistration(
  context: Context,
  site: Site,
  sessionSecret: string,
): Promise<{ ceremony: string; options: PublicKeyCredentialCreationOptionsJSON }> {
  const session = requirePasskey(await requireSession(context, sessionSecret));
  const enrolling = session.kind === "enrollment";
  const proofId = enrolling
    ? undefined
    : (await findProof(context.sql, context.runtime.now(), session, "add_key", null)).id;
  const [principal] = await context.sql<[{ webauthn_handle: Uint8Array }]>`
    SELECT webauthn_handle FROM iam.principals WHERE id = ${session.principalId}`;
  const existing = await context.sql<{ credential_id: Uint8Array }[]>`
    SELECT credential_id FROM iam.credentials
    WHERE principal_id = ${session.principalId} AND kind = 'passkey' AND revoked_at IS NULL`;
  const options = await generateRegistrationOptions({
    rpName: site.rpId,
    rpID: site.rpId,
    userName: session.email,
    userDisplayName: session.displayName,
    userID: new Uint8Array(principal.webauthn_handle),
    challenge: freshChallenge(context),
    attestationType: "none",
    excludeCredentials: existing.map((row) => ({
      id: Buffer.from(row.credential_id).toString("base64url"),
    })),
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  });
  const ceremony = await recordCeremony(context, options.challenge, {
    kind: "registration",
    purpose: enrolling ? "enroll" : "add_key",
    binding: sessionSecret,
    session,
    proofId,
  });
  return { ceremony, options };
}

export async function finishRegistration(
  context: Context,
  site: Site,
  sessionSecret: string,
  input: { ceremony: string; label: string; response: RegistrationResponseJSON },
): Promise<{ activated: boolean; remaining: number }> {
  const session = requirePasskey(await requireSession(context, sessionSecret));
  const actor = { kind: "principal", id: session.principalId } as const;
  return auditRefusal(context, { type: "credential.added", actor }, async () => {
    const label = keyName(input.label);
    const ceremony = await claimCeremony(
      context,
      input.ceremony,
      "registration",
      sessionSecret,
      session.id,
    );
    const result = await verifyRegistrationResponse({
      ...expectations(site, ceremony.challenge_digest),
      response: input.response,
    }).catch(() => null);
    if (!result?.verified || !result.registrationInfo.userVerified)
      throw new Refused("invalid_credential");
    const { credential, credentialDeviceType, credentialBackedUp } = result.registrationInfo;

    try {
      return await context.sql.begin(async (tx) => {
        await lockAdministration(tx);
        const now = await holdSession(tx, context, session);
        if (ceremony.purpose === "add_key") await useProof(tx, now, ceremony.proof_id);
        const credentialId = crypto.randomUUID();
        await tx`
        INSERT INTO iam.credentials (id, credential_id, principal_id, public_key, counter, transports,
          backup_eligible, backup_state, label, created_at)
        VALUES (${credentialId}, ${Buffer.from(credential.id, "base64url")}, ${session.principalId},
          ${Buffer.from(credential.publicKey)}, ${credential.counter},
          ARRAY(SELECT jsonb_array_elements_text(${JSON.stringify(credential.transports ?? [])}::text::jsonb)),
          ${credentialDeviceType === "multiDevice"}, ${credentialBackedUp}, ${label}, ${now})`;
        await tx`UPDATE iam.ceremonies SET verified_at = ${now} WHERE id = ${ceremony.id}`;
        await audit(tx, { at: now, type: "credential.added", actor, targetId: credentialId });
        if (session.kind === "login") return { activated: false, remaining: 0 };
        // Others may add more ways to sign in, and then finish.
        const [owner] =
          await tx`SELECT 1 FROM iam.owners WHERE principal_id = ${session.principalId}`;
        return owner ? activateWhenReady(tx, now, session) : { activated: false, remaining: 0 };
      });
    } catch (error) {
      // A credential ID belongs to one account forever.
      if (isUniqueViolation(error)) throw new Refused("invalid_credential");
      throw error;
    }
  });
}

/** Activates an account once its person has added every way to sign in that they want. */
export async function finishEnrollment(context: Context, sessionSecret: string): Promise<void> {
  const session = await requireSession(context, sessionSecret, "enrollment");
  const actor = { kind: "principal", id: session.principalId } as const;
  await auditRefusal(context, { type: "principal.activated", actor }, () =>
    context.sql.begin(async (tx) => {
      await lockAdministration(tx);
      const now = await holdSession(tx, context, session);
      const { activated } = await activateWhenReady(tx, now, session);
      if (!activated) throw new Refused("last_credential");
    }),
  );
}

/** Ordinary accounts need any one credential. An owner needs two passkeys. */
async function activateWhenReady(tx: Tx, now: Date, session: SessionView) {
  const id = session.principalId;
  const [facts] = await tx<[{ is_owner: boolean; keys: number; credentials: number }]>`
    SELECT EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = ${id}) AS is_owner,
      iam.usable_keys(${id})::int AS keys,
      (SELECT count(*)::int FROM iam.credentials WHERE principal_id = ${id} AND revoked_at IS NULL) AS credentials`;
  const remaining = facts.is_owner
    ? Math.max(0, OWNER_KEYS - facts.keys)
    : Number(facts.credentials === 0);
  if (remaining > 0) return { activated: false, remaining };
  const [activated] = await tx`
    UPDATE iam.principals SET state = 'active', version = version + 1
    WHERE id = ${id} AND state IN ('pending', 'recovering') RETURNING id`;
  if (!activated) throw new Refused("invalid_session");
  await tx`UPDATE iam.sessions SET revoked_at = ${now}
    WHERE principal_id = ${id} AND kind = 'enrollment' AND revoked_at IS NULL`;
  const actor = { kind: "principal", id } as const;
  await audit(tx, { at: now, type: "principal.activated", actor, targetId: id });
  if (facts.is_owner) {
    const [opened] = await tx`UPDATE iam.installation SET state = 'active', activated_at = ${now}
      WHERE state = 'pending' RETURNING state`;
    if (opened) await audit(tx, { at: now, type: "installation.activated", actor, targetId: id });
  }
  return { activated: true, remaining: 0 };
}

export async function beginLogin(
  context: Context,
  site: Site,
  loginChallenge?: string,
): Promise<{ binding: string; ceremony: string; options: PublicKeyCredentialRequestOptionsJSON }> {
  const options = await generateAuthenticationOptions({
    rpID: site.rpId,
    userVerification: "required",
    challenge: freshChallenge(context),
  });
  const binding = newSecret(context.runtime).secret;
  const ceremony = await recordCeremony(context, options.challenge, {
    kind: "authentication",
    purpose: "login",
    binding,
    loginChallenge,
  });
  return { binding, ceremony, options };
}

/** Only what an application, or the portal, started from this very session can be verified. */
async function requirePendingOperation(
  { sql, runtime, open }: Context,
  session: SessionView,
  id: string,
): Promise<void> {
  if (!isUuid(id)) throw new Refused("not_found");
  const [pending] = await sql`
    SELECT 1 FROM (SELECT id, rp_session_id, applied_at, expires_at FROM iam.operations
      UNION ALL SELECT id, rp_session_id, applied_at, expires_at FROM iam.changes) o
    JOIN iam.rp_sessions r ON r.id = o.rp_session_id
    JOIN iam.applications a ON a.id = r.application_id
      AND a.enabled AND a.client_id = ANY(${sql.array([...open], "text")})
    WHERE o.id = ${id} AND r.session_id = ${session.id} AND r.revoked_at IS NULL
      AND o.applied_at IS NULL AND o.expires_at > ${runtime.now()}`;
  if (!pending) throw new Refused("not_found");
}

/** Only passkeys have a credential ID. */
type KeyRow =
  | { id: string; kind: "passkey"; credential_id: Uint8Array }
  | { id: string; kind: "password"; credential_id: null };
export async function beginStepUp(
  context: Context,
  site: Site,
  sessionSecret: string,
  target: StepUp,
): Promise<{ ceremony: string; options: PublicKeyCredentialRequestOptionsJSON }> {
  const session = requirePasskey(await requireSession(context, sessionSecret, "login"));
  const targetId =
    target.purpose === "revoke_key"
      ? target.credentialId
      : target.purpose === "operation"
        ? target.operationId
        : undefined;
  const mine = await context.sql<KeyRow[]>`SELECT id, credential_id, kind FROM iam.credentials
    WHERE principal_id = ${session.principalId} AND revoked_at IS NULL`;
  if (target.purpose === "revoke_key" && !mine.some((row) => row.id === targetId))
    throw new Refused("not_found");
  if (target.purpose === "operation")
    await requirePendingOperation(context, session, target.operationId);
  const options = await generateAuthenticationOptions({
    rpID: site.rpId,
    userVerification: "required",
    challenge: freshChallenge(context),
    allowCredentials: mine
      .filter((row) => row.kind === "passkey")
      .map((row) => ({
        id: Buffer.from(row.credential_id).toString("base64url"),
      })),
  });
  const ceremony = await recordCeremony(context, options.challenge, {
    kind: "authentication",
    purpose: target.purpose,
    binding: sessionSecret,
    session,
    targetId,
  });
  return { ceremony, options };
}

interface KnownRow {
  id: string;
  public_key: Uint8Array;
  counter: number;
  principal_id: string;
  webauthn_handle: Uint8Array;
}
type Verified = Omit<Login, "method">;

/** Verifies an assertion, then records it together with whatever it permits. */
async function authenticate<T>(
  context: Context,
  site: Site,
  input: Assertion,
  binding: string,
  session: SessionView | null,
  commit: (tx: Tx, verified: Verified) => Promise<T>,
  loginChallenge?: string,
  previous?: Previous,
): Promise<T> {
  const correlationId = correlation();
  const actor = session
    ? ({ kind: "principal", id: session.principalId } as const)
    : ({ kind: "anonymous" } as const);
  return auditRefusal(
    context,
    { type: "authentication.failed", actor, correlationId },
    async () => {
      const ceremony = await claimCeremony(
        context,
        input.ceremony,
        "authentication",
        binding,
        session?.id ?? null,
        loginChallenge,
      );
      const rawId = Buffer.from(input.response.id, "base64url");
      const [known] = await context.sql<KnownRow[]>`
      SELECT c.id, c.public_key, c.counter::float8 AS counter, p.id AS principal_id, p.webauthn_handle
      FROM iam.credentials c JOIN iam.principals p ON p.id = c.principal_id
      WHERE c.credential_id = ${rawId} AND c.kind = 'passkey' AND c.revoked_at IS NULL`;
      if (!known || (session && known.principal_id !== session.principalId))
        throw new Refused("invalid_credential");
      const handle = input.response.response.userHandle;
      // Always present for a discoverable credential. Optional when the server named the credential.
      const handleMatches =
        typeof handle === "string"
          ? Buffer.from(handle, "base64url").equals(Buffer.from(known.webauthn_handle))
          : session !== null;
      if (!handleMatches) throw new Refused("invalid_credential");
      const result = await verifyAuthenticationResponse({
        ...expectations(site, ceremony.challenge_digest),
        response: input.response,
        credential: {
          id: input.response.id,
          publicKey: new Uint8Array(known.public_key),
          counter: known.counter,
        },
      }).catch(() => null);
      if (!result?.verified || !result.authenticationInfo.userVerified)
        throw new Refused("invalid_credential");
      const { newCounter, credentialBackedUp } = result.authenticationInfo;

      return await context.sql.begin(async (tx) => {
        // The person before the key, like every other change.
        await shareForSignIn(tx, known.principal_id, previous);
        const now = context.runtime.now();
        // Repeat the counter rule under the row lock, so parallel assertions cannot both pass.
        const [credential] = await tx<{ id: string }[]>`
        UPDATE iam.credentials SET counter = ${newCounter}, backup_state = ${credentialBackedUp}, last_used_at = ${now}
        WHERE id = ${known.id} AND revoked_at IS NULL
          AND (counter < ${newCounter} OR (counter = 0 AND ${newCounter} = 0)) RETURNING id`;
        const [principal] = await tx<
          { id: string; session_epoch: number; expires_at: Date | null }[]
        >`
        SELECT p.id, p.session_epoch, p.expires_at FROM iam.principals p
        WHERE p.id = ${known.principal_id} AND p.state = 'active' AND (p.expires_at IS NULL OR p.expires_at > ${now})
          AND (p.sponsor_id IS NULL OR EXISTS (SELECT 1 FROM iam.principals s
            WHERE s.id = p.sponsor_id AND s.state = 'active' AND (s.expires_at IS NULL OR s.expires_at > ${now})))`;
        if (!credential || !principal) throw new Refused("invalid_credential");
        const eventId = crypto.randomUUID();
        await tx`
        INSERT INTO iam.authentication_events (id, principal_id, credential_id, method, user_verified,
          purpose, assurance_version, occurred_at, correlation_id)
        VALUES (${eventId}, ${principal.id}, ${credential.id}, 'webauthn', true, ${ceremony.purpose},
          ${ASSURANCE_VERSION}, ${now}, ${correlationId})`;
        await tx`UPDATE iam.ceremonies SET verified_at = ${now} WHERE id = ${ceremony.id}`;
        await audit(tx, {
          at: now,
          type: "authentication.succeeded",
          actor: { kind: "principal", id: principal.id },
          targetId: principal.id,
          correlationId,
          details: {
            purpose: ceremony.purpose,
            ...(ceremony.target_id ? { target: ceremony.target_id } : {}),
          },
        });
        return commit(tx, {
          now,
          eventId,
          correlationId,
          credentialId: credential.id,
          principalId: principal.id,
          epoch: principal.session_epoch,
          accountExpiresAt: principal.expires_at,
        });
      });
    },
  );
}

/** Signs in. The browser's previous session is renewed for the same person and ends for another. */
export async function finishLogin(
  context: Context,
  site: Site,
  binding: string,
  input: Assertion,
  previousSession?: string,
  loginChallenge?: string,
): Promise<Established> {
  const previous = await findPrevious(context, previousSession);
  const commit = (tx: Tx, verified: Verified) =>
    establishSession(tx, context, site.sessions, { ...verified, method: "passkey" }, previous);
  return authenticate(context, site, input, binding, null, commit, loginChallenge, previous);
}

/** Proves the same person is present for one action, and rotates the session identifier. */
export async function finishStepUp(
  context: Context,
  site: Site,
  sessionSecret: string,
  input: Assertion,
): Promise<{ session: string }> {
  const session = requirePasskey(await requireSession(context, sessionSecret, "login"));
  return authenticate(context, site, input, sessionSecret, session, async (tx, { now }) => {
    const { secret, digest } = newSecret(context.runtime);
    const [rotated] = await tx`UPDATE iam.sessions SET digest = ${digest},
        idle_expires_at = least(${after(now, site.sessions.idleMinutes * MINUTE)}::timestamptz, absolute_expires_at)
      WHERE id = ${session.id} AND digest = ${digestOf(sessionSecret)} AND revoked_at IS NULL
        AND idle_expires_at > ${now} AND absolute_expires_at > ${now} RETURNING id`;
    if (!rotated) throw new Refused("invalid_session");
    return { session: secret };
  });
}

/** Revokes one of the caller's own keys, with a proof made for exactly that key. */
export async function revokeCredential(
  context: Context,
  sessionSecret: string,
  credentialId: string,
): Promise<void> {
  const session = requirePasskey(await requireSession(context, sessionSecret, "login"));
  if (!isUuid(credentialId)) throw new Refused("not_found");
  const actor = { kind: "principal", id: session.principalId } as const;
  const event = { type: "credential.revoked", actor, targetId: credentialId } as const;
  await auditRefusal(context, event, () =>
    context.sql.begin(async (tx) => {
      await lockAdministration(tx);
      const now = await holdSession(tx, context, session);
      const proof = await findProof(tx, now, session, "revoke_key", credentialId);
      await useProof(tx, now, proof.id);
      const [facts] = await tx<
        [{ keys: number; is_password: boolean; is_owner: boolean; other_ready: boolean }]
      >`
      SELECT iam.usable_keys(${session.principalId})::int AS keys,
        EXISTS (SELECT 1 FROM iam.credentials WHERE id = ${credentialId} AND kind = 'password') AS is_password,
        EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = ${session.principalId}) AS is_owner,
        iam.other_owner_ready(${session.principalId}) AS other_ready`;
      if (!facts.is_password && facts.keys <= 1) throw new Refused("last_credential");
      if (facts.is_owner && !facts.other_ready && facts.keys <= OWNER_KEYS)
        throw new Refused("last_owner");
      const [revoked] = await tx`UPDATE iam.credentials SET revoked_at = ${now}
      WHERE id = ${credentialId} AND principal_id = ${session.principalId} AND revoked_at IS NULL RETURNING id`;
      if (!revoked) throw new Refused("not_found");
      if (facts.is_password)
        await tx`DELETE FROM iam.password_secrets WHERE credential_id = ${credentialId}`;
      await tx`UPDATE iam.sessions SET revoked_at = ${now}
      WHERE credential_id = ${credentialId} AND revoked_at IS NULL`;
      await enqueue(tx, now, {
        type: "credential.revoked",
        principalId: session.principalId,
        credentialId,
      });
      await audit(tx, { at: now, ...event });
    }),
  );
}

/** Owners see it too, so it can't be anything that misleads. */
function keyName(label: string): string {
  const name = label.trim();
  if (!name || name.length > 100 || !isPlain(name)) throw new Refused("invalid_input");
  return name;
}

/** Only a name to tell keys apart, so it takes a sign-in with a passkey but not another check. */
export async function renameCredential(
  context: Context,
  sessionSecret: string,
  credentialId: string,
  newLabel: string,
): Promise<void> {
  const session = requirePasskey(await requireSession(context, sessionSecret, "login"));
  if (!isUuid(credentialId)) throw new Refused("not_found");
  const actor = { kind: "principal", id: session.principalId } as const;
  const event = { type: "credential.renamed", actor, targetId: credentialId } as const;
  await auditRefusal(context, event, () =>
    context.sql.begin(async (tx) => {
      const now = await holdSession(tx, context, session);
      const label = keyName(newLabel);
      const [renamed] = await tx`UPDATE iam.credentials SET label = ${label}
        WHERE id = ${credentialId} AND principal_id = ${session.principalId} AND revoked_at IS NULL
        RETURNING id`;
      if (!renamed) throw new Refused("not_found");
      await audit(tx, { at: now, ...event });
    }),
  );
}

export interface CredentialView {
  id: string;
  label: string;
  createdAt: Date;
  lastUsedAt: Date | null;
  /** Null for a password. */
  synced: boolean | null;
}
export async function listCredentials(
  { sql }: Context,
  session: SessionView,
): Promise<CredentialView[]> {
  return sql<CredentialView[]>`SELECT id, label, created_at AS "createdAt",
      last_used_at AS "lastUsedAt", backup_eligible AS synced FROM iam.credentials
    WHERE principal_id = ${session.principalId} AND revoked_at IS NULL ORDER BY created_at, id`;
}

export interface EnrollmentState {
  /** Passkeys an owner still has to add. */
  needed: number;
  isOwner: boolean;
  added: CredentialView[];
}
export async function enrollmentState(
  context: Context,
  session: SessionView,
): Promise<EnrollmentState> {
  const { sql } = context;
  const [facts] = await sql<[{ is_owner: boolean; keys: number }]>`
    SELECT EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = ${session.principalId}) AS is_owner,
      iam.usable_keys(${session.principalId})::int AS keys`;
  return {
    needed: facts.is_owner ? Math.max(0, OWNER_KEYS - facts.keys) : 0,
    isOwner: facts.is_owner,
    added: await listCredentials(context, session),
  };
}
