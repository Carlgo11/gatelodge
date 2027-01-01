// Tells the issuer about sessions IAM has already ended. IAM denies them without waiting for this.
// Also deletes change records and used code challenges that have passed their age.
import { z } from "zod";
import { databaseCa, endBy, endForNewCertificates, readCertificates } from "./certificates.ts";
import { loadConfig, workloadTls } from "./config.ts";
import {
  assertUnprivileged,
  connectDatabase,
  dropAmbientDatabaseSettings,
  WORKER_RIGHTS,
} from "./database.ts";
import { hydraSessions, type SessionEnder } from "./issuer.ts";
import { after, type Context, MINUTE, systemRuntime } from "./runtime.ts";

/**
 * Another worker may take over after this. An entry with many sessions at a slow issuer can take
 * longer. It is then delivered twice, which does no harm.
 */
const LEASE = MINUTE;
const MAX_ATTEMPTS = 10;
const CLEANUP_INTERVAL = 60 * MINUTE;
const backoff = (attempts: number) => Math.min(5000 * 2 ** (attempts - 1), 15 * MINUTE);

const payloads = {
  "session.ended": z.object({ sessionId: z.uuid() }),
  "credential.revoked": z.object({ credentialId: z.uuid() }),
  "principal.access_ended": z.object({ principalId: z.uuid() }),
  "consent.ended": z.object({ consentId: z.string().min(1) }),
};
class UnknownWork extends Error {}

async function perform({ sql }: Context, issuer: SessionEnder, type: string, payload: unknown) {
  // Read now rather than when queued. A login may have been recorded in between, and a name the
  // issuer has since given to a new sign-in must be left alone.
  let ended: { sid: string }[];
  if (type === "principal.access_ended")
    return issuer.endPerson(payloads[type].parse(payload).principalId);
  if (type === "consent.ended") return issuer.endConsent(payloads[type].parse(payload).consentId);
  if (type === "session.ended") {
    const { sessionId } = payloads[type].parse(payload);
    ended = await sql`SELECT provider_sid AS sid FROM iam.provider_sessions
      WHERE session_id = ${sessionId}`;
  } else if (type === "credential.revoked") {
    const { credentialId } = payloads[type].parse(payload);
    ended = await sql`SELECT v.provider_sid AS sid FROM iam.provider_sessions v
      JOIN iam.authentication_events e ON e.id = v.authentication_event_id
      JOIN iam.sessions s ON s.id = v.session_id
      WHERE ${credentialId} IN (e.credential_id, s.credential_id)`;
  } else throw new UnknownWork();
  // One that fails must not keep the others open. Ending the rest twice does no harm.
  const failures: unknown[] = [];
  for (const { sid } of ended)
    await issuer.endSession(sid).catch((error: unknown) => failures.push(error));
  if (failures.length > 0) throw failures[0];
}

type Delivery = "idle" | "delivered" | "retry" | "failed" | "superseded";

/**
 * Delivers one entry, at least once. The claim is committed first and works as a lease, so a crash
 * at any point leads to another attempt. Ending a session twice does no harm.
 */
export async function deliverNext(
  context: Context,
  issuer: SessionEnder,
  log: (line: object) => void = () => {},
): Promise<Delivery> {
  const { sql, runtime } = context;
  const now = runtime.now();
  const [work] = await sql`UPDATE iam.outbox
    SET attempts = least(greatest(attempts, 0), 1000) + 1, due_at = ${after(now, LEASE)}
    WHERE id = coalesce(
      -- What ends access comes before what only tidies up, however much of that waits.
      (SELECT id FROM iam.outbox WHERE event_type <> 'consent.ended'
        AND delivered_at IS NULL AND failed_at IS NULL AND due_at <= ${now}
        ORDER BY due_at LIMIT 1 FOR UPDATE SKIP LOCKED),
      (SELECT id FROM iam.outbox
        WHERE delivered_at IS NULL AND failed_at IS NULL AND due_at <= ${now}
        ORDER BY due_at LIMIT 1 FOR UPDATE SKIP LOCKED))
    RETURNING id, event_type, payload, attempts`;
  if (!work) return "idle";
  const record = async (result: "delivered" | "retry" | "failed", outcome: string) => {
    const at = runtime.now();
    // Only the newest attempt may record. An older one answers for work that was handed on.
    const [recorded] = await sql`UPDATE iam.outbox SET last_outcome = ${outcome},
        delivered_at = ${result === "delivered" ? at : null},
        failed_at = ${result === "failed" ? at : null},
        due_at = ${after(at, backoff(work.attempts))}
      WHERE id = ${work.id} AND attempts = ${work.attempts}
        AND delivered_at IS NULL AND failed_at IS NULL RETURNING id`;
    const { id, event_type: type, attempts } = work;
    const revocation = recorded ? result : "superseded";
    log({ revocation, id, type, attempts, outcome });
    return revocation;
  };
  // Every earlier attempt ended without a word, so this entry may be what stops the worker.
  if (work.attempts > MAX_ATTEMPTS) return record("failed", "abandoned");
  try {
    await perform(context, issuer, work.event_type, work.payload);
  } catch (error) {
    const outcome =
      error instanceof UnknownWork || error instanceof z.ZodError ? "unknown_work" : "unavailable";
    return record(work.attempts >= MAX_ATTEMPTS ? "failed" : "retry", outcome);
  }
  return record("delivered", "delivered");
}

/** The database decides by its own clock what is old, and refuses to delete anything else. */
export async function deleteOldChanges({ sql }: Context): Promise<number> {
  const { count } =
    await sql`DELETE FROM iam.changes WHERE iam.change_is_old(applied_at, expires_at)`;
  return count;
}

/** The same for code challenges. By then every session opened with one has ended. */
export async function deleteOldChallenges({ sql }: Context): Promise<number> {
  const { count } =
    await sql`DELETE FROM iam.used_challenges WHERE iam.challenge_is_old(created_at)`;
  return count;
}

if (import.meta.main) {
  const { SSO_CONFIG, SSO_WORKER_PASSWORD_FILE, SSO_WORKER_CERTIFICATE, SSO_WORKER_KEY } =
    process.env;
  if (!SSO_CONFIG || !SSO_WORKER_PASSWORD_FILE || !SSO_WORKER_CERTIFICATE || !SSO_WORKER_KEY)
    throw new Error(
      "Set SSO_CONFIG, SSO_WORKER_PASSWORD_FILE, SSO_WORKER_CERTIFICATE and SSO_WORKER_KEY",
    );
  const config = await loadConfig(SSO_CONFIG);
  const certificates = await readCertificates({
    name: "revocation-worker",
    certificate: SSO_WORKER_CERTIFICATE,
    key: SSO_WORKER_KEY,
    roots: config.trustRoots,
    database: databaseCa(config.database),
  });
  dropAmbientDatabaseSettings();
  const settings = {
    ...config.database,
    user: "iam_worker",
    passwordFile: SSO_WORKER_PASSWORD_FILE,
  };
  const sql = await connectDatabase(settings, 2);
  await assertUnprivileged(sql, WORKER_RIGHTS);
  const issuer = hydraSessions({
    origin: config.issuerAdmin.origin,
    tls: await workloadTls(config, {
      certificateFile: SSO_WORKER_CERTIFICATE,
      keyFile: SSO_WORKER_KEY,
    }),
  });
  const context = { sql, runtime: systemRuntime, open: [] };
  const log = (line: object) =>
    console.log(JSON.stringify({ at: new Date().toISOString(), ...line }));
  let running = true;
  const stop = () => {
    if (running) endBy(log);
    running = false;
  };
  for (const signal of ["SIGINT", "SIGTERM"] as const) process.on(signal, stop);
  const failed = (error: unknown) =>
    log({ failure: error instanceof Error ? error.name : "unknown" });
  log({ started: true });
  endForNewCertificates(certificates, settings, stop, failed);
  let cleanup = 0;
  while (running) {
    if (performance.now() >= cleanup) {
      cleanup = performance.now() + CLEANUP_INTERVAL;
      // Never in the way of a revocation. What is left waits for the next round.
      const deleted = await deleteOldChanges(context).catch(failed);
      if (deleted) log({ deletedChanges: deleted });
      const forgotten = await deleteOldChallenges(context).catch(failed);
      if (forgotten) log({ deletedChallenges: forgotten });
    }
    const result = await deliverNext(context, issuer, log).catch((error) => {
      // The database is away. Nothing is lost, because nothing was claimed or the lease ends.
      failed(error);
      return "idle" as const;
    });
    if (result === "idle") await Bun.sleep(1000);
  }
  await sql.close();
}
