import { audit } from "./audit.ts";
import { after, type Context, MINUTE, type Tx } from "./runtime.ts";

type Work =
  | { type: "principal.access_ended"; principalId: string }
  | { type: "credential.revoked"; principalId: string; credentialId: string }
  | { type: "session.ended"; principalId: string; sessionId: string };
/** What the issuer keeps of one sign-in, once nobody can use it any more. */
interface Later {
  type: "consent.ended";
  principalId: string;
  consentId: string;
}

/**
 * A login that was already accepted is stored at the issuer only when the browser returns there,
 * at most this long after the request began. See `login_consent_request` in the issuer's settings.
 */
const LATEST_RETURN = 11 * MINUTE;

/**
 * Queues remote cleanup in the transaction that makes the local change. Local denial never waits.
 * Everything is delivered twice, because the issuer may still store a login after the first time.
 */
export async function enqueue(tx: Tx, at: Date, { type, ...payload }: Work): Promise<void> {
  for (const due of [at, after(at, LATEST_RETURN)])
    await tx`INSERT INTO iam.outbox (event_type, payload, created_at, due_at)
      VALUES (${type}, ${JSON.stringify(payload)}::text::jsonb, ${at}, ${due})`;
}

/**
 * Once is enough, because it waits until the browser can no longer return. The same answer given
 * again adds nothing: the issuer takes one only while the first entry still waits.
 */
export async function enqueueLater(tx: Tx, at: Date, due: Date, { type, ...payload }: Later) {
  const earliest = after(at, LATEST_RETURN);
  await tx`INSERT INTO iam.outbox (event_type, payload, created_at, due_at)
    VALUES (${type}, ${JSON.stringify(payload)}::text::jsonb, ${at}, ${due > earliest ? due : earliest})
    ON CONFLICT DO NOTHING`;
}

/** Offline role only. Gives failed work another full round of attempts. Returns how much. */
export async function requeueFailed(tx: Tx, at: Date): Promise<number> {
  const retried = await tx`UPDATE iam.outbox SET failed_at = NULL, attempts = 0, due_at = ${at}
    WHERE failed_at IS NOT NULL RETURNING id`;
  return retried.length;
}

/**
 * Offline role only. Sets aside everything that waits or failed, whoever wrote it. Only for when the
 * end of everyone's sign-ins is queued next, which covers it. It still counts as not delivered.
 */
export async function setAside(tx: Tx): Promise<void> {
  await tx`UPDATE iam.outbox SET due_at = 'infinity', attempts = 0, failed_at = NULL
    WHERE delivered_at IS NULL`;
}

/**
 * Offline role only. Removed people who can't be erased, because the issuer may still have a name of
 * theirs and nothing is on its way that would end that.
 */
export async function stuckPeople(sql: Context["sql"] | Tx, now: Date): Promise<string[]> {
  const people = await sql<{ id: string }[]>`SELECT DISTINCT p.id FROM iam.outbox c
    JOIN iam.principals p ON p.id::text = c.payload->>'principalId' AND p.state = 'removed'
    WHERE c.event_type = 'consent.ended' AND c.delivered_at IS NULL AND NOT EXISTS (
      SELECT 1 FROM iam.outbox e WHERE e.payload->>'principalId' = c.payload->>'principalId'
        AND e.event_type = 'principal.access_ended' AND (e.failed_at IS NOT NULL
          OR e.delivered_at >= c.queued_at + interval '11 minutes'
          OR (e.delivered_at IS NULL AND e.due_at <= ${after(now, LATEST_RETURN)})))`;
  return people.map(({ id }) => id);
}

/** The same on its own, with an audit record. */
export async function retryFailedWork({ sql, runtime }: Context): Promise<number> {
  return sql.begin(async (tx) => {
    const at = runtime.now();
    const stuck = await stuckPeople(tx, at);
    for (const principalId of stuck)
      await enqueue(tx, at, { type: "principal.access_ended", principalId });
    const count = (await requeueFailed(tx, at)) + stuck.length;
    if (count > 0)
      await audit(tx, {
        at,
        type: "revocation.retried",
        actor: { kind: "operator" },
        details: { count },
      });
    return count;
  });
}
