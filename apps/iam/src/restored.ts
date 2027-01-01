import type { SQL } from "bun";

/**
 * "ssoctl restore" writes this as the comment of each database right after loading it. It holds the
 * number that the server gave this very database, so one that came along in a dump does not count.
 */
export const LOAD_MARK = "gatelodge restore";

export interface Loaded {
  /** Which load each database is from, if that is known. */
  iam: string | null;
  hydra: string | null;
  /** Whether what came back with this one was ended. */
  ended: boolean;
}
export async function readLoaded(sql: SQL): Promise<Loaded> {
  const rows = await sql<{ iam: boolean; load: string | null }[]>`
    SELECT datname = current_database() AS iam,
      substring(shobj_description(oid, 'pg_database') FROM
        '^' || ${LOAD_MARK}::text || ' ([0-9a-f-]{36}) ' || oid::text || '$') AS load
    FROM pg_database WHERE datname IN (current_database(), 'hydra')`;
  const iam = rows.find((row) => row.iam)?.load ?? null;
  const hydra = rows.find((row) => !row.iam)?.load ?? null;
  const [found] = await sql`SELECT EXISTS (SELECT 1 FROM iam.audit_events
    WHERE event_type = 'installation.restored' AND outcome = 'success'
      AND details->>'load' = ${iam}::text) AS ended`;
  return { iam, hydra, ended: found?.ended === true };
}
