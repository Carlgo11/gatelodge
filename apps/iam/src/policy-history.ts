import type { SQL } from "bun";
import type { Tx } from "./runtime.ts";

/** The files the service started with. Wrong ones have no version, only what is wrong. */
export type Start = { revision: string; digest: string } | { problem: string };
export interface PastStart {
  revision: string | null;
  digest: string | null;
  problem: string | null;
  startedAt: Date;
  /** When the policy service first answered with this version. It says nothing about what else it loaded. */
  answeredAt: Date | null;
}
const LONGEST_PROBLEM = 500;
const SHOWN = 10;

/** A restart with the same files adds nothing. Returns the row that stands for them. */
export async function noteStart(sql: SQL, start: Start): Promise<string> {
  const problem =
    "problem" in start ? start.problem.slice(0, LONGEST_PROBLEM).toWellFormed() : null;
  const { revision, digest } = "problem" in start ? { revision: null, digest: null } : start;
  return sql.begin(async (tx) => {
    // Another one may start at the same time.
    await tx`SELECT pg_advisory_xact_lock(hashtext('iam-policy-starts'))`;
    const [latest] = await tx`SELECT id, revision, digest, problem FROM iam.policy_starts
      ORDER BY id DESC LIMIT 1`;
    if (
      latest &&
      latest.revision === revision &&
      latest.digest === digest &&
      latest.problem === problem
    )
      return latest.id;
    const [added] = await tx`INSERT INTO iam.policy_starts (revision, digest, problem)
      VALUES (${revision}, ${digest}, ${problem}) RETURNING id`;
    return added.id;
  });
}

export async function noteAnswer(sql: SQL, id: string): Promise<void> {
  await sql`UPDATE iam.policy_starts SET answered_at = now() WHERE id = ${id} AND answered_at IS NULL`;
}

/** The latest first. */
export const policyHistory = async (sql: SQL | Tx): Promise<PastStart[]> =>
  sql`SELECT revision, digest, problem, started_at AS "startedAt", answered_at AS "answeredAt"
    FROM iam.policy_starts ORDER BY id DESC LIMIT ${SHOWN}`;
