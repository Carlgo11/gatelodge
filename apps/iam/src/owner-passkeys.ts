// How many passkeys an owner needs. The database holds it and enforces it.
import { audit, auditRefusal } from "./audit.ts";
import type { OwnerPasskeys } from "./operator-answers.ts";
import { type Context, lockAdministration, Refused, type Tx } from "./runtime.ts";

/** The database has the same limits. */
export const OWNER_PASSKEYS = { least: 1, most: 5 } as const;

export interface OwnerNeeds {
  isOwner: boolean;
  /** Passkeys this person has. */
  keys: number;
  /** Passkeys an owner needs here. */
  needed: number;
  /** How many an owner still has to add. None for anyone else. */
  remaining: number;
}
/** Under the administration lock, neither number can change meanwhile. */
export async function ownerNeeds(
  sql: Context["sql"] | Tx,
  principalId: string,
): Promise<OwnerNeeds> {
  const [facts] = await sql<[{ is_owner: boolean; keys: number; needed: number }]>`
    SELECT EXISTS (SELECT 1 FROM iam.owners WHERE principal_id = ${principalId}) AS is_owner,
      iam.usable_keys(${principalId})::int AS keys, iam.needed_owner_keys()::int AS needed`;
  const { is_owner: isOwner, keys, needed } = facts;
  return { isOwner, keys, needed, remaining: isOwner ? Math.max(0, needed - keys) : 0 };
}

/** Offline role only. The number now, and how many active owners have fewer than 1, 2 and so on. */
export async function ownerPasskeys({ sql }: { sql: Context["sql"] | Tx }): Promise<OwnerPasskeys> {
  const [found] = await sql<OwnerPasskeys[]>`
    WITH active AS (SELECT iam.usable_keys(p.id) AS keys FROM iam.owners o
      JOIN iam.principals p ON p.id = o.principal_id WHERE p.state = 'active')
    SELECT owner_passkeys::int AS needed, (SELECT count(*)::int FROM active) AS active,
      (SELECT json_agg((SELECT count(*) FROM active WHERE keys < number) ORDER BY number)
        FROM generate_series(1, ${OWNER_PASSKEYS.most}::int) number) AS fewer
    FROM iam.installation`;
  if (!found) throw new Refused("not_found");
  return found;
}

/**
 * Offline role only. Raising it locks nobody out: owners with fewer go on, but do not count as ready.
 * `shown` is what somebody agreed to, and it is refused if that is no longer so.
 */
export async function requireOwnerPasskeys(
  context: Context,
  wanted: number,
  shown?: { needed: number; fewer: number },
): Promise<"done" | "nothing"> {
  const event = { type: "owner.passkeys_changed", actor: { kind: "operator" } } as const;
  return auditRefusal(context, event, () =>
    context.sql.begin(async (tx) => {
      const { least, most } = OWNER_PASSKEYS;
      if (!Number.isInteger(wanted) || wanted < least || wanted > most)
        throw new Refused("invalid_input");
      await lockAdministration(tx);
      const now = await ownerPasskeys({ sql: tx });
      if (shown && (shown.needed !== now.needed || shown.fewer !== now.fewer[wanted - 1]))
        throw new Refused("stale_version");
      if (now.needed === wanted) return "nothing";
      await tx`UPDATE iam.installation SET owner_passkeys = ${wanted}`;
      const details = { from: now.needed, to: wanted };
      await audit(tx, { at: context.runtime.now(), ...event, details });
      return "done";
    }),
  );
}
