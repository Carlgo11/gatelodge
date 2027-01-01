import type { SQL } from "bun";
import { ADMIN_CLIENT, resolveUsable } from "./access.ts";
import { type PastStart, policyHistory } from "./policy-history.ts";
import type { PolicyFiles } from "./policy-package.ts";
import { type Context, Refused, type Tx } from "./runtime.ts";
import type { Selector } from "./selectors.ts";

/**
 * What the portal shows about policies. All of it is the service's own copy or its own memory.
 * Nothing told it what the policy service loaded.
 */
export interface PolicyReport extends PolicyFiles {
  startedAt: Date;
  /** When the policy service last answered with this revision. Null if it has not since the start. */
  answeredAt: Date | null;
  /** When it last gave none. */
  failedAt?: Date | null;
  /** For the hours and days in rules. */
  timeZone: string;
  /** What conditions can be about here. */
  selectors: readonly Selector[];
}
/** The files here are wrong, so nothing is expected and nobody is let in. */
export interface NoPolicies {
  problem: string;
  startedAt: Date;
}
/** One application's own session reference. */
interface PolicyReader {
  clientId: string;
  reference: string;
}

/**
 * The only thing that decides who may read the active policies. Owners in the portal, for now. To
 * let others, accept a permission of its own here. It must never depend on more than reading.
 */
export async function requirePolicyReader(
  sql: SQL | Tx,
  now: Date,
  open: Context["open"],
  { clientId, reference }: PolicyReader,
): Promise<void> {
  if (clientId !== ADMIN_CLIENT) throw new Refused("not_authorized");
  await resolveUsable(sql, now, open, clientId, reference);
}

export async function showPolicies<Report extends PolicyReport | NoPolicies>(
  { sql, runtime, open }: Context,
  reader: PolicyReader,
  report: () => Report,
): Promise<Report> {
  await sql.begin("isolation level repeatable read read only", (tx) =>
    requirePolicyReader(tx, runtime.now(), open, reader),
  );
  return report();
}

/** Which versions the service was started with before. */
export const showPolicyHistory = ({ sql, runtime, open }: Context, reader: PolicyReader) =>
  sql.begin("isolation level repeatable read read only", async (tx): Promise<PastStart[]> => {
    await requirePolicyReader(tx, runtime.now(), open, reader);
    return policyHistory(tx);
  });
