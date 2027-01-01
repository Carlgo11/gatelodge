import { readdir } from "node:fs/promises";
import type { OperatorAnswer } from "./operator-answers.ts";
import { stuckPeople } from "./outbox.ts";
import { readLoaded } from "./restored.ts";
import type { Context } from "./runtime.ts";

type Status = NonNullable<Extract<OperatorAnswer, { result: "done" | "nothing" }>["status"]>;

/** The migration that lets the operator read which ones were made. */
const READABLE_SINCE = "0024";
/** The one that lets the database date the queue. A restore asks before it was made. */
const QUEUE_DATED_SINCE = "0028_dates.sql";

/** What only the database knows about an installation. Reads only, and nothing about people. */
export async function readStatus({ sql, runtime }: Context, migrations: string): Promise<Status> {
  const names = (await readdir(migrations)).filter((name) => name.endsWith(".sql"));
  const [table] =
    await sql`SELECT has_column_privilege('public.iam_migrations', 'name', 'SELECT') AS readable`;
  const applied: { name: string }[] = table.readable
    ? await sql`SELECT name FROM public.iam_migrations`
    : names.filter((name) => name < READABLE_SINCE).map((name) => ({ name }));
  const made = new Set(applied.map(({ name }) => name));
  const now = runtime.now();
  const [owners] = await sql`SELECT count(*) FILTER (WHERE p.state = 'active')::int AS active,
      count(*) FILTER (WHERE p.state = 'recovering')::int AS recovering
    FROM iam.owners o JOIN iam.principals p ON p.id = o.principal_id`;
  const [installation] = await sql`SELECT state FROM iam.installation`;
  // Every sign-out is sent once more later, and that is not waiting for anything until it is due.
  const [deliveries] = await sql`SELECT count(*) FILTER (WHERE failed_at IS NULL)::int AS waiting,
      count(*) FILTER (WHERE failed_at IS NOT NULL)::int AS failed,
      -- The login service writes these dates, and one that can't be shown must not stop the answer.
      least(greatest(min(created_at) FILTER (WHERE failed_at IS NULL), '2000-01-01Z'), ${now}) AS oldest
    FROM iam.outbox WHERE delivered_at IS NULL
      AND (failed_at IS NOT NULL OR due_at <= ${now} OR attempts > 0)`;
  const stuck = made.has(QUEUE_DATED_SINCE) ? await stuckPeople(sql, now) : [];
  return {
    loaded: await readLoaded(sql),
    pendingMigrations: names.filter((name) => !made.has(name)).length,
    owners: { ...owners, bootstrapPending: installation?.state === "pending" },
    deliveries: {
      waiting: deliveries.waiting,
      failed: deliveries.failed + stuck.length,
      oldestWaitingSince: deliveries.waiting > 0 ? deliveries.oldest.toISOString() : null,
    },
  };
}
