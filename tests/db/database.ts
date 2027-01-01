import { join } from "node:path";
import { SQL } from "bun";
import { openApplications } from "../../apps/iam/src/config.ts";
import { countCommitted } from "../../apps/iam/src/metrics.ts";
import { migrate } from "../../apps/iam/src/migrate.ts";
import type { ApplicationState } from "../../apps/iam/src/operator-answers.ts";
import { type Context, type Runtime, systemRuntime } from "../../apps/iam/src/runtime.ts";

export type Role = "postgres" | "iam_migrate" | "iam_runtime" | "iam_operator" | "iam_worker";
export const connect = async (
  role: Role,
  database: string,
  max: number,
  connection: Record<string, string> = {},
) =>
  countCommitted(
    new SQL({
      adapter: "postgres",
      hostname: "postgres",
      port: 5432,
      database,
      username: role,
      password: await Bun.file(`/run/secrets/sso/${role.replace("_", "-")}`).text(),
      tls: false,
      max,
      connection,
    }),
  );

export class TestClock implements Runtime {
  constructor(private at = new Date("2030-01-01T00:00:00Z")) {}
  now = () => new Date(this.at);
  random = systemRuntime.random;
  advance(milliseconds: number) {
    this.at = new Date(this.at.getTime() + milliseconds);
  }
}

/** What the settings let in, by the rule of the service itself. */
export const letIn = (...clients: { clientId: string; state: ApplicationState }[]) =>
  openApplications({
    clients: clients.map((client) => ({
      ...client,
      serviceIdentity: client.clientId,
      callbacks: [],
    })),
  });
const OPEN = letIn(
  // The last one is registered by single tests.
  ...["demo", "other", "twin"].map((clientId) => ({ clientId, state: "enabled" as const })),
);

/** A freshly migrated database with one connection pool per role. Close it after each test. */
export async function freshDatabase() {
  const name = `iam_${crypto.randomUUID().replaceAll("-", "")}`;
  const admin = await connect("postgres", "postgres", 1);
  await admin.unsafe(`CREATE DATABASE ${name} OWNER iam_migrate`);
  await admin.unsafe(`REVOKE ALL ON DATABASE ${name} FROM PUBLIC`);
  await admin.unsafe(`GRANT CONNECT ON DATABASE ${name} TO iam_runtime, iam_operator, iam_worker`);
  const migrator = await connect("iam_migrate", name, 1);
  await migrate(migrator, join(import.meta.dir, "../../migrations/iam"));
  await migrator.close();

  const clock = new TestClock();
  const runtime: Context = {
    sql: await connect("iam_runtime", name, 10),
    runtime: clock,
    open: OPEN,
  };
  const operator: Context = {
    sql: await connect("iam_operator", name, 10),
    runtime: clock,
    open: [],
  };
  const worker: Context = { sql: await connect("iam_worker", name, 6), runtime: clock, open: [] };
  const root = await connect("postgres", name, 2);
  /** Puts rows in a state the guards would refuse, as a starting point for a test. */
  const force = (statement: string) =>
    root.begin(async (tx) => {
      await tx.unsafe("SET LOCAL session_replication_role = replica");
      await tx.unsafe(statement);
    });
  const count = async (table: string, where = "true"): Promise<number> =>
    (await root.unsafe(`SELECT count(*)::int AS n FROM iam.${table} WHERE ${where}`))[0].n;
  /** Active or pending members called a1, a2 and so on, without credentials. */
  const crowd = (size: number, state: "active" | "pending") =>
    root`INSERT INTO iam.principals (id, email, display_name, kind, state, webauthn_handle, created_at)
      SELECT gen_random_uuid(), 'a' || n || '@example.test', 'a' || n, 'member', ${state},
        sha256(('x' || n)::bytea), now() FROM generate_series(1, ${size}::int) n`;
  /** The service on one connection with other settings of PostgreSQL. Close its `sql` yourself. */
  const runtimeWith = async (settings: Record<string, string>): Promise<Context> => ({
    sql: await connect("iam_runtime", name, 1, settings),
    runtime: clock,
    open: OPEN,
  });
  const close = async () => {
    await Promise.all([runtime, operator, worker].map(({ sql }) => sql.close()));
    await root.close();
    await admin.unsafe(`DROP DATABASE ${name} WITH (FORCE)`);
    await admin.close();
  };
  return { clock, runtime, operator, worker, root, force, count, crowd, runtimeWith, close };
}

/** Resolves to the refusal code, or "succeeded". */
export const outcome = (attempt: Promise<unknown>) =>
  attempt.then(
    () => "succeeded",
    (error) => (error?.name === "Refused" ? error.code : `unexpected ${error}`),
  );

/** Runs `attempt` while a lock is held elsewhere, makes a change once it is waiting, then lets go. */
export async function whileLocked<T>(
  root: SQL,
  lock: string,
  attempt: () => Promise<T>,
  change: () => Promise<unknown>,
): Promise<T> {
  let started: Promise<T> | undefined;
  await root.begin(async (tx) => {
    await tx.unsafe(lock);
    started = attempt();
    started.catch(() => undefined);
    for (let i = 0; ; i++) {
      const waiting = await tx`SELECT 1 FROM pg_stat_activity
        WHERE datname = current_database() AND wait_event_type = 'Lock'`;
      if (waiting.length > 0) break;
      if (i > 200) throw new Error("the attempt never waited for the lock");
      await Bun.sleep(5);
    }
    await change();
  });
  return started as Promise<T>;
}
