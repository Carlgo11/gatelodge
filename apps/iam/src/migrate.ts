import { SQL } from "bun";
import { readMigrations } from "./migrations.ts";

class MigrationError extends Error {
  override readonly name = "MigrationError";
}

/**
 * Applies pending files in order, in one transaction. Applied files must never change.
 * Files run through EXECUTE, where PostgreSQL refuses transaction control such as COMMIT.
 */
export async function migrate(sql: SQL, directory: string): Promise<string[]> {
  const files = await readMigrations(directory);

  return sql.begin(async (tx) => {
    await tx`SELECT pg_advisory_xact_lock(hashtext('iam-migrations'))`;
    await tx`CREATE TABLE IF NOT EXISTS public.iam_migrations (
      name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`;
    const rows: { name: string; sha256: string }[] =
      await tx`SELECT name, sha256 FROM public.iam_migrations ORDER BY name`;

    for (const [index, row] of rows.entries()) {
      const file = files[index];
      if (file?.name !== row.name)
        throw new MigrationError(`${row.name}: applied migration is missing or out of order`);
      if (file.sha256 !== row.sha256)
        throw new MigrationError(`${row.name}: applied migration was modified`);
    }

    const pending = files.slice(rows.length);
    for (const { name, text, sha256 } of pending) {
      await tx`SELECT set_config('iam.migration', ${text}, true)`;
      await tx.unsafe("DO $run$ BEGIN EXECUTE current_setting('iam.migration'); END $run$");
      await tx`INSERT INTO public.iam_migrations (name, sha256) VALUES (${name}, ${sha256})`;
    }
    return pending.map(({ name }) => name);
  });
}

if (import.meta.main) {
  const directory = process.argv[2];
  const env = process.env;
  const { MIGRATE_DB_HOST, MIGRATE_DB_PASSWORD_FILE, MIGRATE_DB_CA_FILE, MIGRATE_DB_TLS } = env;
  const port = Number(env.MIGRATE_DB_PORT ?? 5432);
  if (!directory || !MIGRATE_DB_HOST || !MIGRATE_DB_PASSWORD_FILE || !Number.isInteger(port))
    throw new MigrationError("directory, MIGRATE_DB_HOST and MIGRATE_DB_PASSWORD_FILE required");
  const plaintext = MIGRATE_DB_TLS === "local-plaintext";
  if (!plaintext && !(MIGRATE_DB_TLS === "verify" && MIGRATE_DB_CA_FILE))
    throw new MigrationError(
      "MIGRATE_DB_TLS must be verify, with MIGRATE_DB_CA_FILE, or local-plaintext",
    );
  // Bun merges these into explicit options, which could redirect the connection.
  for (const name of Object.keys(env))
    if (/^(PG|POSTGRES|DATABASE_URL|TLS_)/.test(name)) delete env[name];
  const sql = new SQL({
    adapter: "postgres",
    hostname: MIGRATE_DB_HOST,
    port,
    tls: plaintext
      ? false
      : { ca: await Bun.file(MIGRATE_DB_CA_FILE ?? "").text(), rejectUnauthorized: true },
    database: "iam",
    username: "iam_migrate",
    password: (await Bun.file(MIGRATE_DB_PASSWORD_FILE).text()).trim(),
    max: 1,
    connectionTimeout: 10,
  });
  try {
    const applied = await migrate(sql, directory);
    console.log(applied.length ? `applied ${applied.join(", ")}` : "up to date");
  } finally {
    await sql.close();
  }
}
