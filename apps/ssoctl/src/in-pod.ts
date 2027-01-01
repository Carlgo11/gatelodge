// Runs in the short-lived pods of "ssoctl preflight", with the image of the installation. Prints one
// line of JSON. The caller starts it with kubectl exec.
import { readdir } from "node:fs/promises";
import {
  assertUnprivileged,
  connectDatabase,
  dropAmbientDatabaseSettings,
  WORKER_RIGHTS,
} from "../../iam/src/database.ts";
import { VERSION } from "./version.ts";

export interface DatabaseAnswer {
  /** Each is a mistake. */
  wrong: string[];
  /** Why something was not looked at. */
  unproven: string[];
  /** Rights on tables that are too many for the newest tables. Older ones may explain them. */
  excess?: string;
  /** Migrations that the image has and the database does not. */
  pending?: number;
}
const OLDEST_SERVER = 17;

/** Why there is no connection, in words that say where to look. */
export function explainConnection(error: unknown): string {
  const { code, errno, message } = error as { code?: string; errno?: string; message?: string };
  const known: Record<string, string> = {
    "28P01":
      "the password is not the one in the database, or the role is missing: was roles.sql run?",
    "28000": "the server refuses this role from here (pg_hba.conf)",
    "3D000": "the database does not exist",
    "42501": "the role may not connect to this database",
    ERR_TLS_CERT_ALTNAME_INVALID: "the server's certificate is for another name",
  };
  const why = known[errno ?? ""] ?? known[code ?? ""];
  return why ?? `no connection: ${message ?? code ?? "unknown"}. Is it allowed in database.peers?`;
}

/** What each role may do is decided by roles.sql and the migrations. More is a mistake. */
async function database(role: string, host: string, port: string): Promise<DatabaseAnswer> {
  const answer: DatabaseAnswer = { wrong: [], unproven: [] };
  dropAmbientDatabaseSettings();
  const name = role === "hydra" ? "hydra" : "iam";
  const sql = await connectDatabase(
    {
      host,
      port: Number(port),
      name,
      user: role,
      passwordFile: "/run/secret/password",
      tls: { mode: "verify", caFile: "/run/database/ca.crt" },
    },
    1,
  );
  try {
    const [facts] = await sql`SELECT current_setting('server_version_num')::int / 10000 AS version,
        r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication AS powers,
        EXISTS (SELECT 1 FROM pg_roles o
          -- Whoever owns a database is a member of this one without being told so.
          WHERE o.oid <> r.oid AND o.rolname <> 'pg_database_owner'
            AND pg_has_role(current_user, o.oid, 'MEMBER')) AS member,
        ARRAY(SELECT datname::text FROM pg_database
          WHERE datname IN ('iam', 'hydra') AND datname <> current_database()
            AND has_database_privilege(datname, 'CONNECT')) AS others,
        has_database_privilege(current_database(), 'CREATE') AS creates,
        to_regnamespace('iam') IS NOT NULL AS migrated
      FROM pg_roles r WHERE r.rolname = current_user`;
    if (facts.version < OLDEST_SERVER)
      answer.wrong.push(`PostgreSQL ${facts.version} is too old. ${OLDEST_SERVER} is the oldest`);
    if (facts.powers) answer.wrong.push("the role has powers over the whole server");
    if (facts.member) answer.wrong.push("the role is a member of another role");
    for (const other of facts.others)
      answer.wrong.push(`the role may connect to the database ${other}`);
    const owner = role === "iam_migrate" || role === "hydra";
    if (facts.creates && !owner) answer.wrong.push("the role may create things in the database");
    if (role === "iam_runtime" || role === "iam_worker") {
      if (!facts.migrated) answer.unproven.push("rights on tables, because there are none yet");
      else
        await (role === "iam_worker"
          ? assertUnprivileged(sql, WORKER_RIGHTS)
          : assertUnprivileged(sql)
        ).catch((error: Error) => {
          answer.excess = error.message;
        });
    }
    if (role === "iam_operator") answer.unproven.push("which tables the operator may change");
    if (role === "iam_migrate" && facts.migrated) {
      const [{ applied }] = await sql`SELECT count(*)::int AS applied FROM public.iam_migrations`;
      const known = (await readdir("migrations/iam")).length;
      answer.pending = known - applied;
    }
  } finally {
    await sql.close();
  }
  return answer;
}

const connects = (host: string, port: string) =>
  Promise.race([
    Bun.connect({ hostname: host, port: Number(port), socket: { data() {} } }).then(
      () => true,
      () => false,
    ),
    Bun.sleep(2000).then(() => false),
  ]);

if (import.meta.main) {
  const [what, ...args] = process.argv.slice(2);
  const [first = "", host = "", port = ""] = args;
  if (what === "database") {
    const answer = await database(first, host, port).catch(
      (error): DatabaseAnswer => ({ wrong: [explainConnection(error)], unproven: [] }),
    );
    console.log(JSON.stringify(answer));
  } else if (what === "version") console.log(JSON.stringify(VERSION));
  else if (what === "connect") console.log(JSON.stringify(await connects(first, host)));
  else if (what === "listen") {
    Bun.listen({ hostname: "0.0.0.0", port: Number(first), socket: { data() {} } });
    await Bun.sleep(3_600_000);
  } else process.exit(2);
  process.exit(0);
}
