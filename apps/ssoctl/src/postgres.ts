// The database server, with the rights of a person who administers it, and a disposable one for trials.
import { join } from "node:path";
import compose from "../../../deploy/dev/compose.yml" with { type: "text" };
import type { Migration } from "../../iam/src/migrations.ts";
import { type Ran, run } from "./programs.ts";
import { rolesWith } from "./secrets.ts";
import { EXIT, quoted, Stop } from "./terminal.ts";

export const DATABASES = ["iam", "hydra"] as const;
export type Database = (typeof DATABASES)[number];
export const dumpOf = (folder: string, database: Database) => join(folder, `${database}.dump`);

const ALLOWED = [
  ...["host", "port", "user", "connect_timeout", "passfile", "channel_binding"],
  ...["sslmode", "sslrootcert", "sslcert", "sslkey"],
];
const LOCAL = ["localhost", "127.0.0.1", "::1"];
export interface Server {
  host: string;
  /** What the programs of PostgreSQL connect with. */
  to: (database: string) => string;
}
/** The form "host=... user=...". Its arguments can be seen by everyone on this computer. */
export function serverOf(text: string | undefined): Server {
  const usage = (...why: string[]) => new Stop(EXIT.usage, [...why, "Nothing was started"]);
  if (!text)
    throw usage(
      'Name the database server: --server "host=db.example.com user=postgres sslmode=verify-full sslrootcert=db-ca.crt"',
    );
  const found = new Map<string, string>();
  const pair = /\s*([a-z_]+)\s*=\s*('(?:[^'\\]|\\.)*'|[^\s'\\]+)(?=\s|$)/y;
  while (pair.lastIndex < text.trimEnd().length) {
    const [, name = "", value = ""] = pair.exec(text) ?? [];
    if (name === "")
      throw usage('--server takes settings such as "host=db.example.com user=postgres"');
    if (/password/.test(name))
      throw usage(
        "Others on this computer can see a password in --server. Keep it in ~/.pgpass or in PGPASSWORD",
      );
    if (!ALLOWED.includes(name)) throw usage(`--server does not take ${name}`);
    if (found.has(name)) throw usage(`--server has ${name} twice`);
    found.set(name, value.startsWith("'") ? value.slice(1, -1).replace(/\\(.)/g, "$1") : value);
  }
  const host = found.get("host") ?? "";
  if (!/^[\w.:/-]+$/.test(host)) throw usage("--server needs one host");
  if (!LOCAL.includes(host) && !host.startsWith("/") && found.get("sslmode") !== "verify-full")
    throw usage("--server needs sslmode=verify-full, or someone between could read everything");
  if (!found.has("connect_timeout")) found.set("connect_timeout", "10");
  const quote = (value: string) => `'${value.replace(/['\\]/g, "\\$&")}'`;
  const settings = [...found].map(([name, value]) => `${name}=${quote(value)}`);
  return { host, to: (database) => [...settings, `dbname=${quote(database)}`].join(" ") };
}

export const dump = (server: Server, database: Database, file: string) =>
  run("pg_dump", [
    ...[`--dbname=${server.to(database)}`, "--no-password", "--format=custom", `--file=${file}`],
  ]);
/** The same as in the guide. It replaces the whole database, and stops at the first mistake. */
const REPLACE = ["--clean", "--if-exists", "--create", "--exit-on-error"];
export const load = (server: Server, file: string) =>
  run("pg_restore", [`--dbname=${server.to("postgres")}`, "--no-password", ...REPLACE, file]);

/** What the database was migrated to, read from the file itself. */
export async function migrationsIn(file: string): Promise<Migration[]> {
  const only = ["--data-only", "--schema=public", "--table=iam_migrations", "--file=-"];
  const { code, stdout, stderr } = await run("pg_restore", [...only, file]);
  if (code !== 0) throw new Stop(EXIT.wrong, ["This dump can't be read:", ...quoted(stderr)]);
  return migrationsFrom(stdout);
}
export function migrationsFrom(text: string): Migration[] {
  const rows = /^COPY public\.iam_migrations \(name, sha256, [^\n]*\n(.*?)^\\\.$/ms.exec(text)?.[1];
  const found = (rows ?? "")
    .split("\n")
    .filter(Boolean)
    .map((row) => {
      const [name = "", sha256 = ""] = row.split("\t");
      return { name, sha256 };
    });
  if (found.length === 0)
    throw new Stop(EXIT.wrong, ["The dump says of no migration, so it is not one of this service"]);
  return found.sort((a, b) => (a.name < b.name ? -1 : 1));
}

/** The one of the development stack. */
const IMAGE = /^ +image: (postgres:(\d+)\S+@sha256:[0-9a-f]{64})$/m.exec(compose);
export const TRIAL_VERSION = Number(IMAGE?.[2]);
type Tried = { done: true } | { failed: string[]; where: "here" | "dump" };
/** Restores both dumps for real, in a container that nobody can reach. Call it guarded. */
export async function tryOut(
  folder: string,
  cleaning: () => void,
): Promise<Tried & { migrations?: number }> {
  const name = `gatelodge-verify-${crypto.randomUUID()}`;
  const docker = (args: string[], input?: string | Blob) => run("docker", args, input);
  const inside = (command: string[], input?: string | Blob) =>
    docker(["exec", "-i", name, ...command], input);
  const as = ["-h", "127.0.0.1", "-U", "postgres"];
  const here = (ran: Ran): Tried => ({ where: "here", failed: quoted(ran.stderr || ran.stdout) });
  try {
    const started = await docker([
      ...["run", "--detach", "--name", name, "--network", "none", "--user", "postgres"],
      ...["--cap-drop", "ALL", "--security-opt", "no-new-privileges"],
      // Statements that fail are quoted in the log otherwise, with what is in them.
      ...["--log-driver", "none", "-e", "POSTGRES_HOST_AUTH_METHOD=trust", IMAGE?.[1] ?? ""],
    ]);
    if (started.code !== 0) return here(started);
    for (let attempt = 0; ; attempt++) {
      const ready = await inside(["pg_isready", ...as]);
      if (ready.code === 0) break;
      if (ready.cut || attempt > 60) return here(ready);
      await Bun.sleep(1000);
    }
    const roles = await inside(["psql", ...as, "-qX", "-f", "-"], rolesWith());
    if (roles.code !== 0) return here(roles);
    for (const database of DATABASES) {
      const command = ["pg_restore", ...as, "-d", "postgres", ...REPLACE];
      const ran = await inside(command, Bun.file(dumpOf(folder, database)));
      if (ran.cut) return here(ran);
      if (ran.code !== 0) return { where: "dump", failed: quoted(ran.stderr) };
    }
    const query = "SELECT count(*) FROM public.iam_migrations, iam.installation";
    const asked = await inside(["psql", ...as, "-d", "iam", "-XAtc", query]);
    if (asked.code !== 0) return { where: "dump", failed: quoted(asked.stderr) };
    return { done: true, migrations: Number(asked.stdout) };
  } finally {
    cleaning();
    // With its volume, which now holds everything.
    const removed = await docker(["rm", "--force", "--volumes", name]);
    if (removed.code !== 0 && !/No such container/.test(removed.stderr))
      // biome-ignore lint/correctness/noUnsafeFinally: what is left behind matters more.
      throw new Stop(EXIT.wrong, [
        "A copy of the databases may be left on this computer. Remove it:",
        `docker rm --force --volumes ${name}`,
      ]);
  }
}
