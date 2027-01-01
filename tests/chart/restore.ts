// R01 and R02: a lost database, and every key and certificate replaced, with the guide's commands.
import { readdir } from "node:fs/promises";
import { undoSince } from "../db/undo.ts";
import { codeFrom } from "../e2e/terminal.ts";
import { type Cluster, kubectl, until } from "./cluster.ts";
import { OWNER, psql, withOperator } from "./setup.ts";
import { check, commandsOf, deploy, equal, follow, inCluster, lines, settingsIn } from "./steps.ts";

export async function replaceCertificates(cluster: Cluster) {
  const ca = () =>
    kubectl(cluster, [
      ...["get", "secret", "-n", "sso", "gatelodge-iam-tls"],
      ...["-o", "jsonpath={.data.ca\\.crt}"],
    ]);
  const before = await ca();
  await follow(cluster, "operations/certificates.md", "## Replace a leaked certificate");
  check(before !== (await ca()), "the private CA is still the old one");
  const status = ["rollout", "status", "-n", "sso", "deployment", "--timeout=120s"];
  await kubectl(cluster, [...status, "-l", "app.kubernetes.io/instance=gatelodge"]);
}
/** What anyone could reach, or what acts on the database by itself. */
const running = async (cluster: Cluster) => {
  const label = "app.kubernetes.io/component in (edge,iam,worker,hydra)";
  const pods = ["get", "pods", "-n", "sso", "-l", label, "--no-headers", "-o", "name"];
  return lines(await kubectl(cluster, pods)).filter(Boolean);
};
/** Everything the issuer publishes, which applications trust alike. */
const SETS = ["hydra.openid.id-token", "hydra.jwt.access-token"];
const signingKeys = async (cluster: Cluster) => {
  const query = "SELECT sid || kid FROM hydra_jwk WHERE sid LIKE 'hydra.%' ORDER BY kid;";
  return (await psql(cluster, query, "hydra")).trim();
};
/** R02 with the guide's own commands, while everything runs. */
export async function replaceSigningKeys(cluster: Cluster) {
  const hydra = ["exec", "-n", "sso", "deployment/gatelodge-hydra", "-c", "hydra", "--", "hydra"];
  const how = ["--alg", "RS256", "--public", "--endpoint", "http://127.0.0.1:4445"];
  for (const set of SETS) await kubectl(cluster, [...hydra, "create", "jwk", set, ...how]);
  const old = lines(await signingKeys(cluster)).filter(Boolean);
  check(old.length > 0, "the issuer had no signing key");
  await follow(cluster, "operations/certificates.md", "## Replace the signing keys");
  const now = await signingKeys(cluster);
  check(!old.some((kid) => now.includes(kid)), "an old signing key is still there");
  const status = ["rollout", "status", "-n", "sso", "deployment/gatelodge-iam", "--timeout=120s"];
  await kubectl(cluster, status);
}
const inDatabase = ["exec", "-n", "database", "deployment/postgres", "--"];
/** From a version whose operator had no right to make a restored database safe. */
export async function backUp(cluster: Cluster) {
  const earlier = `REVOKE SELECT (credential_id), DELETE ON iam.password_secrets FROM iam_operator;
    REVOKE UPDATE (revoked_at) ON iam.memberships, iam.rp_sessions FROM iam_operator;
    DROP TABLE iam.used_challenges; DROP FUNCTION iam.challenge_is_old(timestamptz);
    ALTER TABLE iam.applications DROP COLUMN nonce;
    ${(await undoSince("0024_removal.sql")).sql}
    DELETE FROM public.iam_migrations WHERE name >= '0021';`;
  await psql(cluster, earlier, "iam");
  const dump = ["pg_dump", "-h", "127.0.0.1", "-U", "postgres", "-Fc", "-f"];
  for (const name of ["iam", "hydra"])
    await kubectl(cluster, [...inDatabase, ...dump, `/tmp/${name}.dump`, name]);
}
/**
 * R01 and R02 with the guide's own commands, in its order, under the restrictions of the cluster.
 * One database is lost while everything runs, and the backup still has an application that is gone.
 */
export async function restore(cluster: Cluster, gone: string, ...image: string[]) {
  const [stop, load, migrate, issuer, waiting, clients, start, ...more] = await commandsOf(
    "operations/backup-restore.md",
    "## Restore by hand",
  );
  if (!stop || !load || !migrate || !issuer || !waiting || !clients || !start || more.length > 0)
    throw new Error("the restore steps in the guide changed");
  const inPostgres = (block: string) => {
    const local = block
      .replace(
        /"host=\S+ user=postgres dbname=(\w+)[^"]*"/g,
        '"host=127.0.0.1 user=postgres dbname=$1"',
      )
      .replace(/(\w+\.dump)/g, "/tmp/$1");
    check(local !== block, "the guide connects to the database in another way");
    return kubectl(cluster, [...inDatabase, "sh", "-ec", local]);
  };
  const helm = (block: string) => {
    return deploy(cluster, "upgrade", ...image, ...settingsIn(block));
  };
  const old = lines(await signingKeys(cluster));
  check(
    SETS.every((set) => old.some((key) => key.startsWith(set))),
    "the issuer did not have both kinds of keys",
  );
  await psql(cluster, "DROP DATABASE iam WITH (FORCE);");

  await inCluster(cluster, stop);
  equal(await running(cluster), [], "what runs after the first step");
  await inPostgres(load);
  const migrations = "SELECT count(*) FROM public.iam_migrations WHERE name >= '0021';";
  equal((await psql(cluster, migrations, "iam")).trim(), "0", "later migrations in the backup");
  await helm(migrate);
  const files = await readdir(new URL("../../migrations/iam", import.meta.url));
  const later = files.filter((name) => name.endsWith(".sql") && name >= "0021").length;
  check(later >= 5, "the migrations were not found");
  const applied = (await psql(cluster, migrations, "iam")).trim();
  equal(applied, String(later), "migrations after the restore");
  await withOperator(cluster, async (operator) => {
    const { screen, code } = await operator("distrust-restored", ["id.example.test"]);
    check(code === 0 && /recovery: 1\b/.test(screen), screen);
    // The backup has it open, and its file keeps it closed before anybody does anything.
    const plan = await operator("plan-applications");
    check(plan.screen.includes(`${gone}: settings removed, database enabled`), plan.screen);
    const remove = `remove-application ${gone} --confirm=${gone}`;
    const removed = await operator(remove);
    check(removed.code === 0 && removed.screen.includes(`${gone}: removed`), removed.screen);
    const again = await operator(remove);
    check(again.code === 0 && again.screen.includes("nothing was left"), again.screen);
    const registered = await operator("register-applications");
    check(registered.code === 0, registered.screen);
  });
  equal(await running(cluster), [], "what runs before nothing in the backup counts any more");

  await inCluster(cluster, issuer);
  await until(
    "the issuer to forget everyone",
    async () => (await inPostgres(waiting)).trim() === "0",
  );
  const listed = await inCluster(cluster, clients.replace("CLIENT_ID", gone));
  check(listed.includes(gone), "the backup did not have the application that is gone");
  const reachable = (await running(cluster)).filter((name) => /-(edge|iam)-/.test(name));
  equal(reachable, [], "what people can reach while the issuer is cleaned up");
  const left = await signingKeys(cluster);
  check(!old.some((kid) => left.includes(kid)), "the old signing key is still there");
  await helm(start);
  const keys = await signingKeys(cluster);
  check(!old.some((kid) => keys.includes(kid)), "a signing key from the backup is back");
  const live = "SELECT count(*) FROM iam.credentials WHERE revoked_at IS NULL;";
  equal((await psql(cluster, live, "iam")).trim(), "0", "passkeys that still work");
  return withOperator(cluster, async (operator) => {
    return codeFrom((await operator("recover-owner", [OWNER, "Restored a backup", OWNER])).screen);
  });
}
