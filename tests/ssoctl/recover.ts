// U4-1 to U4-6: a backup, a lost database and the guided restore, with PostgreSQL's own programs over a
// verified connection, and only the rights that the guide names.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { chmod, symlink } from "node:fs/promises";
import { type AddressInfo, createServer } from "node:net";
import { join } from "node:path";
import { type Cluster, kubectl, must, until } from "../chart/cluster.ts";
import { check, equal, read, step } from "../chart/steps.ts";
import { accessOf, helm, noJob, PLACE, psql } from "./inside.ts";
import { ctl, inTerminal, type Tools } from "./tools.ts";

const DATABASE = "postgres.database.svc";
const WIKI = { serviceIdentity: "wiki", name: "Wiki", callbacks: ["https://wiki.example.test/cb"] };
const inDatabase = async (cluster: Cluster, query: string, database = "iam") =>
  (await psql(cluster, `${query};`, database)).trim();
/** Everything the issuer publishes, which applications trust alike. */
const SETS = ["hydra.openid.id-token", "hydra.jwt.access-token"];
const signingKeys = (cluster: Cluster) =>
  inDatabase(
    cluster,
    "SELECT sid || kid FROM hydra_jwk WHERE sid LIKE 'hydra.%' ORDER BY kid",
    "hydra",
  );

// It waits for its parts, because PostgreSQL would take one that is left over for a crash of its own.
const RELAY = `exec 3<>/dev/tcp/127.0.0.1/5432; cat <&3 & cat >&3 <&0 & wait -n; kill $(jobs -p); wait`;
/**
 * The server's own name and certificate lead through a relay to it, as for someone with a VPN. The
 * port-forward of kubectl ends with the first connection that is reset, and pg_restore makes several.
 */
async function connect(cluster: Cluster, tools: Tools) {
  const relay = createServer((socket) => {
    const inPod = [
      "exec",
      "-i",
      "-n",
      "database",
      "deployment/postgres",
      "--",
      "bash",
      "-c",
      RELAY,
    ];
    const child = spawn("docker", ["exec", "-i", cluster.name, "kubectl", ...inPod], {
      stdio: ["pipe", "pipe", "ignore"],
    });
    socket.pipe(child.stdin);
    child.stdout.pipe(socket);
    socket.on("error", () => child.kill());
    child.stdin.on("error", () => socket.destroy());
    child.on("exit", () => socket.end());
  });
  relay.listen(0, "127.0.0.1");
  await once(relay, "listening");
  const { port } = relay.address() as AddressInfo;
  const image = /postgres:\S+@sha256:[0-9a-f]{64}/.exec(await read("deploy/dev/compose.yml"))?.[0];
  const docker = Bun.which("docker") ?? "";
  const user = `${process.getuid?.()}:${process.getgid?.()}`;
  for (const name of ["pg_dump", "pg_restore", "psql"]) {
    const program = join(tools.bin, name);
    await Bun.write(
      program,
      `#!/bin/sh
exec ${docker} run --rm --init -i --network host --add-host ${DATABASE}:127.0.0.1 --user ${user} -v ${tools.folder}:${tools.folder} -w "$PWD" --entrypoint ${name} ${image} "$@"
`,
    );
    await chmod(program, 0o755);
  }
  await symlink(docker, join(tools.bin, "docker"));
  const ca = join(tools.folder, "database-ca.crt");
  await Bun.write(ca, Bun.file(join(cluster.work, "database.pem")));
  const server = `host=${DATABASE} port=${port} user=postgres sslmode=verify-full sslrootcert=${ca}`;
  return { server, close: () => relay.close() };
}

const writeWiki = (folder: string, more: object = {}) =>
  Bun.write(
    join(folder, "applications/wiki.yaml"),
    JSON.stringify({ applications: { wiki: { ...WIKI, ...more } } }),
  );
async function useIt(cluster: Cluster, tools: Tools, folder: string, env: Record<string, string>) {
  // As if the first owner had finished, which needs a browser. The triggers would ask for the keys.
  await psql(
    cluster,
    `SET session_replication_role = replica;
     UPDATE iam.installation SET state = 'active', activated_at = now();
     UPDATE iam.principals SET state = 'active';`,
    "iam",
  );
  const secret = JSON.stringify({ stringData: { wiki: "w".repeat(64) } });
  await kubectl(cluster, ["patch", "secret", "-n", "sso", "gatelodge-clients", "-p", secret]);
  await writeWiki(folder);
  await helm(cluster, tools, folder, "upgrade");
  const applied = await ctl(tools, ["app", "apply", "--yes", ...PLACE], { env });
  equal(applied.code, 0, applied.out + applied.err);
  const hydra = ["exec", "-n", "sso", "deployment/gatelodge-hydra", "-c", "hydra", "--", "hydra"];
  const how = ["--alg", "RS256", "--public", "--endpoint", "http://127.0.0.1:4445"];
  for (const set of SETS) await kubectl(cluster, [...hydra, "create", "jwk", set, ...how]);
}

/** Needs an installation whose first owner has a code. */
export async function recover(cluster: Cluster, tools: Tools, folder: string) {
  const env = await accessOf(cluster, "recover");
  await useIt(cluster, tools, folder, env);
  const { server, close } = await connect(cluster, tools);
  const backup = join(tools.folder, "backup");
  const made = await ctl(tools, ["backup", "create", backup, "--server", server, ...PLACE], {
    env,
  });
  equal(made.code, 0, made.out + made.err);
  check(!made.out.includes("Warning"), made.out);
  const verified = await ctl(tools, ["backup", "verify", backup], { env });
  check(
    verified.code === 0 && /fine +Restore: both databases were restored/.test(verified.out),
    verified.out + verified.err,
  );
  const left = ["docker", "ps", "-aq", "--filter", "name=gatelodge-verify-"];
  equal((await must(left)).trim(), "", "what the trial left");
  step("U4-1 and U4-2 a backup is made over a verified connection, and restored for a trial");

  const old = (await signingKeys(cluster)).split("\n");
  check(
    SETS.every((set) => old.some((key) => key.startsWith(set))),
    "the issuer did not have both kinds of keys",
  );
  await removeWiki(cluster, tools, folder, env);
  await psql(cluster, "DROP DATABASE iam WITH (FORCE);");
  await restoreAll(cluster, tools, folder, backup, server, env);
  const now = await signingKeys(cluster);
  check(!old.some((kid) => now.includes(kid)), "a signing key from the backup is back");
  close();
}
async function removeWiki(
  cluster: Cluster,
  tools: Tools,
  folder: string,
  env: Record<"KUBECONFIG", string>,
) {
  await writeWiki(folder, { state: "removed" });
  await helm(cluster, tools, folder, "upgrade");
  await finishRemoval(tools, env);
}
async function finishRemoval(tools: Tools, env: Record<"KUBECONFIG", string>) {
  const remove = inTerminal(tools, ["app", "remove", "wiki", ...PLACE], env);
  await remove.see(/Type wiki/);
  remove.type("wiki\n");
  const removed = await remove.ended();
  equal(removed.code, 0, removed.screen);
}

async function restoreAll(
  cluster: Cluster,
  tools: Tools,
  folder: string,
  backup: string,
  server: string,
  env: Record<"KUBECONFIG", string>,
) {
  const start = () => inTerminal(tools, ["restore", backup, "--server", server, ...PLACE], env);
  const reachable = async () => {
    const label = "app.kubernetes.io/component in (edge,iam)";
    const pods = ["get", "pods", "-n", "sso", "-l", label, "-o", "name"];
    return (await kubectl(cluster, pods)).trim();
  };
  const progress = async () =>
    ((await Bun.file(join(backup, "restore.json")).json()) as { done: string[] }).done;
  const closed = async (what: string) => {
    equal(await reachable(), "", `what people can reach after ${what}`);
    await noJob(cluster, what);
  };

  const no = start();
  await no.see(/Type postgres\.database\.svc/);
  no.type("yes\n");
  equal((await no.ended()).code, 1, "without the name of the server");
  check((await reachable()) !== "", "a refused restore stopped something");

  const cut = start();
  await cut.see(/Type postgres\.database\.svc/);
  cut.type(`${DATABASE}:${/port=(\d+)/.exec(server)?.[1]}\n`);
  await cut.see(/Replacing the database iam/, 150);
  cut.type("\x03");
  const interrupted = await cut.ended();
  check(interrupted.code === 130 && /half replaced/.test(interrupted.screen), interrupted.screen);
  equal(await progress(), ["stop"], "what is done after Ctrl-C during the load");
  await closed("Ctrl-C");
  // The container that the test uses as pg_restore ends a moment later than its client.
  await until("the connection", async () => {
    const query = "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'pg_restore'";
    return (await inDatabase(cluster, query, "postgres")) === "0";
  });
  step("U4-3 a restore that is cut off leaves everything closed");

  const first = start();
  await first.see(/Type postgres\.database\.svc/);
  first.type(`${DATABASE}:${/port=(\d+)/.exec(server)?.[1]}\n`);
  await first.see(/stopped=true[\s\S]*Did it go through\?/, 150);
  await helm(cluster, tools, folder, "upgrade", "--set", "stopped=true");
  first.type("y\n");
  await first.see(/wiki: removed in the settings, enabled in the database/, 150);
  await first.see(/as it should be now\?/);
  first.type("y\n");
  const stopped = await first.ended();
  check(
    stopped.code === 1 &&
      /wiki was removed since the backup: ssoctl app remove/.test(stopped.screen),
    stopped.screen,
  );
  equal(await progress(), ["stop", "load", "migrate", "distrust", "applications"], "stages");
  await closed("an application that should be gone");
  equal(
    await inDatabase(cluster, "SELECT count(*) FROM iam.credentials WHERE revoked_at IS NULL"),
    "0",
    "passkeys that still work",
  );
  await finishRemoval(tools, env);
  step("U4-3 it stops at an application that was removed since the backup, and says how to go on");

  const second = start();
  await second.see(/7 of 8[\s\S]*Did it go through\?/, 240);
  await closed("the clean-up at the issuer");
  await helm(cluster, tools, folder, "upgrade");
  second.type("y\n");
  await second.see(/Has an owner finished\?/, 150);
  const recovery = inTerminal(tools, ["owner", "recover", ...PLACE], env);
  await recovery.see(/address:/);
  recovery.type("canary-owner@example.test\n");
  await recovery.see(/Reason/);
  recovery.type("Restored a backup\n");
  await recovery.see(/again to remove/);
  recovery.type("canary-owner@example.test\n");
  equal((await recovery.ended()).code, 0, "the recovery of the owner");
  second.type("y\n");
  const early = await second.ended();
  check(early.code === 1 && /No owner has finished yet/.test(early.screen), early.screen);
  step("U4-5 a yes of a person is checked wherever that is possible");

  await psql(
    cluster,
    "SET session_replication_role = replica; UPDATE iam.principals SET state = 'active';",
    "iam",
  );
  const last = start();
  await last.see(/Has an owner finished\?/);
  last.type("y\n");
  const done = await last.ended();
  check(done.code === 0 && /erased since the backup/.test(done.screen), done.screen);
  const healthy = await ctl(tools, ["status", "--database", ...PLACE], { env });
  equal(healthy.code, 0, healthy.out + healthy.err);
  await noJob(cluster, "the restore");
  step("U4-6 the restored installation runs, and what only a person can do is listed");
}
