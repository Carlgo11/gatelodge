// D01: renders the chart, installs it in a disposable cluster, signs the owner in and upgrades it.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { undoOf } from "../db/undo.ts";
import { codeFrom, inTerminal } from "../e2e/terminal.ts";
import { ROOT, run, track } from "../integration/stack.ts";
import { checkBoundaries } from "./boundaries.ts";
import {
  build,
  type Cluster,
  helmIn,
  kubectl,
  load,
  loadBuilt,
  must,
  tryKubectl,
  until,
  withCluster,
} from "./cluster.ts";
import {
  decisions,
  dropOwn,
  lockOutAndRecover,
  NORMAL,
  prepareOwn,
  refuseWrong,
  upgradeToOwn,
} from "./policies.ts";
import { FAST_SECRETS, killWatcher, renewals } from "./renewals.ts";
import {
  forgetSecret,
  largeLogo,
  refuseMixed,
  refuseReturn,
  refuseSettings,
  requireMap,
} from "./settings.ts";
import {
  check,
  commandsOf,
  deploy,
  equal,
  follow,
  inCluster,
  lines,
  logs,
  read,
  settingsIn,
  step,
} from "./steps.ts";

const OWNER = "canary-owner@example.test";
async function render() {
  const command = ["bun", "test", "--concurrent", "--timeout", "60000", "./tests/chart"];
  const child = track(Bun.spawn(command, { cwd: ROOT, stdio: ["ignore", "inherit", "inherit"] }));
  check((await child.exited) === 0, "the rendered chart is wrong");
}

/** The chart's third-party images, and those of the probes. */
async function loadOthers(cluster: Cluster) {
  const { images } = Bun.YAML.parse(await read("deploy/helm/gatelodge/values.yaml")) as {
    images: Record<string, string>;
  };
  const find = async (path: string, name: string) => {
    const image = new RegExp(`${name}:\\S+@sha256:[0-9a-f]{64}`).exec(await read(path))?.[0];
    if (!image) throw new Error(`${path} names no ${name}`);
    return image;
  };
  const curl = await find("tests/integration/compose.test.yml", "curlimages/curl");
  await load(cluster, [
    ...Object.values(images).map((image) => ({ from: image, as: image })),
    { from: await find("deploy/dev/compose.yml", "postgres"), as: "test/postgres:latest" },
    { from: curl, as: "test/curl:latest" },
  ]);
}

async function createSecret(
  cluster: Cluster,
  namespace: string,
  name: string,
  data: Record<string, string>,
) {
  const metadata = { name, namespace };
  const secret = { apiVersion: "v1", kind: "Secret", metadata, stringData: data };
  await kubectl(cluster, ["create", "-f", "-"], JSON.stringify(secret));
}

/** Everything docs/deployment/install.md asks for before the chart: a database, Secrets and a certificate. */
async function prepare(cluster: Cluster) {
  const at = (path: string) => join(cluster.work, path);
  const text = (path: string) => Bun.file(at(path)).text();
  const [tls] = await Promise.all([
    must([
      ...["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
      ...["-nodes", "-days", "1", "-subj", "/CN=postgres"],
      ...["-addext", "subjectAltName=DNS:postgres.database.svc"],
      ...["-keyout", at("database.key"), "-out", at("database.pem")],
    ]),
    must(["mkdir", at("tls")]).then(() => must(["deploy/dev/certificates.sh", at("tls"), "1"])),
    must(["deploy/helm/create-secrets.sh", at("secrets"), "demo"]),
    kubectl(cluster, ["apply", "-f", "-"], await read("tests/chart/probes.yaml")),
  ]);
  check(tls === "", "openssl printed something");
  const hba = ["local all all trust", "host all all 127.0.0.1/32 trust"];
  await Promise.all([
    createSecret(cluster, "database", "tls", {
      "tls.crt": await text("database.pem"),
      "tls.key": await text("database.key"),
      "pg_hba.conf": `${[...hba, "hostssl all all all scram-sha-256"].join("\n")}\n`,
      superuser: crypto.randomUUID(),
    }),
    createSecret(cluster, "sso", "database-ca", { "ca.crt": await text("database.pem") }),
    createSecret(cluster, "sso", "public-tls", {
      "tls.crt": await text("tls/public/edge.pem"),
      "tls.key": await text("tls/public/edge.key"),
    }),
    // The right name from the wrong CA.
    createSecret(cluster, "sso", "foreign-tls", {
      "tls.crt": await text("tls/service/iam.pem"),
      "tls.key": await text("tls/service/iam.key"),
    }),
    kubectl(cluster, ["create", "-n", "sso", "-f", "-"], await text("secrets/secrets.yaml")),
  ]);
}
const psql = (cluster: Cluster, input: string, database = "postgres") => {
  const command = ["psql", "-h", "127.0.0.1", "-U", "postgres", "-d", database, "-qAt", "-f", "-"];
  const pod = ["exec", "-i", "-n", "database", "deployment/postgres", "--"];
  return kubectl(cluster, [...pod, ...command], input);
};

/** Starts the operator's pod, uses it and removes it. */
async function withOperator<T>(
  cluster: Cluster,
  use: (operator: (command: string, answers?: string[]) => ReturnType<typeof inTerminal>) => T,
) {
  const job = ["-n", "sso", "job/sso-operator"];
  const from = "--from=cronjob/gatelodge-operator";
  await kubectl(cluster, ["create", "job", "sso-operator", "-n", "sso", from]);
  const ready = ["wait", "--for=jsonpath={.status.ready}=1", "--timeout=60s"];
  await kubectl(cluster, [...ready, ...job]);
  const result = await use((command, answers) =>
    inTerminal(
      [
        ...["docker", "exec", "-it", cluster.name, "kubectl", "exec", "-it", ...job, "--"],
        ...["bun", "apps/iam/src/operator.ts", ...command.split(" ")],
      ],
      answers,
    ),
  );
  equal(await kubectl(cluster, ["logs", ...job]), "", "the log of the operator's pod");
  await kubectl(cluster, ["delete", ...job]);
  return result;
}
/** Every connection is encrypted, and a server with another name is refused. */
async function checkDatabase(cluster: Cluster) {
  const open = `SELECT DISTINCT a.usename, s.ssl FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid)
    WHERE a.client_addr <> '127.0.0.1' ORDER BY 1;`;
  equal(
    await psql(cluster, open),
    "hydra|t\niam_runtime|t\niam_worker|t\n",
    "database connections",
  );
  const inPod = (name: string) => ["exec", "-n", "sso", `deployment/gatelodge-${name}`, "-c", name];
  const issuer = await tryKubectl(cluster, [
    ...[...inPod("hydra"), "--", "sh", "-c"],
    `DSN=$(echo "$DSN" | sed s/postgres.database/impostor.database/) timeout 10 hydra migrate sql status --read-from-env`,
  ]);
  check(issuer.code !== 0, "the issuer accepted a database with another name");
  check(/certificate is valid for/.test(issuer.stdout + issuer.stderr), issuer.stderr);
  const script = `import { connectDatabase } from "/app/apps/iam/src/database.ts";
    const { database } = await Bun.file(process.env.SSO_CONFIG).json();
    const sql = await connectDatabase({ ...database, host: "impostor.database.svc" }, 1);
    console.log(await sql\`SELECT 1\`.then(() => "accepted", (error) => error.code));
    process.exit(0);`;
  const service = await kubectl(cluster, [...inPod("iam"), "--", "bun", "-e", script]);
  equal(service.trim(), "ERR_TLS_CERT_ALTNAME_INVALID", "the login service and a wrong database");
}

/** The browser suite's container, on the network of the cluster. */
const browser = (cluster: Cluster) =>
  run([
    ...["docker", "run", "--rm", "--name", `${cluster.name}-browser`, "--network", cluster.name],
    ...["--ipc", "host", "--init", "--user", "pwuser"],
    ...["tests/e2e", "node_modules", "package.json"].flatMap((path) => [
      ...["-v", `${join(ROOT, path)}:/repo/${path}:ro`],
    ]),
    ...["-v", `${join(cluster.work, "tls/public/ca.pem")}:/tls/public-ca.pem:ro`],
    ...["-v", `${join(cluster.work, "exchange")}:/exchange`],
    ...["--entrypoint", "/repo/tests/e2e/browser.sh", "sso-e2e-browser:local", "chart/"],
  ]);

async function replaceCertificates(cluster: Cluster) {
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
const signingKeys = async (cluster: Cluster) => {
  const query = "SELECT kid FROM hydra_jwk WHERE sid = 'hydra.openid.id-token' ORDER BY kid;";
  return (await psql(cluster, query, "hydra")).trim();
};
/** R02 with the guide's own commands, while everything runs. */
async function replaceSigningKeys(cluster: Cluster) {
  const hydra = ["exec", "-n", "sso", "deployment/gatelodge-hydra", "-c", "hydra", "--", "hydra"];
  const key = ["create", "jwk", "hydra.openid.id-token", "--alg", "RS256", "--public"];
  await kubectl(cluster, [...hydra, ...key, "--endpoint", "http://127.0.0.1:4445"]);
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
async function backUp(cluster: Cluster) {
  const earlier = `REVOKE SELECT (credential_id), DELETE ON iam.password_secrets FROM iam_operator;
    REVOKE UPDATE (revoked_at) ON iam.memberships, iam.rp_sessions FROM iam_operator;
    DROP TABLE iam.used_challenges; DROP FUNCTION iam.challenge_is_old(timestamptz);
    ALTER TABLE iam.applications DROP COLUMN nonce;
    ${await undoOf("0024_removal.sql")}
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
async function restore(cluster: Cluster, gone: string, ...image: string[]) {
  const [stop, load, migrate, issuer, waiting, clients, start, ...more] = await commandsOf(
    "operations/backup-restore.md",
    "## Restore",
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
  const old = await signingKeys(cluster);
  check(old !== "", "the issuer had no signing key");
  await psql(cluster, "DROP DATABASE iam WITH (FORCE);");

  await inCluster(cluster, stop);
  equal(await running(cluster), [], "what runs after the first step");
  await inPostgres(load);
  const migrations = "SELECT count(*) FROM public.iam_migrations WHERE name >= '0021';";
  equal((await psql(cluster, migrations, "iam")).trim(), "0", "later migrations in the backup");
  await helm(migrate);
  equal((await psql(cluster, migrations, "iam")).trim(), "4", "migrations after the restore");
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
  check(!(await signingKeys(cluster)).includes(old), "the old signing key is still there");
  await helm(start);
  const keys = await signingKeys(cluster);
  check(!keys.includes(old), "a signing key from the backup is back");
  const live = "SELECT count(*) FROM iam.credentials WHERE revoked_at IS NULL;";
  equal((await psql(cluster, live, "iam")).trim(), "0", "passkeys that still work");
  return withOperator(cluster, async (operator) => {
    return codeFrom((await operator("recover-owner", [OWNER, "Restored a backup", OWNER])).screen);
  });
}

async function install(cluster: Cluster) {
  step("the cluster is up");
  const exchange = (name: string) => join(cluster.work, "exchange", name);
  const image = build(cluster, "first").then((tag) => loadBuilt(cluster, tag));
  const [digest] = await Promise.all([
    image,
    loadOthers(cluster),
    prepare(cluster),
    must(["docker", "build", "-q", "-t", "sso-e2e-browser:local", "tests/e2e"]),
  ]);
  const roles = await Bun.file(join(cluster.work, "secrets/roles.sql")).text();
  await kubectl(cluster, ["rollout", "status", "-n", "database", "deployment/postgres"]);
  await psql(cluster, roles);
  step("images, database and Secrets are ready");

  await deploy(cluster, "install", "--set", `image.digest=${digest}`);
  step("the chart is installed");
  await kubectl(cluster, ["apply", "-f", "-"], await read("tests/chart/insiders.yaml"));
  const pipe = ["exec", "-n", "sso", "job/sso-operator", "--", "bun", "apps/iam/src/operator.ts"];
  const code = await withOperator(cluster, async (operator) => {
    const piped = await tryKubectl(cluster, [...pipe, "init"]);
    check(piped.code !== 0 && piped.stdout === "", "the operator must refuse a pipe");
    const { screen } = await operator("register-applications");
    equal(lines(screen), ["admin: registered", "demo: registered"], "registration");
    return codeFrom((await operator("init", [OWNER, "Canary Person"])).screen);
  });
  await Bun.write(exchange("bootstrap"), code);
  step("the owner has a code");

  let finished = false;
  const visit = browser(cluster).finally(() => {
    finished = true;
  });
  const pods = ["pod/neighbor", "pod/insider"];
  await kubectl(cluster, ["wait", "--for=condition=Ready", "-n", "sso", ...pods, "--timeout=90s"]);
  const usual = decisions(cluster).then(({ answers }) =>
    equal(answers, NORMAL, "decisions with the policies of this project"),
  );
  const [checks] = await Promise.all([
    checkBoundaries(cluster, equal),
    usual,
    checkDatabase(cluster),
    until("the owner to sign in", async () => finished || existsSync(exchange("signed-in"))),
  ]);
  const before = await logs(cluster);
  if (finished) {
    const { stdout, stderr } = await visit;
    throw new Error([stdout, stderr, before.slice(-6000)].join("\n"));
  }
  step(`the owner is signed in, and ${checks} boundaries hold`);

  const next = await loadBuilt(cluster, await build(cluster, "second"));
  check(next !== digest, "the upgrade needs another image");
  const wiki = ["-f", "/repo/tests/chart/upgrade.yaml"];
  await forgetSecret(cluster, ["--set", `image.digest=${digest}`, ...wiki]);
  step("without its secret, only the new application is left out");
  const added = JSON.stringify({ stringData: { wiki: crypto.randomUUID() } });
  const patch = ["patch", "secret", "gatelodge-clients", "-n", "sso", "--patch-file", "/dev/stdin"];
  await kubectl(cluster, patch, added);
  // A05: as old as it says, for the worker to find when it starts again.
  const old = `SET session_replication_role = replica;
    INSERT INTO iam.changes (id, rp_session_id, type, request, effects, created_at, expires_at)
    VALUES (gen_random_uuid(), gen_random_uuid(), 'group.create', '{}', '{}', '2020-01-01', '2020-01-02');`;
  await psql(cluster, old, "iam");
  const upgraded = ["--set", `image.digest=${next}`];
  const newer = [...upgraded, ...wiki, ...(await largeLogo(cluster))];
  const own = await prepareOwn(cluster, `${cluster.name}/gatelodge:second`);
  await upgradeToOwn(cluster, own, newer);
  const { screen } = await withOperator(cluster, (operator) => operator("register-applications"));
  equal(
    lines(screen),
    ["admin: unchanged", "demo: unchanged", "wiki: registered"],
    "registration after the upgrade",
  );
  step("the chart is upgraded, with one application more and policies of its own");
  await refuseWrong(cluster, own, newer);
  step("wrong policies are refused, and everything went on as before");
  const all = [...newer, ...own.mine.values];
  await refuseSettings(cluster, all);
  await refuseMixed(cluster, own, newer);
  step("wrong settings are refused, and everything went on as before");
  const seen = async (moment: string) => {
    await Bun.write(exchange(moment), "");
    const answered = async () => finished || existsSync(exchange(`${moment}-seen`));
    await until(`the browser: ${moment}`, answered).catch(async (error) => {
      const page = await run(["docker", "logs", `${cluster.name}-browser`]);
      throw new Error(
        `${error.message}\n${page.stdout}${page.stderr}\n${(await logs(cluster)).slice(-6000)}`,
      );
    });
  };
  // The first sign-in in the browser after it is one after refused upgrades too.
  await seen("upgraded");
  const count = "SELECT count(*) FROM iam.changes WHERE created_at < '2021-01-01';";
  await until(
    "the worker to delete an old change",
    async () => (await psql(cluster, count, "iam")).trim() === "0",
  );
  await lockOutAndRecover(cluster, own, newer, seen);
  await requireMap(cluster);
  await seen("repaired");
  step("policies that locked everyone out are repaired");
  const { code: visited, stdout, stderr } = await visit;
  console.log(stdout.trim());
  check(visited === 0, `${stderr}\n${(await logs(cluster)).slice(-6000)}`);

  await backUp(cluster);
  step("both databases are backed up");
  const kept = [...upgraded, "-f", "/repo/tests/chart/removed.yaml", ...own.mine.values];
  const recovery = await restore(cluster, "wiki", ...kept);
  step("a backup is restored, and nothing in it opens anything");
  await replaceSigningKeys(cluster);
  step("every signing key is replaced");
  await replaceCertificates(cluster);
  step("every private certificate is replaced");
  const removal = await commandsOf("administration/applications.md", "## Remove an application");
  const [forget = "", ...others] = removal.filter((block) => block.includes("gatelodge-clients"));
  check(others.length === 0, "the guide's way to delete a client secret");
  await inCluster(cluster, forget);
  const clientSecrets = ["get", "secret", "-n", "sso", "gatelodge-clients", "-o", "json"];
  const { data } = JSON.parse(await kubectl(cluster, clientSecrets));
  equal(Object.keys(data).sort(), ["admin", "demo"], "client secrets after a removal");
  // Fails if the issuer refused the new certificates, or missed that secret.
  await deploy(cluster, "upgrade", ...kept);
  await refuseReturn(cluster, own, upgraded);
  step("the application is gone again, and neither returns nor is forgotten by accident");
  // Without the file of the removed one, which is allowed once the values name it.
  await dropOwn(cluster, own, [...upgraded, "--set", "confirmForget={wiki}"]);
  step("policies of its own are dropped only on request");
  const now = ["--set", "certificates.renewal.withinMinutes=0"];
  const released = [...upgraded, ...now];
  await deploy(cluster, "upgrade", ...released);
  await renewals(cluster, (input) => psql(cluster, input));
  // The jobs read their files when they start.
  await deploy(cluster, "upgrade", ...released);
  step("an upgrade works with the renewed certificates");

  const events = await kubectl(cluster, ["get", "events", "-n", "sso"]);
  check(!events.includes("Liveness probe failed"), `a healthy service was restarted:\n${events}`);
  await killWatcher(cluster);
  const written = `${before}${await logs(cluster)}`;
  check(written.includes('"started":true'), "the service's log is missing");
  // Hydra writes a random page_token for its list of clients, and now and then one contains "ory_".
  const searched = written.replace(/page_token=[^&>\s]+/g, "");
  /** The first line with it, and nothing in that which could be a secret itself. */
  const where = (found: (line: string) => boolean) =>
    lines(searched)
      .find(found)
      ?.replace(/[\w-]{16,}|(?<=(code|challenge)=)[^&\s"]+/g, "HIDDEN")
      .slice(0, 1500);
  for (const [name, private_] of Object.entries({
    "a code": code,
    "a recovery code": recovery,
    OWNER,
  }))
    check(!written.includes(private_), `A04: ${name} reached a log`);
  for (const private_ of [/Canary Person/, /code=/, /login_challenge=/, /ory_/])
    check(
      !private_.test(searched),
      `A04: ${private_} reached a log: ${where((line) => private_.test(line))}`,
    );

  const removed = await helmIn(cluster, "uninstall", "gatelodge", "-n", "sso", "--wait");
  check(removed.code === 0, removed.stderr);
  const kinds =
    "deployments,services,jobs,cronjobs,configmaps,networkpolicies,certificates,issuers";
  const label = "app.kubernetes.io/instance=gatelodge";
  const left = await kubectl(cluster, ["get", kinds, "-n", "sso", "-l", label, "-o", "name"]);
  equal(left, "", "what is left after removal");
  await kubectl(cluster, ["get", "secret", "-n", "sso", "gatelodge-keys", "gatelodge-database"]);
  step("the chart is removed, and the Secrets are still there");
}

const results = await Promise.allSettled([render(), withCluster(install, FAST_SECRETS)]);
for (const result of results) if (result.status === "rejected") console.error(result.reason);
process.exit(results.some((result) => result.status === "rejected") ? 1 : 0);
