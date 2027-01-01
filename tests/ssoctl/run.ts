// U1-5 to U1-7: the built program, with the real Helm and kubectl, against disposable clusters. All but
// one enforce network policies. Without the name of a part, all of them run.
import { rm } from "node:fs/promises";
import { join } from "node:path";
import {
  build as buildImage,
  type Cluster,
  kubectl,
  load,
  loadBuilt,
  must,
  tryKubectl,
  until,
  withCluster,
} from "../chart/cluster.ts";
import { FAST_SECRETS } from "../chart/renewals.ts";
import { check, equal, read, step } from "../chart/steps.ts";
import { codeFrom } from "../e2e/terminal.ts";
import { type Access, accessOf, helm, jobs, noJob, PLACE, people, psql } from "./inside.ts";
import { operate } from "./operate.ts";
import { checkFolder, checkSafeStart, fillIn, SETTINGS } from "./program.ts";
import { recover } from "./recover.ts";
import { CHART, ctl, inTerminal, type Ran, type Tools, withTools } from "./tools.ts";

const OWNER = "canary-owner@example.test";
const HOSTS = Object.values(SETTINGS.hosts);
const JOB = "sso-operator";

const secret = (namespace: string, name: string, stringData: Record<string, string>) =>
  JSON.stringify({ apiVersion: "v1", kind: "Secret", metadata: { name, namespace }, stringData });
/** Images, and everything an installation finds in its namespace beforehand. */
async function prepare(cluster: Cluster, tools: Tools) {
  const at = (name: string) => join(cluster.work, name);
  const text = (name: string) => Bun.file(at(name)).text();
  const values = Bun.YAML.parse(await read("deploy/helm/gatelodge/values.yaml")) as {
    images: Record<string, string>;
  };
  const postgres = /postgres:\S+@sha256:[0-9a-f]{64}/.exec(await read("deploy/dev/compose.yml"));
  const curl = /curlimages\/curl:\S+@sha256:[0-9a-f]{64}/.exec(
    await read("tests/integration/compose.test.yml"),
  );
  const certificate = (name: string, hosts: string[], days: string) =>
    must([
      ...["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
      ...["-nodes", "-days", days, "-subj", `/CN=${name}`],
      ...["-addext", `subjectAltName=${hosts.map((host) => `DNS:${host}`).join(",")}`],
      ...["-keyout", at(`${name}.key`), "-out", at(`${name}.pem`)],
    ]);
  const others = load(cluster, [
    ...Object.values(values.images).map((image) => ({ from: image, as: image })),
    { from: postgres?.[0] ?? "", as: "test/postgres:latest" },
    { from: curl?.[0] ?? "", as: "test/curl:latest" },
  ]);
  const [digest] = await Promise.all([
    buildImage(cluster, "first").then((tag) => loadBuilt(cluster, tag)),
    certificate("database", ["postgres.database.svc"], "1"),
    certificate("public", HOSTS, "90"),
    // Kubernetes waits longer each time it does not find an image.
    others.then(async () =>
      kubectl(cluster, ["apply", "-f", "-"], await read("tests/chart/probes.yaml")),
    ),
  ]);
  await kubectl(cluster, ["apply", "-f", "-"], await read("tests/ssoctl/rights.yaml"));
  // Outside the work tree this test runs in, or it is refused.
  const folder = join(tools.folder, `secrets-${cluster.name}`);
  const made = await ctl(tools, ["secrets", "create", folder]);
  check(made.code === 0, made.err);
  const hba =
    "local all all trust\nhost all all 127.0.0.1/32 trust\nhostssl all all all scram-sha-256\n";
  const database = {
    "tls.crt": await text("database.pem"),
    "tls.key": await text("database.key"),
    "pg_hba.conf": hba,
    superuser: crypto.randomUUID(),
  };
  const browsers = { "tls.crt": await text("public.pem"), "tls.key": await text("public.key") };
  await Promise.all([
    kubectl(cluster, ["create", "-f", "-"], secret("database", "tls", database)),
    kubectl(
      cluster,
      ["create", "-f", "-"],
      secret("sso", "database-ca", { "ca.crt": await text("database.pem") }),
    ),
    kubectl(cluster, ["create", "-f", "-"], secret("sso", "public-tls", browsers)),
    kubectl(
      cluster,
      ["create", "-n", "sso", "-f", "-"],
      await Bun.file(join(folder, "secrets.yaml")).text(),
    ),
  ]);
  await kubectl(cluster, ["rollout", "status", "-n", "database", "deployment/postgres"]);
  await cluster.certManager;
  return { digest, roles: await Bun.file(join(folder, "roles.sql")).text() };
}

interface Finding {
  check: string;
  result: string;
  blocks: boolean;
  message: string;
}
async function preflight(tools: Tools, folder: string, env: Access) {
  const ran = await ctl(tools, ["preflight", folder, "--chart", CHART, ...PLACE, "--json"], {
    env,
  });
  const { findings } = JSON.parse(ran.out) as { findings?: Finding[] };
  if (!findings) throw new Error(ran.out);
  const of = (name: string) => findings.filter((found) => found.check === name);
  const results = (name: string) => [...new Set(of(name).map(({ result }) => result))].sort();
  const text = findings.map((f) => `${f.result} ${f.check}: ${f.message}`).join("\n");
  return { code: ran.code, of, results, text };
}
async function nothingLeft(cluster: Cluster, what: string) {
  const kinds = ["get", "jobs,networkpolicies", "-n", "sso", "-o", "name"];
  // The cluster removes what belongs to a job a moment later.
  for (let attempt = 0; ; attempt++) {
    const left = (await kubectl(cluster, kinds))
      .split("\n")
      .filter((name) => /preflight/.test(name));
    if (left.length === 0) return;
    if (attempt > 40) throw new Error(`${what} left ${left.join(", ")}`);
    await Bun.sleep(500);
  }
}

async function beforeInstalling(cluster: Cluster, tools: Tools, folder: string, roles: string) {
  const [enough, nothing] = await Promise.all([
    accessOf(cluster, "preflight"),
    accessOf(cluster, "nobody"),
  ]);
  const early = await preflight(tools, folder, enough);
  equal([early.code, early.results("Database")], [1, ["wrong"]], `without roles:\n${early.text}`);
  await psql(cluster, roles);

  const good = await preflight(tools, folder, enough);
  for (const name of ["Settings", "Secrets", "Certificate", "Images", "Database", "Network rules"])
    equal(good.results(name), ["fine"], `${name}:\n${good.text}`);
  equal([good.code, good.results("Backup")], [0, ["cannot tell"]], good.text);
  equal(good.of("Database").length, 5, "roles of the database");
  step("preflight finds everything ready, with the rights the guide names");

  const blind = await preflight(tools, folder, nothing);
  equal(blind.code, 3, `without rights:\n${blind.text}`);
  for (const name of ["Installed settings", "Secrets", "Certificate", "Images", "Database"])
    equal(blind.results(name), ["cannot tell"], `${name} without rights:\n${blind.text}`);
  equal(blind.results("Network rules"), ["cannot tell"], "network rules without rights");
  step("without rights it cannot tell, and never says fine");

  await psql(
    cluster,
    "ALTER ROLE iam_runtime CREATEDB; GRANT CONNECT ON DATABASE hydra TO iam_worker;",
  );
  await kubectl(cluster, [
    ...["patch", "secret", "-n", "sso", "gatelodge-clients", "--type=json"],
    ...["-p", '[{"op":"remove","path":"/data/admin"}]'],
  ]);
  const elsewhere = [{ ipBlock: { cidr: "192.0.2.10/32" } }];
  const settings = JSON.parse(await Bun.file(join(folder, "installation.yaml")).text());
  const missing = await preflight(tools, folder, enough);
  check(/gatelodge-clients has no admin/.test(missing.text), missing.text);
  equal(missing.results("Database"), ["cannot tell"], "the database without all Secrets");
  await kubectl(cluster, [
    ...["patch", "secret", "-n", "sso", "gatelodge-clients"],
    ...["-p", JSON.stringify({ stringData: { admin: "a".repeat(40) } })],
  ]);
  const strong = await preflight(tools, folder, enough);
  const wrong = strong.of("Database").filter(({ result }) => result === "wrong");
  equal(
    wrong.map(({ message }) => message.split(":")[0]),
    ["iam_runtime", "iam_worker"],
    `roles with too much:\n${strong.text}`,
  );
  await psql(
    cluster,
    "ALTER ROLE iam_runtime NOCREATEDB; REVOKE CONNECT ON DATABASE hydra FROM iam_worker;",
  );
  await fillIn(folder, { ...settings, database: { ...settings.database, peers: elsewhere } });
  const lost = await preflight(tools, folder, enough);
  equal([lost.code, lost.results("Database")], [1, ["wrong"]], `a wrong address:\n${lost.text}`);
  await fillIn(folder, settings);
  await nothingLeft(cluster, "preflight");
  step("it finds a missing Secret, roles that may do too much and a wrong address");
}

async function makeOwner(cluster: Cluster, tools: Tools) {
  const real = inTerminal(
    tools,
    ["owner", "init", ...PLACE],
    await accessOf(cluster, "owner-commands"),
  );
  await real.see(/address:/);
  real.type(`${OWNER}\n`);
  await real.see(/name:/);
  real.type("Canary Person\n");
  const done = await real.ended();
  equal(done.code, 0, done.screen);
  return codeFrom(done.screen.replaceAll("\r", ""));
}
async function firstOwner(cluster: Cluster, tools: Tools) {
  const env = await accessOf(cluster, "owner-commands");
  const init = ["owner", "init", ...PLACE];
  const rotate = ["owner", "rotate", ...PLACE];
  const start = (args: string[]) => inTerminal(tools, args, env);

  const refused = (ran: Ran) => ran.code === 2 && ran.out === "" && /terminal/.test(ran.err);
  check(refused(await ctl(tools, init, { env })), "owner init without a terminal");
  // One end alone is a terminal here, as with "> file" and "| tee".
  const shell = (script: string) => ["/bin/sh", "-c", script, "sh", tools.program, ...init];
  for (const script of ['"$@" > leaked', '"$@" | /bin/cat > leaked', '/bin/echo | "$@"']) {
    const half = inTerminal({ ...tools, program: "/bin/sh" }, shell(script).slice(1), env);
    const { screen } = await half.ended();
    check(/runs only in a terminal/.test(screen), `${script}: ${screen}`);
    const leaked = Bun.file(join(tools.folder, "leaked"));
    check(!(await leaked.exists()) || leaked.size === 0, `${script} wrote something`);
  }
  await noJob(cluster, "redirected output");
  equal(await people(cluster), "0", "people after redirected output");
  step("redirected output starts nothing");

  // Nothing is known of the other's job but its name, so it must stay.
  const first = start(init);
  await first.see(/address:/);
  const second = await start(init).ended();
  check(second.code === 1 && /in use by \S*owner-commands/.test(second.screen), second.screen);
  check((await jobs(cluster)) === `job.batch/${JOB}`, "the refused start ended the first job");
  first.type("\x03");
  const stopped = await first.ended();
  equal(stopped.code, 130, `Ctrl-C at a question:\n${stopped.screen}`);
  await noJob(cluster, "Ctrl-C");
  equal(await people(cluster), "0", "people after Ctrl-C");

  const early = start(init);
  await early.see(/Cluster /);
  early.child.kill("SIGINT");
  equal((await early.ended()).code, 130, "Ctrl-C while the pod starts");
  await noJob(cluster, "an early Ctrl-C");
  step("a second start is refused, and Ctrl-C removes the job");

  const cut = start(init);
  await cut.see(/address:/);
  await must(["pkill", "-KILL", "-P", String(cut.child.pid)]);
  const unknown = await cut.ended();
  equal(unknown.code, 4, `a lost connection:\n${unknown.screen}`);
  check(/Outcome unknown/.test(unknown.screen) && /owner rotate/.test(unknown.screen), "advice");
  await noJob(cluster, "a lost connection");
  step("a lost connection is an unknown outcome");

  const replaced = start(init);
  await replaced.see(/address:/);
  await kubectl(cluster, ["delete", "job", JOB, "-n", "sso", "--wait=true"]);
  const other = ["create", "job", JOB, "-n", "sso", "--from=cronjob/gatelodge-operator"];
  await kubectl(cluster, other);
  equal((await replaced.ended()).code, 4, "a job that somebody else removed");
  equal(await jobs(cluster), `job.batch/${JOB}`, "the job of somebody else");
  await kubectl(cluster, ["delete", "job", JOB, "-n", "sso"]);
  step("only its own job is removed");

  const code = await makeOwner(cluster, tools);
  const again = start(init);
  await again.see(/address:/);
  again.type(`${OWNER}\n`);
  await again.see(/name:/);
  again.type("Canary Person\n");
  const refusal = await again.ended();
  check(refusal.code === 1 && /already initialized/.test(refusal.screen), refusal.screen);
  const next = await start(rotate).ended();
  equal(next.code, 0, next.screen);
  check(codeFrom(next.screen.replaceAll("\r", "")) !== code, "the same code again");
  await noJob(cluster, "everything");
  step("the first owner has a code, and then another");
}

async function afterInstalling(cluster: Cluster, tools: Tools, folder: string) {
  const env = await accessOf(cluster, "preflight");
  const same = await preflight(tools, folder, env);
  equal(same.code, 0, `what is installed already:\n${same.text}`);
  const settings = JSON.parse(await Bun.file(join(folder, "installation.yaml")).text());
  await fillIn(folder, { ...settings, hosts: { ...settings.hosts, login: "new.example.test" } });
  const moved = await preflight(tools, folder, env);
  check(moved.code === 1 && /hosts\.login/.test(moved.text), moved.text);
  await fillIn(folder, settings);
  const shown = await ctl(tools, ["config", "show", "--installed", ...PLACE], { env });
  check(shown.code === 0 && shown.out.includes('"https://id.example.test"'), shown.out + shown.err);
  await nothingLeft(cluster, "a later preflight");
  const cut = inTerminal(tools, ["preflight", folder, "--chart", CHART, ...PLACE], env);
  await until("test pods", async () => (await jobs(cluster)).includes("preflight"));
  cut.type("\x03");
  const stopped = await cut.ended();
  equal(stopped.code, 130, `Ctrl-C during preflight:\n${stopped.screen}`);
  await nothingLeft(cluster, "Ctrl-C during preflight");
  step("it compares with what is installed");
}

async function ready(cluster: Cluster, tools: Tools) {
  step("the cluster is up");
  const { digest, roles } = await prepare(cluster, tools);
  const folder = join(tools.folder, "cluster");
  // An earlier part may have left its applications there.
  await rm(folder, { recursive: true, force: true });
  equal((await ctl(tools, ["init", folder])).code, 0, "init");
  const image = { repository: `${cluster.name}/gatelodge`, digest };
  await fillIn(folder, { ...SETTINGS, image });
  step("images, Secrets and the folder are ready");
  return { folder, roles };
}
async function install(cluster: Cluster, tools: Tools) {
  const { folder, roles } = await ready(cluster, tools);
  await beforeInstalling(cluster, tools, folder, roles);
  await helm(cluster, tools, folder, "install");
  step("Helm installed the files it named");
  await firstOwner(cluster, tools);
  await afterInstalling(cluster, tools, folder);
  await operate(cluster, tools, folder, "everyday");
  await checkLogs(cluster);
}
async function renewals(cluster: Cluster, tools: Tools) {
  const { folder, roles } = await ready(cluster, tools);
  await psql(cluster, roles);
  await helm(cluster, tools, folder, "install");
  await makeOwner(cluster, tools);
  step("the chart is installed, and the first owner has a code");
  await operate(cluster, tools, folder, "renewals");
  await checkLogs(cluster);
}
async function restoring(cluster: Cluster, tools: Tools) {
  const { folder, roles } = await ready(cluster, tools);
  await psql(cluster, roles);
  await helm(cluster, tools, folder, "install");
  await makeOwner(cluster, tools);
  step("the chart is installed, and the first owner has a code");
  await recover(cluster, tools, folder);
  await checkLogs(cluster);
}
async function checkLogs(cluster: Cluster) {
  const logs = await tryKubectl(cluster, [
    ...["logs", "-n", "sso", "-l", "app.kubernetes.io/name=gatelodge", "--all-containers"],
    ...["--tail=-1", "--ignore-errors", "--max-log-requests=30"],
  ]);
  check(!logs.stdout.includes(OWNER), "A04: an address reached a log");
}

/** The same cluster without the part that enforces the rules. */
async function unenforced(cluster: Cluster, tools: Tools) {
  const { digest, roles } = await prepare(cluster, tools);
  await psql(cluster, roles);
  const folder = join(tools.folder, "unenforced");
  await ctl(tools, ["init", folder]);
  await fillIn(folder, {
    ...SETTINGS,
    image: { repository: `${cluster.name}/gatelodge`, digest },
  });
  const { code, results, text } = await preflight(
    tools,
    folder,
    await accessOf(cluster, "preflight"),
  );
  equal([code, results("Network rules")], [1, ["wrong"]], `without enforcement:\n${text}`);
  await nothingLeft(cluster, "preflight");
  step("it finds a cluster that does not enforce network rules");
}

const PARTS: Record<string, (tools: Tools) => Promise<void>> = {
  everyday: (tools) => withCluster((cluster) => install(cluster, tools), FAST_SECRETS),
  recover: (tools) => withCluster((cluster) => restoring(cluster, tools), FAST_SECRETS),
  others: async (tools) => {
    await checkSafeStart(tools);
    step("a hostile folder changes nothing");
    await checkFolder(tools);
    step("an empty folder becomes settings that Helm accepts");
    await withCluster((cluster) => renewals(cluster, tools), FAST_SECRETS);
    await withCluster((cluster) => unenforced(cluster, tools), "--disable-network-policy");
  },
};
const [name, ...more] = process.argv.slice(2);
const chosen = Object.entries(PARTS).filter(([part]) => name === undefined || part === name);
if (chosen.length === 0 || more.length > 0)
  throw new Error(`usage: test:ssoctl [${Object.keys(PARTS).join("|")}]`);
await withTools(async (tools) => {
  for (const [, part] of chosen) await part(tools);
});
