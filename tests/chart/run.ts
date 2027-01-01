// D01 and what follows an installation: each part in a disposable cluster of its own. Without a name
// all of them run, two at a time.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { ROOT, run, track } from "../integration/stack.ts";
import { checkBoundaries, checkDatabase } from "./boundaries.ts";
import { build, type Cluster, helmIn, kubectl, loadBuilt, until, withCluster } from "./cluster.ts";
import {
  decisions,
  dropOwn,
  lockOutAndRecover,
  NORMAL,
  prepareOwn,
  refuseWrong,
  upgradeToOwn,
} from "./policies.ts";
import { FAST_SECRETS, killWatcher, renewCas, renewServices } from "./renewals.ts";
import { replaceLogin } from "./replace.ts";
import { backUp, replaceCertificates, replaceSigningKeys, restore } from "./restore.ts";
import {
  forgetSecret,
  largeLogo,
  refuseMixed,
  refuseReturn,
  refuseSettings,
  requireMap,
} from "./settings.ts";
import {
  addWikiSecret,
  begin,
  browser,
  buildBrowser,
  checkEvents,
  checkLogs,
  psql,
  WIKI,
  withOperator,
} from "./setup.ts";
import { check, commandsOf, deploy, equal, inCluster, lines, logs, step } from "./steps.ts";

/** An installation, its boundaries, an upgrade, and what is refused or repaired afterwards. */
async function upgrade(cluster: Cluster) {
  const [{ digest, code }] = await Promise.all([begin(cluster), buildBrowser()]);
  const exchange = (name: string) => join(cluster.work, "exchange", name);
  let finished = false;
  const visit = browser(cluster, "chart/owner.e2e.ts").finally(() => {
    finished = true;
  });
  const usual = decisions(cluster).then(({ answers }) =>
    equal(answers, NORMAL, "decisions with the policies of this project"),
  );
  const [checks] = await Promise.all([
    checkBoundaries(cluster),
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
  await forgetSecret(cluster, ["--set", `image.digest=${digest}`, ...WIKI]);
  step("without its secret, only the new application is left out");
  await addWikiSecret(cluster);
  // A05: as old as it says, for the worker to find when it starts again.
  const old = `SET session_replication_role = replica;
    INSERT INTO iam.changes (id, rp_session_id, type, request, effects, created_at, expires_at)
    VALUES (gen_random_uuid(), gen_random_uuid(), 'group.create', '{}', '{}', '2020-01-01', '2020-01-02');`;
  await psql(cluster, old, "iam");
  const newer = ["--set", `image.digest=${next}`, ...WIKI, ...(await largeLogo(cluster))];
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
  await refuseSettings(cluster, [...newer, ...own.mine.values]);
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
  await checkEvents(cluster);
  await checkLogs(cluster, { "a code": code }, before);
}

/** A lost database, replaced keys, and what is removed: an application, own policies, the chart. */
async function lose(cluster: Cluster) {
  const [{ image, code }] = await Promise.all([begin(cluster, { wiki: true }), buildBrowser()]);
  const { code: visited, stdout, stderr } = await browser(cluster, "chart/signed-in.e2e.ts");
  console.log(stdout.trim());
  check(visited === 0, `${stdout}${stderr}\n${(await logs(cluster)).slice(-6000)}`);
  step("the owner is signed in");
  const own = await prepareOwn(cluster, `${cluster.name}/gatelodge:first`);
  await upgradeToOwn(cluster, own, [...image, ...WIKI]);
  step("the policies are its own");
  const before = await logs(cluster);

  await backUp(cluster);
  step("both databases are backed up");
  const kept = [...image, "-f", "/repo/tests/chart/removed.yaml", ...own.mine.values];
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
  await refuseReturn(cluster, own, image);
  step("the application is gone again, and neither returns nor is forgotten by accident");
  // Without the file of the removed one, which is allowed once the values name it.
  await dropOwn(cluster, own, [...image, "--set", "confirmForget={wiki}"]);
  step("policies of its own are dropped only on request");
  await checkEvents(cluster);
  await checkLogs(cluster, { "a code": code, "a recovery code": recovery }, before);
  await remove(cluster);
}
async function remove(cluster: Cluster) {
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

const AT_ONCE = ["--set", "certificates.renewal.withinMinutes=0"];
/** The certificate of one service after the other. */
async function renew(cluster: Cluster) {
  const { code } = await begin(cluster, { values: AT_ONCE });
  await renewServices(cluster);
  await checkEvents(cluster);
  await killWatcher(cluster);
  await checkLogs(cluster, { "a code": code });
}
/** The private CA, the certificate for browsers and the CA of the database. */
async function changeCas(cluster: Cluster) {
  const { code, image } = await begin(cluster, { values: AT_ONCE });
  await renewCas(cluster, (input) => psql(cluster, input));
  // The jobs read their files when they start.
  await deploy(cluster, "upgrade", ...image, ...AT_ONCE);
  step("an upgrade works with the renewed certificates");
  await checkEvents(cluster);
  await checkLogs(cluster, { "a code": code });
}

/** U3-1: requests while and after the login service is replaced. */
async function replace(cluster: Cluster) {
  await begin(cluster);
  await replaceLogin(cluster);
}

const inFast = (use: (cluster: Cluster) => Promise<void>) => () => withCluster(use, FAST_SECRETS);
const PARTS: Record<string, () => Promise<void>> = {
  upgrade: inFast(upgrade),
  restore: inFast(lose),
  renew: inFast(renew),
  ca: inFast(changeCas),
  replace: inFast(replace),
};
/** Those of one list take turns. */
const TOGETHER = [
  ["upgrade", "renew"],
  ["restore", "ca", "replace"],
];

async function start(part: string) {
  const command = ["bun", import.meta.path, part];
  const child = track(Bun.spawn(command, { cwd: ROOT, stdout: "pipe", stderr: "inherit" }));
  let rest = "";
  const decoder = new TextDecoder();
  for await (const bytes of child.stdout) {
    const all = (rest + decoder.decode(bytes, { stream: true })).split("\n");
    rest = all.pop() ?? "";
    for (const line of all) console.log(`${part.padEnd(7)} ${line}`);
  }
  if (rest) console.log(`${part.padEnd(7)} ${rest}`);
  return { part, code: await child.exited };
}
async function runAll() {
  const planned = TOGETHER.flat().sort();
  check(Bun.deepEquals(planned, Object.keys(PARTS).sort()), "a part would not run");
  const lists = TOGETHER.map(async (list) => {
    const done = [];
    for (const part of list) done.push(await start(part));
    return done;
  });
  const failed = (await Promise.all(lists)).flat().filter(({ code }) => code !== 0);
  check(failed.length === 0, `failed: ${failed.map(({ part }) => part).join(", ")}`);
}

const [name, ...more] = process.argv.slice(2);
const chosen = name === undefined ? runAll : Object.hasOwn(PARTS, name) ? PARTS[name] : undefined;
if (!chosen || more.length > 0)
  throw new Error(`usage: test:chart [${Object.keys(PARTS).join("|")}]`);
await chosen().then(
  () => process.exit(0),
  (error: unknown) => {
    console.error(error);
    process.exit(1);
  },
);
