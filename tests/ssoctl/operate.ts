// U2-1 to U2-3, U2-7, U2-9 and U2-10: the commands for a running installation, against the real
// operator program, issuer, policy service and logs.
import { join } from "node:path";
import { type Cluster, kubectl, must, until } from "../chart/cluster.ts";
import { renew } from "../chart/renewals.ts";
import { check, equal, step } from "../chart/steps.ts";
import { codeFrom } from "../e2e/terminal.ts";
import { type Access, accessOf, helm, noJob, PLACE, people, psql } from "./inside.ts";
import { ctl, inTerminal, type Tools } from "./tools.ts";

const SECOND = "canary-second@example.test";
const THIRD = "canary-third@example.test";
const WIKI = { serviceIdentity: "wiki", name: "Wiki", callbacks: ["https://wiki.example.test/cb"] };
const FOR_WIKI = "SELECT id FROM iam.applications WHERE client_id = 'wiki'";

interface Doing {
  cluster: Cluster;
  tools: Tools;
  folder: string;
  /** Only the rights that the guide names for each. */
  change: Access;
  read: Access;
}
type Finding = {
  check: string;
  result: string;
  blocks: boolean;
  message: string;
  unproven?: string;
  fix?: { next: string };
};

const run = ({ tools, change }: Doing, ...args: string[]) =>
  ctl(tools, [...args, ...PLACE], { env: change });
async function status({ tools, read, change }: Doing, ...more: string[]) {
  const env = more.includes("--database") ? change : read;
  const ran = await ctl(tools, ["status", "--json", ...PLACE, ...more], { env });
  const { findings } = JSON.parse(ran.out) as { findings?: Finding[] };
  if (!findings) throw new Error(ran.out + ran.err);
  const text = findings.map((f) => `${f.result} ${f.check}: ${f.message}`).join("\n");
  return { code: ran.code, findings, text };
}
const inDatabase = async (cluster: Cluster, query: string) =>
  (await psql(cluster, `${query};`, "iam")).trim();
const deploymentsAt = async ({ cluster }: Doing, replicas: number, ...names: string[]) => {
  const all = names.map((name) => `deployment/gatelodge-${name}`);
  await kubectl(cluster, ["scale", "-n", "sso", ...all, `--replicas=${replicas}`]);
  for (const name of names)
    if (replicas > 0)
      await kubectl(cluster, [
        ...["rollout", "status", "-n", "sso", `deployment/gatelodge-${name}`, "--timeout=120s"],
      ]);
    else
      await until(`${name} to stop`, async () => {
        const label = `app.kubernetes.io/component=${name}`;
        return (
          (await kubectl(cluster, ["get", "pods", "-n", "sso", "-l", label, "-o", "name"])) === ""
        );
      });
};
const writeWiki = ({ folder }: Doing, more: object = {}) =>
  Bun.write(
    join(folder, "applications/wiki.yaml"),
    JSON.stringify({ applications: { wiki: { ...WIKI, ...more } } }),
  );

/** Without anything that only the newest operator program knows. */
async function lookOnly(doing: Doing) {
  const { tools, read } = doing;
  const now = await status(doing);
  equal(now.code, 0, `a healthy installation:\n${now.text}`);
  check(now.text.includes("fine Certificates: public-tls"), now.text);
  check(/cannot tell Database/.test(now.text), now.text);
  const calm = await ctl(tools, ["diagnose", ...PLACE], { env: read });
  equal(calm.code, 0, `a diagnosis of it:\n${calm.out}${calm.err}`);
  const nobody = await ctl(tools, ["status", "--json", ...PLACE], {
    env: await accessOf(doing.cluster, "nobody"),
  });
  const { findings } = JSON.parse(nobody.out) as { findings: Finding[] };
  equal(
    [nobody.code, findings.filter(({ result }) => result === "fine")],
    [3, []],
    "without rights",
  );
  const asked = await run(doing, "policy", "ask", "--json");
  equal(asked.code, 0, asked.out + asked.err);
  equal(JSON.parse(asked.out).answers["May an owner open the portal"], "yes", "the policy service");

  await deploymentsAt(doing, 0, "iam", "cerbos");
  const down = await status(doing);
  equal(down.code, 1, down.text);
  check(/Login service \(iam\): it is stopped/.test(down.text), down.text);
  check(/Policy service \(cerbos\): it is stopped/.test(down.text), down.text);
  check(down.text.includes("Certificates: public-tls"), down.text);
  const why = await ctl(tools, ["diagnose", ...PLACE], { env: read });
  check(why.code === 1 && /^1\. .*it is stopped/.test(why.out), why.out + why.err);
  await deploymentsAt(doing, 1, "cerbos", "iam");
  step(
    "status, diagnose and policy ask need only the rights the guide names, and see what is down",
  );
}

async function owners({ cluster, tools, change }: Doing) {
  // As if the first owner had finished, which needs a browser. The triggers would ask for the keys.
  await psql(
    cluster,
    `SET session_replication_role = replica;
     UPDATE iam.installation SET state = 'active', activated_at = now();`,
    "iam",
  );
  const start = (name: string) => inTerminal(tools, ["owner", name, ...PLACE], change);
  const add = start("add");
  await add.see(/address:/);
  add.type(`${SECOND}\n`);
  await add.see(/name:/);
  add.type("Canary Second\n");
  const added = await add.ended();
  equal(added.code, 0, added.screen);
  const code = codeFrom(added.screen.replaceAll("\r", ""));

  const wrong = start("recover");
  await wrong.see(/Owners: [^\n]*[\s\S]*address:/);
  wrong.type(`${SECOND}\n`);
  await wrong.see(/Reason/);
  wrong.type("The key was lost\n");
  await wrong.see(/again to remove/);
  wrong.type("yes\n");
  equal((await wrong.ended()).code, 1, "a recovery without the address");
  const recover = start("recover");
  await recover.see(/address:/);
  recover.type(`${SECOND}\n`);
  await recover.see(/Reason/);
  recover.type("The key was lost\n");
  await recover.see(/again to remove/);
  recover.type(`${SECOND}\n`);
  const recovered = await recover.ended();
  equal(recovered.code, 0, recovered.screen);
  check(codeFrom(recovered.screen.replaceAll("\r", "")) !== code, "the same code again");

  const needed = () => inDatabase(cluster, "SELECT owner_passkeys FROM iam.installation");
  const passkeys = (...args: string[]) => ["owner", "passkeys", ...args, ...PLACE];
  const read = await ctl(tools, passkeys(), { env: change });
  check(read.code === 0 && /^An owner needs 1 passkey$/m.test(read.out), read.out + read.err);
  equal((await ctl(tools, passkeys("2"), { env: change })).code, 2, "without a terminal");
  for (const [said, exit, after] of [
    ["n\n", 1, "1"],
    ["y\n", 0, "2"],
  ] as const) {
    const raise = inTerminal(tools, passkeys("2"), change);
    await raise.see(/y\/N/);
    raise.type(said);
    const raised = await raise.ended();
    check(/needs 1 passkey now, and 2 after this/.test(raised.screen), raised.screen);
    equal([raised.code, await needed()], [exit, after], raised.screen);
  }
  const audited = `SELECT details->>'from', details->>'to', actor_kind FROM iam.audit_events
    WHERE event_type = 'owner.passkeys_changed'`;
  equal(await inDatabase(cluster, audited), "1|2|operator", "the audit log");
  await noJob(cluster, "the owner commands");
  step("another owner is added and recovered, and only with the address typed twice");
  step("W2-3 how many passkeys an owner needs is shown, and changed after a yes");
}

/**
 * The database keeps the change and holds back its answer, as if a copy of it had to confirm first.
 * "cut" then ends the command.
 */
async function afterTheCommit(cluster: Cluster, cut: (pid: string) => Promise<unknown>) {
  const held = `SELECT pid FROM pg_stat_activity
    WHERE usename = 'iam_operator' AND wait_event = 'SyncRep'`;
  let pid = "";
  const look = async () => {
    pid = await inDatabase(cluster, held);
    return pid !== "";
  };
  await until("the commit", look, 30);
  await cut(pid);
}
const holdAnswers = (cluster: Cluster, standby: string) =>
  psql(
    cluster,
    `ALTER SYSTEM SET synchronous_standby_names = '${standby}';\nSELECT pg_reload_conf();`,
  );

async function cutOwners({ cluster, tools, change }: Doing) {
  const start = (name: string) => inTerminal(tools, ["owner", name, ...PLACE], change);
  const before = Number(await people(cluster));
  const add = start("add");
  await add.see(/address:/);
  add.type(`${THIRD}\n`);
  await add.see(/name:/);
  await holdAnswers(cluster, "nobody");
  try {
    add.type("Canary Third\n");
    await afterTheCommit(cluster, (pid) =>
      inDatabase(cluster, `SELECT pg_terminate_backend(${pid})`),
    );
    const added = await add.ended();
    check(added.code === 4 && /Outcome unknown/.test(added.screen), added.screen);
  } finally {
    await holdAnswers(cluster, "");
  }
  equal(Number(await people(cluster)), before + 1, "an owner whose code nobody saw");

  const invitations = "SELECT count(*) FROM iam.invitations";
  const recover = start("recover");
  await recover.see(/address:/);
  recover.type(`${THIRD}\n`);
  await recover.see(/Reason/);
  recover.type("Nobody saw the code\n");
  await recover.see(/again to remove/);
  const issued = Number(await inDatabase(cluster, invitations));
  await holdAnswers(cluster, "nobody");
  try {
    recover.type(`${THIRD}\n`);
    await afterTheCommit(cluster, async () => recover.type("\x03"));
    const recovered = await recover.ended();
    check(recovered.code === 4 && /Outcome unknown/.test(recovered.screen), recovered.screen);
  } finally {
    await holdAnswers(cluster, "");
  }
  equal(Number(await inDatabase(cluster, invitations)), issued + 1, "a recovery that was done");

  const early = start("recover");
  await early.see(/address:/);
  early.type("\x03");
  equal((await early.ended()).code, 130, "Ctrl-C at a question");
  await noJob(cluster, "owner commands that were cut off");
  step("a lost database or Ctrl-C after the commit is an unknown outcome, never a refusal");
}

async function versions(doing: Doing) {
  const { cluster } = doing;
  const patch = (type: string, content: object) =>
    kubectl(cluster, [
      ...["patch", "cronjob", "gatelodge-operator", "-n", "sso", `--type=${type}`],
      ...["-p", JSON.stringify(content)],
    ]);
  const refused = async (what: RegExp) => {
    const ran = await run(doing, "app", "disable", "wiki", "--yes");
    check(ran.code === 1 && what.test(ran.err), ran.out + ran.err);
    const enabled = "SELECT enabled FROM iam.applications WHERE client_id = 'wiki'";
    equal(await inDatabase(cluster, enabled), "t", "after a refusal");
    const read = await run(doing, "app", "plan");
    check(read.code === 0 && /Warning/.test(read.err), read.out + read.err);
    await noJob(cluster, "another version");
  };
  const LABEL = "helm.sh/chart";
  const get = ["get", "cronjob", "gatelodge-operator", "-n", "sso", "-o", "json"];
  const { metadata, spec } = JSON.parse(await kubectl(cluster, get));
  await patch("merge", { metadata: { labels: { [LABEL]: "gatelodge-9.9.9" } } });
  try {
    await refused(/chart is 9\.9\.9/);
  } finally {
    await patch("merge", { metadata: { labels: { [LABEL]: metadata.labels[LABEL] } } });
  }

  // The image says its version in a file. This puts another file over it.
  await kubectl(cluster, [
    ...["create", "configmap", "other-version", "-n", "sso", "--from-literal=version=9.9.8"],
  ]);
  const pod = "/spec/jobTemplate/spec/template/spec";
  const mount = { name: "other", mountPath: "/app/version", subPath: "version" };
  await patch("json", [
    {
      op: "add",
      path: `${pod}/volumes/-`,
      value: { name: "other", configMap: { name: "other-version" } },
    },
    { op: "add", path: `${pod}/containers/0/volumeMounts/-`, value: mount },
  ]);
  try {
    await refused(/image is 9\.9\.8/);
  } finally {
    const { volumes, containers } = spec.jobTemplate.spec.template.spec;
    await patch("json", [
      { op: "replace", path: `${pod}/volumes`, value: volumes },
      { op: "replace", path: `${pod}/containers`, value: containers },
    ]);
    await kubectl(cluster, ["delete", "configmap", "other-version", "-n", "sso"]);
  }
  step("another version of the chart or the image may read and changes nothing");
}

/** The settings change while the question is on the screen. */
async function anotherPlan(doing: Doing) {
  const { cluster, tools, folder, change } = doing;
  const idle = "SELECT session_idle_minutes FROM iam.applications WHERE client_id = 'wiki'";
  await writeWiki(doing, { policy: { idleMinutes: 8 } });
  await helm(cluster, tools, folder, "upgrade");
  const before = await inDatabase(cluster, idle);
  const asked = inTerminal(tools, ["app", "apply", ...PLACE], change);
  await asked.see(/y\/N/);
  await writeWiki(doing, { policy: { idleMinutes: 9 } });
  await helm(cluster, tools, folder, "upgrade");
  // The running operator gets the new settings only after a while.
  const settings = "await Bun.file('/run/sso/config/applications.json').text()";
  await until(
    "the new settings",
    async () =>
      /"idleMinutes": ?9\b/.test(
        await kubectl(cluster, [
          ...["exec", "-n", "sso", "job/sso-operator", "-c", "operator", "--"],
          ...["bun", "-e", `console.log(${settings})`],
        ]),
      ),
    150,
  );
  asked.type("y\n");
  const { code, screen } = await asked.ended();
  check(code === 1 && /not what the plan showed/.test(screen), screen);
  equal(await inDatabase(cluster, idle), before, "after another plan");
  equal((await run(doing, "app", "apply", "--yes")).code, 0, "applying the plan of now");
  equal(await inDatabase(cluster, idle), "9", "the limit of now");
  step("settings that changed during the question are not applied");
}

async function applications(doing: Doing) {
  const { cluster, tools, folder, change } = doing;
  const made = await ctl(tools, ["app", "secret", "wiki", join(tools.folder, "wiki.yaml")]);
  equal(made.code, 0, made.err);
  const patch = JSON.stringify(
    Bun.YAML.parse(await Bun.file(join(tools.folder, "wiki.yaml")).text()),
  );
  await kubectl(cluster, ["patch", "secret", "-n", "sso", "gatelodge-clients", "-p", patch]);
  await writeWiki(doing);
  await helm(cluster, tools, folder, "upgrade");
  const missing = await status(doing, "--database");
  check(missing.code === 1 && /wiki is not registered/.test(missing.text), missing.text);
  const before = await run(doing, "app", "plan");
  check(
    before.code === 0 && /wiki: enabled in the settings, not registered/.test(before.out),
    before.out + before.err,
  );
  const applied = await run(doing, "app", "apply", "--yes");
  equal(applied.code, 0, applied.out + applied.err);
  equal((await run(doing, "app", "apply", "--yes", "--json")).code, 0, "applying again");
  // Nothing but a rule: no name, resource or action.
  await writeWiki(doing, { policy: { idleMinutes: 7 } });
  await helm(cluster, tools, folder, "upgrade");
  const rule = await run(doing, "app", "apply", "--yes");
  equal(rule.code, 0, rule.out + rule.err);
  const idle = "SELECT session_idle_minutes FROM iam.applications WHERE client_id = 'wiki'";
  equal(await inDatabase(cluster, idle), "7", "a changed limit");
  const good = await status(doing, "--database");
  check(/fine Applications/.test(good.text), good.text);
  step("a new application gets its secret, is registered, and status knows it");

  const held = inTerminal(tools, ["app", "disable", "wiki", ...PLACE], change);
  await held.see(/y\/N/);
  const second = await run(doing, "app", "disable", "wiki", "--yes");
  check(second.code === 1 && /in use by/.test(second.err), second.err);
  equal((await run(doing, "app", "plan")).code, 0, "reading while the operator is in use");
  check(/fine Database/.test((await status(doing, "--database")).text), "the database meanwhile");
  held.type("n\n");
  equal((await held.ended()).code, 1, "a no");
  await noJob(cluster, "a no");
  equal(
    await inDatabase(cluster, "SELECT enabled FROM iam.applications WHERE client_id = 'wiki'"),
    "t",
    "after a no",
  );
  step("a second operator is refused and ends nothing, and reading goes on");

  const cut = inTerminal(tools, ["app", "disable", "wiki", ...PLACE], change);
  await cut.see(/y\/N/);
  // The change waits for this, so its connection can be cut while it runs.
  const lock = "BEGIN; LOCK TABLE iam.applications IN EXCLUSIVE MODE; SELECT pg_sleep(4); COMMIT;";
  const locked = psql(cluster, lock, "iam");
  await Bun.sleep(1000);
  cut.type("y\n");
  const blocked = "SELECT count(*) FROM pg_locks WHERE NOT granted";
  await until("the change", async () => (await inDatabase(cluster, blocked)) !== "0", 20);
  await must(["pkill", "-KILL", "-P", String(cut.child.pid)]);
  const unknown = await cut.ended();
  check(unknown.code === 4 && /Outcome unknown/.test(unknown.screen), unknown.screen);
  await locked;
  await noJob(cluster, "a cut connection");
  equal((await run(doing, "app", "disable", "wiki", "--yes")).code, 0, "disabling after that");
  const closed = await status(doing, "--database");
  check(/wiki is closed, because the operator disabled it/.test(closed.text), closed.text);
  const opened = await run(doing, "app", "enable", "wiki", "--yes");
  check(opened.code === 0 && /come back/.test(opened.err), opened.out + opened.err);
  step("a connection that breaks during a change is an unknown outcome, and it can be repeated");
}

async function removal(doing: Doing) {
  const { cluster, tools, folder, change } = doing;
  const start = () => inTerminal(tools, ["app", "remove", "wiki", ...PLACE], change);
  const early = await start().ended();
  check(early.code === 1 && /state: removed/.test(early.screen), early.screen);
  await writeWiki(doing, { state: "removed" });
  await helm(cluster, tools, folder, "upgrade");
  const waiting = await status(doing, "--database");
  check(/its removal is not finished/.test(waiting.text), waiting.text);

  // The issuer goes away between the plan and the answer.
  const cut = start();
  await cut.see(/Type wiki/);
  await deploymentsAt(doing, 0, "hydra");
  cut.type("wiki\n");
  const half = await cut.ended();
  check(half.code === 4 && /closed in the database/.test(half.screen), half.screen);
  equal(
    await inDatabase(cluster, `SELECT count(*) FROM (${FOR_WIKI} AND removed_at IS NOT NULL) x`),
    "1",
    "closed first",
  );
  const blind = await start().ended();
  equal(blind.code, 3, `while the issuer is away:\n${blind.screen}`);
  await deploymentsAt(doing, 1, "hydra");

  const again = start();
  await again.see(/Type wiki/);
  again.type("wiki\n");
  const done = await again.ended();
  check(done.code === 0 && /Done\. wiki is gone/.test(done.screen), done.screen);
  const patch = '{"data":{"wiki":null}}';
  check(done.screen.includes(`patch secret gatelodge-clients -p '${patch}'`), done.screen);
  // Before the next upgrade, which has to work without it.
  await kubectl(cluster, ["patch", "secret", "-n", "sso", "gatelodge-clients", "-p", patch]);
  const list = ["hydra", "list", "oauth2-clients", "--endpoint", "http://127.0.0.1:4445"];
  const { items } = JSON.parse(
    await kubectl(cluster, [
      ...["exec", "-n", "sso", "deployment/gatelodge-hydra", "-c", "hydra", "--"],
      ...[...list, "--format", "json"],
    ]),
  ) as { items: { client_id: string }[] };
  equal(
    items.map((one) => one.client_id),
    ["admin"],
    "clients at the issuer",
  );
  const nothing = await start().ended();
  check(nothing.code === 0 && /Nothing to do/.test(nothing.screen), nothing.screen);
  await helm(cluster, tools, folder, "upgrade");
  check(/fine Applications/.test((await status(doing, "--database")).text), "status after it");
  await noJob(cluster, "a removal");
  step("a removal that was cut off can be repeated until both have forgotten the application");
}

async function signOuts(doing: Doing) {
  const { cluster } = doing;
  await inDatabase(
    cluster,
    `INSERT INTO iam.outbox (event_type, payload, created_at, due_at, attempts, failed_at)
     VALUES ('session.ended', '{"sessionId":"${crypto.randomUUID()}"}', now(), now(), 10, now())`,
  );
  check(/1 never reached/.test((await status(doing, "--database")).text), "a sign-out given up");
  const queued = await run(doing, "retry-revocations", "--yes", "--json");
  equal([queued.code, JSON.parse(queued.out).queued], [0, 1], queued.err);
  await until("the worker", async () =>
    /none was given up, 0 are waiting/.test((await status(doing, "--database")).text),
  );
  step("a sign-out that was given up is sent again");
}

/** Against the real lines that nginx, the login service and the worker write about certificates. */
async function renewed(doing: Doing) {
  const { cluster, tools, folder, read } = doing;
  const restartWithin = async (withinMinutes: number) => {
    const file = join(folder, "installation.yaml");
    const settings = Bun.YAML.parse(await Bun.file(file).text()) as object;
    const certificates = { renewal: { withinMinutes } };
    await Bun.write(file, JSON.stringify({ ...settings, certificates }));
    await helm(cluster, tools, folder, "upgrade");
  };
  const about = async (secret: string) => {
    const { findings } = await status(doing);
    return findings.filter(
      ({ check, message }) => check === "Certificates" && message.includes(secret),
    );
  };
  const isUsed = async (secret: string) =>
    (await about(secret)).every(({ result, unproven }) => result === "fine" && !unproven);
  const all = (await status(doing)).findings.filter(
    ({ check, message }) => check === "Certificates" && !message.includes("(application"),
  );
  equal(
    all.filter(({ result, unproven }) => result !== "fine" || unproven),
    [],
    "certificates whose use the logs prove",
  );
  check(all.length >= 8, `only ${all.length} certificates`);

  // So long that the worker does not end by chance while this looks.
  await restartWithin(1440);
  await renew(cluster, "worker");
  const waiting = await about("gatelodge-worker-tls");
  const [worker] = waiting.filter(({ result }) => result === "wrong");
  check(
    worker?.blocks === false &&
      /worker does not use the one in/.test(worker.message) &&
      /^Wait: it starts again by itself.*1440 minutes/.test(worker.fix?.next ?? ""),
    JSON.stringify(waiting),
  );
  const why = await ctl(tools, ["diagnose", ...PLACE], { env: read });
  check(why.code === 0 && /worker does not use the one in/.test(why.out), why.out + why.err);

  await restartWithin(0);
  await until("the upgraded worker", () => isUsed("gatelodge-worker-tls"));
  for (const name of ["edge", "iam-server", "worker", "iam"]) {
    await renew(cluster, name);
    // Without anybody who restarts it. The date in the Secret has to be the one in the log.
    await until(`the new certificate of ${name}`, () => isUsed(`gatelodge-${name}-tls`), 240);
  }
  let last = "";
  await until("everything to be well again", async () => {
    const now = await status(doing);
    last = now.text;
    return now.code === 0;
  }).catch((error) => {
    throw new Error(`${error}\n${last}`);
  });
  step("status follows renewed certificates into nginx, the login service and the worker");
}

export async function operate(
  cluster: Cluster,
  tools: Tools,
  folder: string,
  which: "everyday" | "renewals",
) {
  const [change, read] = await Promise.all([
    accessOf(cluster, "operate"),
    accessOf(cluster, "status"),
  ]);
  const doing = { cluster, tools, folder, change, read };
  // One run takes long, so it shows everything that is wrong.
  const failed: unknown[] = [];
  const everyday = [
    lookOnly,
    async () => {
      await owners(doing);
      await cutOwners(doing);
    },
    async () => {
      await applications(doing);
      await versions(doing);
      await anotherPlan(doing);
      await removal(doing);
    },
    signOuts,
  ];
  for (const part of which === "everyday" ? everyday : [renewed])
    await part(doing).catch((error: unknown) => failed.push(error));
  if (failed.length > 0) throw new AggregateError(failed, failed.map(String).join("\n\n"));
}
