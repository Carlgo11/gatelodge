// PV9 and PV10: the guide's own commands for policies, in the cluster.

import { cp, mkdir, symlink } from "node:fs/promises";
import { join } from "node:path";
import { POLICY_VERDICTS } from "../../apps/iam/src/operator-answers.ts";
import { readCatalog } from "../../apps/iam/src/policy-catalog.ts";
import { readPolicies } from "../../apps/iam/src/policy-package.ts";
import { ROOT, run } from "../integration/stack.ts";
import { type Cluster, kubectl, must, until } from "./cluster.ts";
import { brokenLogo } from "./settings.ts";
import {
  check,
  commandsOf,
  deploy,
  equal,
  inCluster,
  lines,
  settingsIn,
  step,
  tryDeploy,
} from "./steps.ts";

/** What the policy service says about opening an application, with and without a grant for it. */
type Answers = Record<`${"admin" | "demo"} ${"granted" | "refused"}`, "allow" | "deny">;
export const NORMAL: Answers = {
  "admin granted": "allow",
  "admin refused": "deny",
  "demo granted": "allow",
  "demo refused": "deny",
};
const NOBODY: Answers = { ...NORMAL, "admin granted": "deny", "demo granted": "deny" };
const ONLY_OWNERS: Answers = { ...NORMAL, "demo granted": "deny" };

/** Asks from the login service, with its certificate, for the revision it expects. */
export async function decisions(cluster: Cluster) {
  const script = `import { loadConfig, workloadTls } from "/app/apps/iam/src/config.ts";
    const config = await loadConfig(process.env.SSO_CONFIG);
    const { origin } = config.policyService;
    const tls = await workloadTls(config, config.policyService);
    const policyVersion = config.policyVersion;
    const answers = {};
    for (const application of ["admin", "demo"])
      for (const [name, actionsHere] of [["granted", ["open"]], ["refused", []]]) {
        const attr = { actionsHere, boundProof: false, signals: {} };
        const response = await fetch(origin + "/api/check/resources", {
          method: "POST", tls, signal: AbortSignal.timeout(5000),
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ requestId: "r", includeMeta: true,
            principal: { id: "person", roles: ["authenticated"], attr },
            resources: [{ actions: ["open"], resource: { id: "resource", kind: "application",
              policyVersion, attr: { application, key: "self" } } }] }) });
        const [{ actions, meta }] = (await response.json()).results;
        if (meta.actions.open.matchedPolicy !== "resource.application.v" + policyVersion)
          throw new Error("another policy answered: " + meta.actions.open.matchedPolicy);
        answers[application + " " + name] = actions.open === "EFFECT_ALLOW" ? "allow" : "deny";
      }
    console.log(JSON.stringify({ revision: policyVersion, answers }));`;
  const iam = ["exec", "-n", "sso", "deployment/gatelodge-iam", "-c", "iam", "--", "bun", "-e"];
  return JSON.parse(await kubectl(cluster, [...iam, script])) as {
    revision: string;
    answers: Answers;
  };
}

const guide = async () => {
  const of = (heading: string) => commandsOf("administration/policies.md", heading);
  const [copy, pack, test, write, ...rest] = await of("## Without `ssoctl`");
  const [upgrade, compare, ask, ...more] = await of("## Deploy them");
  const [causes, recover, ...others] = await of("## When policies lock everyone out");
  const [why] = await commandsOf("deployment/upgrade.md", "## What the check refuses");
  more.push(...rest);
  if (!copy || !pack || !test || !write || !upgrade || !why || !compare || !ask || more.length > 0)
    throw new Error("the steps for policies in the guide changed");
  if (!causes || !recover || others.length > 0)
    throw new Error("the recovery in the guide changed");
  return { copy, pack, test, write, upgrade, why, compare, ask, causes, recover };
};

/** A values file for Helm, made on this machine with the guide's commands. */
interface Package {
  revision: string;
  values: string[];
}
type Change = (application: string) => string;
async function pack(cluster: Cluster, image: string, name: string, change: Change, tests?: Change) {
  const { copy, pack, test, write } = await guide();
  const folder = join(cluster.work, name);
  await mkdir(folder);
  await cp(join(ROOT, "policies"), join(folder, "policies"), { recursive: true });
  await symlink(join(ROOT, "deploy"), join(folder, "deploy"));
  const edit = async (file: string, by: Change) => {
    const path = join(folder, "my-policies", file);
    await Bun.write(path, by(await Bun.file(path).text()));
  };
  const inside = `kubectl() { docker exec ${cluster.name} kubectl "$@"; }`;
  const here = (script: string) =>
    must(["bash", "-euo", "pipefail", "-c", `cd ${folder}\n${inside}\n${script}`]);
  await here(copy);
  await edit("application.yaml", change);
  if (tests) await edit("application_test.yaml", tests);
  const mine = [pack, tests ? test : "", write]
    .join("\n")
    .replace(/registry\.example\.com\/gatelodge@\S+/, image)
    .replaceAll("office_1", name);
  check(mine.includes(image), "the guide names the image in another way");
  await here(mine);
  const catalog = await readCatalog(join(folder, "applications.json"));
  const { revision } = await readPolicies(join(folder, "my-policies"), catalog);
  check(revision.startsWith(`${name}_`), revision);
  return { revision, values: ["-f", `/work/${name}/policies.yaml`] };
}

export interface Own {
  mine: Package;
  uncompilable: Package;
  lockout: Package;
  /** The good files under a version that is not theirs. */
  misnamed: Package;
  /** The good version for files that were changed after packing. */
  edited: Package;
}
export async function prepareOwn(cluster: Cluster, image: string): Promise<Own> {
  // It names an application, which works only with the catalog of the installation.
  const naming: Change = (text) => {
    const of = "request.resource.attr.application";
    const both = `(${of} == "admin" || ${of} == "demo")`;
    return `# Of the office.\n${text.replace("actionsHere'", `actionsHere && ${both}'`)}\n\n`;
  };
  const tests: Change = (text) =>
    text.replace(
      "kind: application,",
      "kind: application, attr: { application: demo, key: self },",
    );
  // The service cannot know this. Only the compiler finds it.
  const missing: Change = (text) =>
    text.replace("  rules:", "  variables:\n    import: [office]\n  rules:");
  // Valid, but nothing ever confirms an operation while somebody signs in.
  const impossible: Change = (text) =>
    text.replace("actionsHere'", "actionsHere && request.principal.attr.boundProof == true'");
  const [mine, uncompilable, lockout] = await Promise.all([
    pack(cluster, image, "office_1", naming, tests),
    pack(cluster, image, "office_2", missing),
    // Its author would have changed the tests as well.
    pack(cluster, image, "office_3", impossible),
  ]);
  const values = await Bun.file(join(cluster.work, "office_1/policies.yaml")).text();
  const variant = async (name: string, text: string, revision: string) => {
    check(text !== values, `${name} is no variant`);
    await Bun.write(join(cluster.work, `${name}.yaml`), text);
    return { revision, values: ["-f", `/work/${name}.yaml`] };
  };
  const other = `office_1_${"0".repeat(64)}`;
  return {
    ...{ mine, uncompilable, lockout },
    misnamed: await variant(
      "misnamed",
      values.replace(`\n  version: ${mine.revision}`, `\n  version: ${other}`),
      other,
    ),
    edited: await variant("edited", values.replace("Of the office", "Edited"), mine.revision),
  };
}

const podsOf = async (cluster: Cluster, component: string) => {
  const path = `{range .items[*]}{.metadata.name}{"\\n"}{end}`;
  const label = `app.kubernetes.io/component in (${component})`;
  const get = ["get", "pods", "-n", "sso", "-l", label, "-o", `jsonpath=${path}`];
  return lines(await kubectl(cluster, get))
    .filter(Boolean)
    .sort();
};
/** Helm waits for the new pods, but not until the old ones are gone. */
const settled = (cluster: Cluster) =>
  until("the replaced pods to end", async () => {
    return (await podsOf(cluster, "edge,iam,worker,hydra,cerbos")).length === 5;
  });

const WARNING = "WARNING: These policies may lock everyone out";
const LOCKED = "An owner can't open the portal";
/** The guide's own questions, in the login service. */
const ask = async (cluster: Cluster) =>
  run(["docker", "exec", cluster.name, "sh", "-ec", (await guide()).ask]);
async function goodAnswers(
  cluster: Cluster,
  revision: string,
  output: string,
  verdict: string = POLICY_VERDICTS.good,
) {
  const good = `Policies ${revision} ${verdict}`;
  check(output.includes(good) && !output.includes(WARNING), `before the upgrade:\n${output}`);
  const { code, stdout, stderr } = await ask(cluster);
  check(code === 0 && stdout.includes(good), stdout + stderr);
}
/** The guide's own upgrade, and its own way to see that both services have the same policies. */
async function upgradeWith(cluster: Cluster, revision: string, block: string, args: string[]) {
  const output = await deploy(cluster, "upgrade", ...args, ...settingsIn(block));
  await settled(cluster);
  const [started = "", expected = ""] = (await inCluster(cluster, (await guide()).compare))
    .trim()
    .split(/\n(?=\{)/);
  // A warning beside it can come before or after, because the log mixes two streams.
  check(lines(started).includes(`Checked and copied ${revision}`), started);
  equal(JSON.parse(expected).expectedPolicy, revision, "the version the login service expects");
  return output;
}
export async function upgradeToOwn(cluster: Cluster, { mine }: Own, args: string[]) {
  const { upgrade } = await guide();
  const output = await upgradeWith(cluster, mine.revision, upgrade, [...args, ...mine.values]);
  await goodAnswers(cluster, mine.revision, output);
  equal(await decisions(cluster), { revision: mine.revision, answers: NORMAL }, "own policies");
}

/** Every pod and setting that is there. Whatever is replaced gets another ID or version. */
export const state = async (cluster: Cluster) => {
  const label = "app.kubernetes.io/component in (edge,iam,worker,hydra,cerbos,config,policies)";
  const each = "{range .items[*]}{.kind} {.metadata.name} {.metadata.uid}";
  const path = `${each} {.data} {.status.containerStatuses[*].restartCount}{"\\n"}{end}`;
  const found = await kubectl(cluster, [
    ...["get", "pods,configmaps", "-n", "sso", "-l", label, "-o", `jsonpath=${path}`],
  ]);
  return lines(found).sort();
};
export async function refuseWrong(cluster: Cluster, own: Own, args: string[]) {
  const { why } = await guide();
  const before = await state(cluster);
  equal(before.length, 7, "pods and settings");
  for (const [wrong, reason] of [
    [own.uncompilable, 'cannot find variables "office"'],
    [own.misnamed, `The files are ${own.mine.revision}, not the expected ${own.misnamed.revision}`],
  ] as const) {
    const { code, stderr } = await tryDeploy(
      cluster,
      "upgrade",
      ...args,
      "--wait",
      ...wrong.values,
    );
    check(code !== 0 && stderr.includes("policy-check"), `not refused by the check: ${stderr}`);
    const said = await inCluster(cluster, why);
    check(said.includes(reason), `the check does not say why: ${said}`);
    equal(await state(cluster), before, "what runs after a refused upgrade");
    equal(await decisions(cluster), { revision: own.mine.revision, answers: NORMAL }, reason);
  }
}

/** With the job skipped, for example by "helm rollback". People can sign in, and get nothing. */
async function skipTheJob(
  cluster: Cluster,
  { edited }: Own,
  args: string[],
  seen: (moment: string) => Promise<void>,
) {
  const before = await podsOf(cluster, "cerbos");
  const skipped = await tryDeploy(cluster, "upgrade", ...args, "--no-hooks", ...edited.values);
  check(skipped.code === 0, skipped.stderr);
  const { causes } = await guide();
  await until("the reason why the policy service does not start", async () =>
    (await inCluster(cluster, causes)).includes(
      `the version ${edited.revision} does not belong to these files`,
    ),
  );
  // Asked of the pod, because a container that never ran has no log.
  const started = "{.items[*].status.containerStatuses[?(@.name=='cerbos')].state}";
  const newest = ["--sort-by=.metadata.creationTimestamp", "-o", `jsonpath=${started}`];
  const label = "app.kubernetes.io/component=cerbos";
  const states = await kubectl(cluster, ["get", "pods", "-n", "sso", "-l", label, ...newest]);
  check(states.trim().endsWith('{"waiting":{"reason":"PodInitializing"}}'), states);
  const now = await podsOf(cluster, "cerbos");
  check(now.length === 2 && before.every((pod) => now.includes(pod)), now.join("\n"));
  const iam = ["-n", "sso", "deployment/gatelodge-iam"];
  await kubectl(cluster, ["rollout", "status", ...iam, "--timeout=120s"]);
  const log = await kubectl(cluster, ["logs", ...iam, "-c", "iam"]);
  check(/"started":true,"policies":"none","problem":"\w+\.yaml: the version/.test(log), log);
  const asked = await ask(cluster);
  check(asked.code !== 0 && asked.stderr.includes("has no policies"), asked.stderr);
  await seen("no-policies");
}

/** Policies that no check can refuse, the way out, and the way back to what worked before. */
export async function lockOutAndRecover(
  cluster: Cluster,
  own: Own,
  args: string[],
  seen: (moment: string) => Promise<void>,
) {
  const { upgrade, recover } = await guide();
  const { mine, lockout } = own;
  const locked = await upgradeWith(cluster, lockout.revision, upgrade, [
    ...args,
    ...lockout.values,
  ]);
  check(locked.includes(LOCKED) && locked.includes(WARNING), `Helm shows no warning:\n${locked}`);
  const asked = await ask(cluster);
  check(asked.code !== 0 && asked.stderr.includes(LOCKED), asked.stdout + asked.stderr);
  equal((await decisions(cluster)).answers, NOBODY, "policies that refuse everyone");
  await seen("locked-out");
  step("valid policies lock everyone out, and Helm shows the warning");

  const { revision } = await readPolicies(join(ROOT, "recovery-policies"));
  // The files that caused it are still in the values, and nobody can use the logo either.
  const broken = [...args, ...lockout.values, ...(await brokenLogo(cluster))];
  const recovered = await upgradeWith(cluster, revision, recover, broken);
  await goodAnswers(cluster, revision, recovered, POLICY_VERDICTS.strict);
  equal((await decisions(cluster)).answers, ONLY_OWNERS, "the recovery policies");
  await seen("recovered");
  step("the recovery policies open the portal and nothing else");
  await refuseForgotten(cluster, revision, args);

  await skipTheJob(cluster, own, args, seen);
  step("without the job, edited files stop the policy service, and signing in opens nothing");

  await upgradeWith(cluster, mine.revision, upgrade, [...args, ...mine.values]);
  equal(await decisions(cluster), { revision: mine.revision, answers: NORMAL }, "earlier files");
}

async function refuseForgotten(cluster: Cluster, revision: string, args: string[]) {
  const { code, stderr } = await tryDeploy(cluster, "upgrade", ...args, "--wait");
  check(code !== 0 && stderr.includes(`${revision} is installed`), stderr);
}
/** Values that forget the policies of the installation must not quietly drop its conditions. */
export async function dropOwn(cluster: Cluster, { mine }: Own, args: string[]) {
  await refuseForgotten(cluster, mine.revision, args);
  equal(await decisions(cluster), { revision: mine.revision, answers: NORMAL }, "kept policies");
  await deploy(cluster, "upgrade", ...args, "--set", "policies.dropOwn=true");
  const { revision } = await readPolicies(join(ROOT, "policies"));
  equal(await decisions(cluster), { revision, answers: NORMAL }, "policies of this project");
}
