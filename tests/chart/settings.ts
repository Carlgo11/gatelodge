// U1-2 and U1-3: what the check of the settings refuses, in the cluster, before anything is replaced.
import { join } from "node:path";
import { type Cluster, kubectl } from "./cluster.ts";
import { type Own, state } from "./policies.ts";
import { check, commandsOf, equal, inCluster, tryDeploy } from "./steps.ts";

const settingsFile = async (cluster: Cluster, name: string, values: object) => {
  await Bun.write(join(cluster.work, name), JSON.stringify(values));
  return ["-f", `/work/${name}`];
};
const logo = (type: string, image: string) => ({
  branding: { logo: { type, data: Buffer.from(image).toString("base64") } },
});
/** As large as it may be, and nothing in it can be compressed much. */
export const largeLogo = (cluster: Cluster) => {
  const [start, end] = ["<svg xmlns='http://www.w3.org/2000/svg'><!--", "--></svg>"];
  const length = 96 * 1024 - start.length - end.length;
  const noise = crypto.getRandomValues(Buffer.alloc(length)).toString("base64").slice(0, length);
  return settingsFile(cluster, "logo.yaml", logo("svg", start + noise + end));
};
/** It says PNG and is none. */
export const brokenLogo = (cluster: Cluster) =>
  settingsFile(cluster, "broken-logo.yaml", logo("png", "<svg/>"));

const WIKI = ["-f", "/repo/tests/chart/upgrade.yaml"];
const CONFIG = ["-n", "sso", "configmap", "gatelodge-config"];
const formatOf = (cluster: Cluster) =>
  kubectl(cluster, ["get", ...CONFIG, "-o", "jsonpath={.data.applications-format}"]);

/** A forgotten secret keeps nobody else from signing in, and the next upgrade makes up for it. */
export async function forgetSecret(cluster: Cluster, args: string[]) {
  const { code, stderr } = await tryDeploy(cluster, "upgrade", ...args, "--wait");
  check(code !== 0 && stderr.includes("Left out: wiki: no client secret."), stderr);
  const iam = ["-n", "sso", "deployment/gatelodge-iam", "--timeout=120s"];
  await kubectl(cluster, ["rollout", "status", ...iam]);
  const hydra = ["exec", "-n", "sso", "deployment/gatelodge-hydra", "-c", "hydra", "--", "hydra"];
  const list = [
    "list",
    "oauth2-clients",
    "--endpoint",
    "http://127.0.0.1:4445",
    "--format",
    "json",
  ];
  const { items } = JSON.parse(await kubectl(cluster, [...hydra, ...list])) as {
    items: { client_id: string }[];
  };
  equal(items.map((client) => client.client_id).sort(), ["admin", "demo"], "clients at the issuer");
}

/** U2-4 and U2-5: what is missing, and what comes back, once an application is removed. */
export async function refuseReturn(cluster: Cluster, own: Own, args: string[]) {
  const before = await state(cluster);
  const back = await tryDeploy(cluster, "upgrade", ...args, ...own.mine.values, "--wait", ...WIKI);
  check(back.code !== 0 && back.stderr.includes("WRONG applications.wiki.state: "), back.stderr);
  // Policies that name no application, or they would be what the job stops at.
  const lost = ["--set-json", "applications=null", "--set-json", "applications={}"];
  const forgotten = [...args, ...own.lockout.values, "--wait", ...lost];
  const { code, stderr } = await tryDeploy(cluster, "upgrade", ...forgotten);
  check(code !== 0 && stderr.includes("WRONG applications.demo: "), stderr);
  check(stderr.includes("WRONG applications.wiki: "), stderr);
  equal(await state(cluster), before, "what runs after both");
}

export async function refuseSettings(cluster: Cluster, args: string[]) {
  const before = await state(cluster);
  const refuse = async (reason: string, ...more: string[]) => {
    const { code, stderr } = await tryDeploy(cluster, "upgrade", ...args, "--wait", ...more);
    check(code !== 0 && stderr.includes(reason), `not refused with "${reason}":\n${stderr}`);
    equal(await state(cluster), before, `what runs after "${reason}"`);
  };
  const launch = "applications.demo.launch";
  await refuse(`WRONG ${launch}: `, "--set", `${launch}=https://elsewhere.example.test/`);
  const moved = ["--set", "hosts.login=new.example.test"];
  await refuse("Every passkey belongs to id.example.test", ...moved);
  await refuse("WRONG hosts.login: ", ...moved, "--set", "policies.recovery=true");
  await refuse("WRONG branding.logo: ", ...(await brokenLogo(cluster)));

  const list = await settingsFile(cluster, "list.yaml", {
    applications: [
      {
        ...{ clientId: "demo", serviceIdentity: "demo", name: "Demo" },
        callbacks: ["https://demo.example.test/auth/callback"],
      },
    ],
  });
  await refuse("applications: this is now a map", ...list);
}
/** Settings that an earlier chart installed, and an old file that a new one follows. */
export async function refuseMixed(cluster: Cluster, own: Own, args: string[]) {
  equal(await formatOf(cluster), "map", "the format of the installed applications");
  const earlier = [{ op: "remove", path: "/data/applications-format" }];
  await kubectl(cluster, ["patch", ...CONFIG, "--type=json", "-p", JSON.stringify(earlier)]);
  const before = await state(cluster);
  // The last file has only wiki, and the list before it hides everything earlier.
  const mixed = ["-f", "/work/list.yaml", ...WIKI];
  const refuse = async ({ values }: Own["mine"]) => {
    const all = [...args, ...values, "--wait", ...mixed];
    const { code, stderr } = await tryDeploy(cluster, "upgrade", ...all);
    check(code !== 0, "an application was lost");
    equal(await state(cluster), before, "what runs after an upgrade that lost an application");
    return stderr;
  };
  // The second time, a job of the first one is still there.
  for (const _ of ["once", "again"]) {
    const said = await refuse(own.lockout);
    check(said.includes("WRONG applications.demo: "), said);
  }
  // These policies name the application, so they are what the job stops at.
  await refuse(own.mine);
  const [command = ""] = await commandsOf("deployment/upgrade.md", "## What the check refuses");
  const why = await inCluster(cluster, command);
  check(why.includes('"demo"'), `the log does not name the application: ${why}`);
}
export const requireMap = async (cluster: Cluster) =>
  equal(await formatOf(cluster), "map", "the format after the next upgrade");
