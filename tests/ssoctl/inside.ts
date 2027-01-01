// What the tests of ssoctl need to see and change inside a disposable cluster.
import { join } from "node:path";
import { type Cluster, kubectl, must } from "../chart/cluster.ts";
import { equal } from "../chart/steps.ts";
import { CHART, ctl, type Tools } from "./tools.ts";

export const PLACE = ["-n", "sso"];

/** Its own private network has no way out, but this computer is on it. */
async function serverOf(cluster: Cluster): Promise<string> {
  const path = `{{(index .NetworkSettings.Networks "${cluster.name}").IPAddress}}`;
  return `https://${(await must(["docker", "inspect", "-f", path, cluster.name])).trim()}:6443`;
}
export type Access = Record<"KUBECONFIG", string>;
export async function accessOf(cluster: Cluster, account?: string): Promise<Access> {
  const file = join(cluster.work, `access-${account ?? "admin"}`);
  const config = Bun.YAML.parse(await Bun.file(join(cluster.work, "kubeconfig")).text()) as {
    clusters: { cluster: { server: string } }[];
    users: { user: object }[];
  };
  for (const one of config.clusters) one.cluster.server = await serverOf(cluster);
  if (account) {
    const token = await kubectl(cluster, ["create", "token", account, "-n", "sso"]);
    for (const one of config.users) one.user = { token: token.trim() };
  }
  await Bun.write(file, JSON.stringify(config));
  return { KUBECONFIG: file };
}

export const psql = (cluster: Cluster, input: string, database = "postgres") => {
  const command = ["psql", "-h", "127.0.0.1", "-U", "postgres", "-d", database, "-qAt", "-f", "-"];
  const pod = ["exec", "-i", "-n", "database", "deployment/postgres", "--"];
  return kubectl(cluster, [...pod, ...command], input);
};

export const jobs = async (cluster: Cluster) =>
  (await kubectl(cluster, ["get", "jobs", "-n", "sso", "-o", "name"])).trim();
export const people = async (cluster: Cluster) =>
  (await psql(cluster, "SELECT count(*) FROM iam.principals;", "iam")).trim();
export const noJob = async (cluster: Cluster, what: string) =>
  equal(await jobs(cluster), "", `operator jobs after ${what}`);

/** Installs or upgrades as the guide says, with exactly the files that the program names. */
export async function helm(
  cluster: Cluster,
  tools: Tools,
  folder: string,
  action: "install" | "upgrade",
  ...more: string[]
) {
  const validated = await ctl(tools, ["config", "validate", folder, "--chart", CHART, "--json"]);
  const { files } = JSON.parse(validated.out) as { files?: string[] };
  if (!files) throw new Error(validated.out);
  await must([
    ...["env", "-i", `HOME=${tools.folder}`, `KUBECONFIG=${(await accessOf(cluster)).KUBECONFIG}`],
    ...[join(tools.bin, "helm"), action, "gatelodge", CHART, "-n", "sso", "--wait"],
    ...["--timeout", "4m", ...files.flatMap((file) => ["-f", file]), ...more],
  ]);
}
