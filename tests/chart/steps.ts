// What every part of the rehearsal uses.
import { join } from "node:path";
import { ROOT } from "../integration/stack.ts";
import { type Cluster, helmIn, kubectl, must, tryKubectl } from "./cluster.ts";
import { CHART, VALUES } from "./helm.ts";

const began = performance.now();
export const step = (what: string) =>
  console.log(`${((performance.now() - began) / 1000).toFixed(0).padStart(4)} s  ${what}`);
export const check = (condition: boolean, message: string) => {
  if (!condition) throw new Error(message);
};
export const equal = (actual: unknown, expected: unknown, what: string) =>
  check(
    Bun.deepEquals(actual, expected),
    `${what}: ${JSON.stringify(actual)} instead of ${JSON.stringify(expected)}`,
  );
export const read = (path: string) => Bun.file(join(ROOT, path)).text();
export const lines = (screen: string) => screen.trim().split(/\r?\n/);

/** Helm as the guide calls it, whatever comes of it. */
export const tryDeploy = (cluster: Cluster, action: "install" | "upgrade", ...args: string[]) =>
  helmIn(
    cluster,
    ...[action, "gatelodge", CHART, "-n", "sso", "-f", VALUES, "--timeout", "4m"],
    ...["--set", `image.repository=${cluster.name}/gatelodge`, ...args],
  );
export async function deploy(
  cluster: Cluster,
  action: "install" | "upgrade",
  ...args: string[]
): Promise<string> {
  const { code, stdout, stderr } = await tryDeploy(cluster, action, "--wait", ...args);
  // The log of a hook is in the second.
  if (code === 0) return stdout + stderr;
  const pods = await tryKubectl(cluster, ["get", "pods,jobs", "-A"]);
  const events = await tryKubectl(cluster, [
    "get",
    "events",
    "-n",
    "sso",
    "--field-selector=type!=Normal",
  ]);
  throw new Error([stdout, stderr, pods.stdout, events.stdout, await logs(cluster)].join("\n"));
}
export const logs = (cluster: Cluster) =>
  kubectl(cluster, [
    ...["logs", "-n", "sso", "-l", "app.kubernetes.io/instance=gatelodge"],
    ...["--all-containers", "--prefix", "--tail=-1", "--ignore-errors", "--max-log-requests=30"],
  ]);

/** The commands of one section of a guide, such as "operations/certificates.md", block by block. */
export async function commandsOf(guide: string, heading: string) {
  const section = (await read(`docs/${guide}`)).split(`${heading}\n`)[1]?.split(/^##/m)[0] ?? "";
  const blocks = [...section.matchAll(/```sh\n(.*?)```/gs)].map((block) => block[1] ?? "");
  if (blocks.length === 0) throw new Error(`${guide} has no commands for ${heading}`);
  return blocks.map((block) => block.replaceAll("-n gatelodge", "-n sso"));
}
export const inCluster = (cluster: Cluster, block: string) =>
  must(["docker", "exec", cluster.name, "sh", "-ec", block]);
export async function follow(cluster: Cluster, guide: string, heading: string) {
  for (const block of await commandsOf(guide, heading)) await inCluster(cluster, block);
}
/** The settings in the guide's own upgrade command. */
export function settingsIn(block: string): string[] {
  check(block.trim().startsWith("helm upgrade gatelodge ") && block.includes("--wait"), block);
  return [...block.matchAll(/--set \S+/g)].flatMap(([option]) => option.split(" "));
}
