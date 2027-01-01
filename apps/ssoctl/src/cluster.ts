// The cluster, with the rights of whoever runs this. kubectl decides which cluster that is.

import { z } from "zod";
import { isOwnVersion, type Settings } from "../../iam/src/check-settings.ts";
import {
  configMap,
  type InstalledIam,
  installedIam,
  type Job,
  type Pod,
  pod as podSchema,
} from "./objects.ts";
import { type Ran, run } from "./programs.ts";
import { EXIT, Stop } from "./terminal.ts";

export interface Target {
  namespace: string;
  /** The name of the Helm release. */
  release: string;
  context?: string;
}
export const targetArguments = ({ namespace, context }: Target) => [
  ...(context === undefined ? [] : [`--context=${context}`]),
  `--namespace=${namespace}`,
];
export const kubectl = (
  target: Target,
  args: string[],
  input?: string,
  seconds?: number,
): Promise<Ran> => run("kubectl", [...targetArguments(target), ...args], input, seconds);

/** For a shell of the reader. */
export const pasted = (word: string) =>
  /^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replaceAll("'", `'\\''`)}'`;
/** The one way to print a command: with the cluster and namespace it is about, and ready to paste. */
export function commands(target: Target) {
  const { namespace, release, context } = target;
  const place = [...(context === undefined ? [] : [`--context=${context}`]), "-n", namespace];
  const line = (...words: string[]) => words.map(pasted).join(" ");
  return {
    kubectl: (...args: string[]) => line("kubectl", ...place, ...args),
    helm: (...args: string[]) =>
      line(
        "helm",
        ...(context === undefined ? [] : [`--kube-context=${context}`]),
        "-n",
        namespace,
        ...args,
      ),
    /** Its words are fixed ones and client IDs, which need no quotes. */
    ssoctl: (command: string) =>
      `ssoctl ${command} ${line(...place, ...(release === "gatelodge" ? [] : [`--release=${release}`]))}`,
    /** The same for the commands of this program that a text names in quotes. */
    within(text: string): string {
      return text.replace(/"ssoctl ([^"]+)"/g, (_, command) => `"${this.ssoctl(command)}"`);
    },
  };
}

/** What Kubernetes takes as the name of an object. */
const OBJECT = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/;
/**
 * Asks about something by its name. Names come from the cluster or from settings, and not all of them
 * are checked there, so nothing else puts one into a command. One like "--server=..." would be an option.
 */
function about(target: Target, names: string[], args: string[], seconds?: number): Promise<Ran> {
  const strange = names.find((name) => !OBJECT.test(name));
  if (strange === undefined) return kubectl(target, args, undefined, seconds);
  const stderr = `not asked, because this is not a name: ${strange.slice(0, 80)}`;
  return Promise.resolve({ code: -1, stdout: "", stderr });
}
export const get = (target: Target, kind: string, name: string, ...options: string[]) =>
  about(target, [name], ["get", kind, ...options, "--", name]);
export const logs = (target: Target, pod: string, container: string, ...options: string[]) =>
  about(target, [pod, container], ["logs", ...options, "-c", container, "--", pod]);
/** For one entry of a Secret and no other. Nothing if it has none, where "index" alone says "<no value>". */
export const entryOnly = (entry: string) =>
  `go-template={{with .data}}{{with index . "${entry}"}}{{.}}{{end}}{{end}}`;
/** Starts a command in a container. */
export const execute = (
  target: Target,
  pod: Pod,
  container: string,
  command: string[],
  seconds?: number,
) => {
  const { name } = pod.metadata;
  return about(target, [name, container], inContainer(name, container, command), seconds);
};
export const inContainer = (
  pod: string,
  container: string,
  command: string[],
  ...how: string[]
) => ["exec", ...how, pod, "-c", container, "--", ...command];

/** JSON of another program, or null. It can be cut off or be something else. */
export function parsed<T>(text: string, schema: z.ZodType<T>): T | null {
  try {
    return schema.safeParse(JSON.parse(text)).data ?? null;
  } catch {
    return null;
  }
}
const UNREADABLE = "kubectl gave an answer that can't be read";

/** Chooses the cluster once, because another terminal may switch to another one meanwhile. */
export async function pin(target: Target): Promise<Target> {
  if (target.context !== undefined) return target;
  const { code, stdout, cut } = await run("kubectl", ["config", "current-context"]);
  if (cut) throw new Stop(EXIT.cannotTell, ["kubectl does not say which cluster it uses"]);
  const context = stdout.trim();
  // Without any, as in a pod, kubectl has only one cluster to go to.
  return code === 0 && context !== "" ? { ...target, context } : target;
}
/** So that nobody changes the wrong cluster without a chance to see it. */
export const describe = ({ context = "-", namespace, release }: Target) =>
  `Cluster ${context}, namespace ${namespace}, release ${release}`;

export type Looked<T> = { found: T } | { missing: true } | { denied: string };
/**
 * The last line of what kubectl said. Before it come repeated attempts. It says whose words these are,
 * so that they never begin a line that looks like a finding. The caller's name can be an address.
 */
export const reason = ({ stderr, stdout }: Ran) =>
  `kubectl: ${
    (stderr || stdout)
      .trim()
      .split("\n")
      .at(-1)
      ?.trim()
      .replace(/\bUser "[^"]*" cannot/, "you cannot") || "failed without a reason"
  }`;

/** Only an answer of the cluster counts as missing. Everything else is not knowing. */
export async function look<T>(
  target: Target,
  kind: string,
  name: string,
  schema: z.ZodType<T>,
): Promise<Looked<T>> {
  const answer = await get(target, kind, name, "--ignore-not-found", "-o", "json");
  if (answer.code !== 0) return { denied: reason(answer) };
  if (answer.stdout.trim() === "") return { missing: true };
  const found = parsed(answer.stdout, schema);
  return found ? { found } : { denied: UNREADABLE };
}

/** Everything of one kind with these labels. */
export async function list<T>(
  target: Target,
  kind: string,
  labels: string,
  schema: z.ZodType<T>,
): Promise<{ found: T[] } | { denied: string }> {
  const select = labels === "" ? [] : ["-l", labels];
  const answer = await kubectl(target, ["get", kind, ...select, "-o", "json"]);
  if (answer.code !== 0) return { denied: reason(answer) };
  const found = parsed(answer.stdout, z.object({ items: z.array(schema) }))?.items;
  return found ? { found } : { denied: UNREADABLE };
}

export interface Installed {
  settings: Settings;
  iam: InstalledIam;
  applications: unknown[];
  /** The version of the chart, from its label. */
  chart: string;
}
export const chartVersion = (labels: Record<string, string> | undefined) =>
  labels?.["helm.sh/chart"]?.replace(/^gatelodge-/, "") ?? "unknown";

/** What the services were given. The names of these fields are those of the chart. */
export async function readInstalled(target: Target): Promise<Looked<Installed>> {
  const looked = await look(target, "configmap", `${target.release}-config`, configMap);
  if (!("found" in looked)) return looked;
  const { data, metadata } = looked.found;
  try {
    const iam = installedIam.parse(JSON.parse(data?.["iam.json"] ?? ""));
    const applications = JSON.parse(data?.["applications.json"] ?? "");
    const version = String(iam.policyVersion);
    return {
      found: {
        settings: {
          iam,
          applications,
          policies: { version, own: isOwnVersion(version) },
          map: data?.["applications-format"] === "map",
        },
        iam,
        applications,
        chart: chartVersion(metadata.labels),
      },
    };
  } catch {
    return { denied: `the installed settings in ${target.release}-config can't be read` };
  }
}

/** Creates what is described on its standard input, so nothing of it is in the list of processes. */
export async function create<T extends object>(
  target: Target,
  resource: object,
  schema: z.ZodType<T>,
): Promise<T | { refused: Ran }> {
  const made = await kubectl(target, ["create", "-f", "-", "-o", "json"], JSON.stringify(resource));
  const found = made.code === 0 ? parsed(made.stdout, schema) : null;
  return found ?? { refused: made.code === 0 ? { ...made, stderr: UNREADABLE } : made };
}

/** Only the job with this UID. One with the same name could be somebody else's by now. */
export async function removeJob(target: Target, job: Job): Promise<Ran> {
  const { name, uid } = job.metadata;
  const path = `/apis/batch/v1/namespaces/${target.namespace}/jobs/${name}`;
  const options = {
    apiVersion: "v1",
    kind: "DeleteOptions",
    // Otherwise the pod could stay.
    propagationPolicy: "Background",
    preconditions: { uid },
  };
  const answer = await kubectl(
    target,
    ["delete", "--raw", path, "-f", "-"],
    JSON.stringify(options),
  );
  // Already gone, or replaced by another: both mean that ours is not there any more. Only the cluster
  // knows that, and it uses these words. "not found" may also be about a program that kubectl needs.
  return /^Error from server \((NotFound|Conflict)\)/m.test(answer.stderr)
    ? { ...answer, code: 0 }
    : answer;
}

export async function podOf(target: Target, job: Job): Promise<Pod | null> {
  const label = `job-name=${job.metadata.name}`;
  const pods = await list(target, "pods", label, podSchema);
  if ("denied" in pods) throw new Stop(EXIT.cannotTell, [pods.denied]);
  return (
    pods.found.find((pod) =>
      pod.metadata.ownerReferences?.some((owner) => owner.uid === job.metadata.uid),
    ) ?? null
  );
}
/** A container of the installation that can run a command now, or why there is none. */
export async function runningPod(
  target: Target,
  component: string,
  container: string,
): Promise<Pod | { none: string }> {
  const label = `app.kubernetes.io/instance=${target.release},app.kubernetes.io/component=${component}`;
  const pods = await list(target, "pods", label, podSchema);
  if ("denied" in pods) return { none: pods.denied };
  return (
    pods.found.find(
      ({ metadata, status }) =>
        !metadata.deletionTimestamp &&
        status?.containerStatuses?.some(({ name, state }) => name === container && state?.running),
    ) ?? { none: `${component} is not running` }
  );
}
export const NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
export function requireName(value: string, what: string): string {
  if (!NAME.test(value)) throw new Stop(EXIT.usage, [`${what} is not a valid name`]);
  return value;
}
