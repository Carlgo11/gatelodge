// Short-lived pods for "ssoctl preflight". They get the restrictions of the chart's own pods, no
// access to the cluster, and each only the Secret it needs.
import { z } from "zod";
import type { Release, Resource } from "./chart.ts";
import {
  create,
  execute,
  kubectl,
  look,
  podOf,
  reason,
  removeJob,
  type Target,
} from "./cluster.ts";
import { type ContainerStatus, type Job, job as jobSchema, type Pod } from "./objects.ts";
import type { Guard } from "./programs.ts";
import { EXIT, Stop, tell } from "./terminal.ts";

const DEADLINE_SECONDS = 300;
const START_SECONDS = 120;

interface PodSpec {
  containers: Record<string, unknown>[];
  volumes?: { name: string; secret?: { secretName?: string; items?: { key: string }[] } }[];
  [field: string]: unknown;
}
/** The chart's own operator, whose pod template everything here starts from. */
export function operatorTemplate(release: Release, resources: Resource[]) {
  const cron = resources.find(
    (r) => r.kind === "CronJob" && r.metadata.name === `${release.name}-operator`,
  )?.spec as
    | { jobTemplate: { spec: { template: { metadata: { labels: object }; spec: PodSpec } } } }
    | undefined;
  const template = cron?.jobTemplate.spec.template;
  const container = template?.spec.containers[0];
  if (!template || !container) throw new Error("the chart has no operator");
  return { labels: template.metadata.labels, spec: template.spec, container };
}
type Template = ReturnType<typeof operatorTemplate>;

interface Wanted {
  containers: { name: string; [field: string]: unknown }[];
  volumes?: object[];
  labels?: object;
}
export interface Probe {
  job: Job;
  pod: Pod;
  exec: (container: string, args: string[]) => Promise<unknown>;
}

export class Probes {
  readonly #run = crypto.randomUUID().slice(0, 8);
  readonly #started = new Map<string, Job | null>();

  constructor(
    readonly target: Target,
    readonly template: Template,
    readonly guard: Guard,
  ) {}

  goOn() {
    if (this.guard.interrupted)
      throw new Stop(EXIT.interrupted, ["Interrupted. The test pods are removed"]);
  }
  nameOf = (kind: string) => `sso-preflight-${kind}-${this.#run}`;

  async start(kind: string, wanted: Wanted): Promise<Job> {
    this.goOn();
    const { spec, container } = this.template;
    const { containers: _, initContainers: __, volumes: ___, ...pod } = spec;
    const { image, imagePullPolicy, securityContext, resources } = container;
    const name = this.nameOf(kind);
    this.#started.set(name, null);
    const made = await create(
      this.target,
      {
        apiVersion: "batch/v1",
        kind: "Job",
        metadata: { name, namespace: this.target.namespace },
        spec: {
          backoffLimit: 0,
          // Also ends them if this program could not.
          activeDeadlineSeconds: DEADLINE_SECONDS,
          ttlSecondsAfterFinished: 30,
          template: {
            metadata: {
              labels: { "app.kubernetes.io/name": "gatelodge-preflight", ...wanted.labels },
            },
            spec: {
              ...pod,
              volumes: wanted.volumes ?? [],
              containers: wanted.containers.map((own) => ({
                image,
                imagePullPolicy,
                securityContext,
                resources,
                ...own,
              })),
            },
          },
        },
      },
      jobSchema,
    );
    if ("refused" in made) throw new Stop(EXIT.cannotTell, [reason(made.refused)]);
    this.#started.set(name, made);
    return made;
  }

  /** Waits until every container runs, or one of them cannot. */
  async ready(job: Job): Promise<Probe> {
    const states = await this.settled(job, (all) => all.every(({ ready }) => ready));
    const stuck = states.statuses.find(({ ready }) => !ready);
    if (stuck || states.statuses.length === 0) {
      const { reason: why = "it is not scheduled", message = "" } = stuck?.state?.waiting ?? {};
      throw new Stop(EXIT.cannotTell, [`a test pod did not start: ${why} ${message}`.trim()]);
    }
    const { pod } = states;
    if (!pod) throw new Error("no pod");
    const exec = async (container: string, args: string[]): Promise<unknown> => {
      this.goOn();
      const command = ["bun", "apps/ssoctl/src/in-pod.ts", ...args];
      const ran = await execute(this.target, pod, container, command);
      this.goOn();
      if (/Module not found/.test(ran.stderr))
        throw new Stop(EXIT.cannotTell, [
          "the image is too old for this. Use the one of this version",
        ]);
      if (ran.code !== 0) throw new Stop(EXIT.cannotTell, [reason(ran)]);
      try {
        return JSON.parse(ran.stdout);
      } catch {
        throw new Stop(EXIT.cannotTell, ["a test pod gave an answer that can't be read"]);
      }
    };
    return { job, pod, exec };
  }
  /** The containers once all of them satisfy the condition, cannot start, or time is up. */
  async settled(job: Job, enough: (statuses: ContainerStatus[]) => boolean) {
    const end = performance.now() + START_SECONDS * 1000;
    for (;;) {
      this.goOn();
      const pod = await podOf(this.target, job);
      const statuses = pod?.status?.containerStatuses ?? [];
      const hopeless = statuses.some(({ state }) => cannotPull(state?.waiting?.reason));
      if ((statuses.length > 0 && enough(statuses)) || hopeless || performance.now() > end)
        return { pod, statuses };
      await Bun.sleep(500);
    }
  }

  /** Belongs to the job, so that the cluster removes it even if this program cannot. */
  async policy(job: Job, kind: string, spec: object): Promise<string> {
    this.goOn();
    const name = this.nameOf(kind);
    const made = await create(
      this.target,
      {
        apiVersion: "networking.k8s.io/v1",
        kind: "NetworkPolicy",
        metadata: {
          name,
          namespace: this.target.namespace,
          ownerReferences: [
            { apiVersion: "batch/v1", kind: "Job", name: job.metadata.name, uid: job.metadata.uid },
          ],
        },
        spec: { podSelector: { matchLabels: { "job-name": job.metadata.name } }, ...spec },
      },
      z.object({}),
    );
    if ("refused" in made) throw new Stop(EXIT.cannotTell, [reason(made.refused)]);
    return name;
  }
  async removePolicy(name: string): Promise<void> {
    const gone = await kubectl(this.target, [
      "delete",
      "networkpolicy",
      name,
      "--ignore-not-found",
    ]);
    if (gone.code !== 0) throw new Stop(EXIT.cannotTell, [reason(gone)]);
  }

  /** Whatever happened before, also after Ctrl-C. */
  async remove(): Promise<void> {
    const left = await Promise.all(
      [...this.#started].map(async ([name, known]) => {
        // The answer to its creation can have been lost. Nobody else uses this name.
        const looked = known ? { found: known } : await look(this.target, "job", name, jobSchema);
        if (!("found" in looked)) return "denied" in looked ? [name] : [];
        return (await removeJob(this.target, looked.found)).code === 0 ? [] : [name];
      }),
    );
    for (const name of left.flat())
      tell(`The test job ${name} may still be there. It ends by itself within five minutes`);
  }
}
export const cannotPull = (why: string | undefined) =>
  /^(ErrImage|ImagePull|InvalidImage|CreateContainer|RunContainer)/.test(why ?? "");
