// Looks at a running installation, without a pod of its own and without changing anything. Whatever
// it may not look at is kept as not known.
import type { z } from "zod";
import { type CertificateEvent, certificateEvent } from "../../iam/src/operator-answers.ts";
import {
  entryOnly,
  get,
  type Installed,
  type Looked,
  list,
  logs,
  look,
  readInstalled,
  reason,
  type Target,
} from "./cluster.ts";
import {
  type Deployment,
  deployment,
  event,
  type Issued,
  issued,
  type JobSeen,
  jobSeen,
  type Pod,
  pod,
  service as serviceSchema,
} from "./objects.ts";

export const COMPONENTS = ["hydra", "iam", "worker", "cerbos", "edge"] as const;
export type Component = (typeof COMPONENTS)[number];
type Listed<T> = { found: T[] } | { denied: string };

export interface Use {
  component: Component;
  container: string;
  file: CertificateEvent["file"];
}
export interface CertificateSeen {
  secret: string;
  entry: "tls.crt" | "ca.crt";
  uses: Use[];
  /** Instead of uses, for the one that an application has. */
  application?: string;
  pem: Looked<string>;
}
/** A line of a log that is JSON, and when the cluster received it. */
export interface Line {
  at: number;
  line: Record<string, unknown>;
}
export interface LogSeen {
  component: Component;
  container: string;
  lines: { found: Line[] } | { denied: string };
}
export interface Facts {
  now: number;
  target: Target;
  installed: Looked<Installed>;
  deployments: Listed<Deployment>;
  pods: Listed<Pod>;
  jobs: Listed<JobSeen>;
  certificates: CertificateSeen[];
  issued: Listed<Issued>;
  logs: LogSeen[];
}

export const componentOf = ({ labels }: { labels?: Record<string, string> | undefined }) =>
  labels?.["app.kubernetes.io/component"] ?? "";
export const labelsOf = ({ release }: Target) =>
  `app.kubernetes.io/name=gatelodge,app.kubernetes.io/instance=${release}`;

export async function lookAround(target: Target, now: number): Promise<Facts> {
  const labels = labelsOf(target);
  const [installed, deployments, pods, jobs] = await Promise.all([
    readInstalled(target),
    list(target, "deployments", labels, deployment),
    list(target, "pods", labels, pod),
    list(target, "jobs", labels, jobSeen),
  ]);
  const [certificates, issued, logs] = await Promise.all([
    readCertificates(target, installed, deployments),
    readIssued(target),
    readLogs(target, pods),
  ]);
  return { now, target, installed, deployments, pods, jobs, certificates, issued, logs };
}

async function readIssued(target: Target): Promise<Listed<Issued>> {
  const seen = await list(target, "certificates.cert-manager.io", "", issued);
  // Then nobody renews any of them.
  return "denied" in seen && /doesn't have a resource type/.test(seen.denied)
    ? { found: [] }
    : seen;
}

/** Which certificate each container uses, from the volumes it really has. */
export function certificateUses(release: string, deployments: Deployment[]): CertificateSeen[] {
  const found = new Map<string, CertificateSeen>();
  for (const { metadata, spec } of deployments) {
    const component = COMPONENTS.find((one) => one === componentOf(metadata));
    if (!component) continue;
    const { containers, volumes = [] } = spec.template.spec;
    for (const { name: container, volumeMounts = [] } of containers)
      for (const volume of volumes.filter(({ name }) =>
        volumeMounts.some((mount) => mount.name === name),
      ))
        for (const { name, items } of [
          ...(volume.secret ? [{ ...volume.secret, name: volume.secret.secretName }] : []),
          ...(volume.projected?.sources ?? []).flatMap(({ secret }) => secret ?? []),
        ])
          for (const entry of ["tls.crt", "ca.crt"] as const) {
            if (items && !items.some(({ key }) => key === entry)) continue;
            const own =
              container === "proxy"
                ? "service"
                : container === "edge" && name !== `${release}-edge-tls`
                  ? "public"
                  : "client";
            const authority = volume.name === "database-ca" ? "database-ca" : "service-ca";
            const key = `${name}/${entry}`;
            const seen = found.get(key) ?? {
              secret: name,
              entry,
              uses: [],
              pem: { missing: true },
            };
            seen.uses.push({ component, container, file: entry === "tls.crt" ? own : authority });
            found.set(key, seen);
          }
  }
  return [...found.values()];
}
async function readCertificates(
  target: Target,
  installed: Looked<Installed>,
  deployments: Listed<Deployment>,
): Promise<CertificateSeen[]> {
  const all = "found" in deployments ? certificateUses(target.release, deployments.found) : [];
  const { clients = [] } = "found" in installed ? installed.found.iam : {};
  for (const { clientId, serviceIdentity, state } of clients)
    if (state !== "removed")
      all.push({
        secret: `${target.release}-app-${serviceIdentity}-tls`,
        entry: "tls.crt",
        uses: [],
        application: clientId,
        pem: { missing: true },
      });
  return Promise.all(
    all.map(async (one) => ({ ...one, pem: await readEntry(target, one.secret, one.entry) })),
  );
}
/** Asks kubectl for this entry only, so that a private key never gets here. */
async function readEntry(target: Target, secret: string, entry: string): Promise<Looked<string>> {
  const answer = await get(target, "secret", secret, "--ignore-not-found", "-o", entryOnly(entry));
  if (answer.code !== 0) return { denied: reason(answer) };
  if (answer.stdout === "") return { missing: true };
  return { found: Buffer.from(answer.stdout, "base64").toString() };
}

const running = (pods: Listed<Pod>) =>
  "found" in pods ? pods.found.filter(({ metadata }) => !metadata.deletionTimestamp) : [];
async function readLogs(target: Target, pods: Listed<Pod>): Promise<LogSeen[]> {
  const wanted = running(pods).flatMap(({ metadata, status }) => {
    const component = COMPONENTS.find((one) => one === componentOf(metadata));
    // Hydra's and Cerbos' own say nothing that is meant for this program.
    const speaking = (status?.containerStatuses ?? []).filter(
      ({ name, state }) => ["edge", "iam", "worker", "proxy"].includes(name) && state?.running,
    );
    return component
      ? speaking.map(({ name }) => ({ pod: metadata.name, component, container: name }))
      : [];
  });
  return Promise.all(
    wanted.map(async ({ pod, component, container }) => {
      const answer = await logs(target, pod, container, "--timestamps");
      const lines =
        answer.code === 0 ? { found: linesOf(answer.stdout) } : { denied: reason(answer) };
      return { component, container, lines };
    }),
  );
}
export function linesOf(text: string): Line[] {
  return text.split("\n").flatMap((raw) => {
    const [, at = "", json = ""] = /^(\S+) (\{.*\})$/.exec(raw) ?? [];
    if (json === "") return [];
    try {
      return [{ at: Date.parse(at), line: JSON.parse(json) }];
    } catch {
      return [];
    }
  });
}
/** Lines of the login service and the worker also have the time in them. */
export const certificateEvents = (lines: Line[]): (CertificateEvent & { at: number })[] =>
  lines.flatMap(({ at, line: { at: _, ...line } }) => {
    const { data } = certificateEvent.safeParse(line);
    return data ? [{ ...data, at }] : [];
  });

/** More for a diagnosis: what the cluster says about pods that do not start, and why they ended. */
export interface Clues {
  events: Listed<z.infer<typeof event>>;
  service: Looked<z.infer<typeof serviceSchema>>;
  /** The end of the log of what does not run or is not ready, for known sentences only. */
  ends: {
    component: Component;
    container: string;
    /** It has ended with an error at least once. Otherwise it may still be at work. */
    failed: boolean;
    text: Looked<string>;
  }[];
}
export async function lookCloser({ target, pods }: Facts): Promise<Clues> {
  const troubled = running(pods).flatMap(({ metadata, status }) => {
    const component = COMPONENTS.find((one) => one === componentOf(metadata));
    const all = [...(status?.containerStatuses ?? []), ...(status?.initContainerStatuses ?? [])];
    return component
      ? all
          .filter(({ ready, state }) => !ready && !(state?.terminated?.exitCode === 0))
          .map(({ name, state, restartCount = 0 }) => ({
            pod: metadata.name,
            component,
            container: name,
            before: restartCount > 0,
            failed: restartCount > 0 || state?.terminated !== undefined,
          }))
      : [];
  });
  const [events, service, ends] = await Promise.all([
    list(target, "events", "", event),
    look(target, "service", `${target.release}-edge`, serviceSchema),
    Promise.all(
      troubled.map(async ({ pod, component, container, before, failed }) => {
        const end = (...more: string[]) => logs(target, pod, container, "--tail=200", ...more);
        const [last, earlier] = [await end(), before ? await end("--previous") : null];
        const text: Looked<string> =
          last.code === 0 || earlier?.code === 0
            ? { found: `${earlier?.stdout ?? ""}\n${last.stdout}` }
            : { denied: reason(last) };
        return { component, container, failed, text };
      }),
    ),
  ]);
  return { events, service, ends };
}
