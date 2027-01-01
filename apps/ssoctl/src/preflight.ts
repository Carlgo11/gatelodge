// Looks at everything an installation or upgrade needs, before it. What it may not look at, it
// cannot tell. It never guesses.

import { X509Certificate } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isExpiring } from "../../iam/src/operator-answers.ts";
import { chartFacts, configMap, type Release, type Resource } from "./chart.ts";
import {
  describe,
  entryOnly,
  get,
  kubectl,
  parsed,
  pin,
  readInstalled,
  reason,
  type Target,
} from "./cluster.ts";
import { cannotTell, type Finding, fine, type Outcome, report, wrong } from "./findings.ts";
import type { DatabaseAnswer } from "./in-pod.ts";
import { type ContainerStatus, interfaces, versions } from "./objects.ts";
import { cannotPull, operatorTemplate, type Probe, Probes } from "./probes.ts";
import { find, guarded } from "./programs.ts";
import { checkInstallation, goingBack, sameVersion } from "./settings.ts";
import { dateOf, Stop, tell } from "./terminal.ts";

const DAY = 86_400_000;
const LISTEN = "8080";
/** How long rules may take to apply, or to be lifted. */
const RULE_SECONDS = 30;

interface Values {
  certificates?: { certManager?: boolean };
  database?: { host?: string; port?: number };
  edge?: { tlsSecret?: string };
  hosts?: { issuer?: string; login?: string; admin?: string };
  images?: Record<string, string>;
  secrets?: { clients?: string; database?: string };
}
type Doing = { target: Target; release: Release; resources: Resource[]; values: Values };

export async function preflight(
  release: Release,
  asked: Target,
  folder: string,
  profile: string | undefined,
): Promise<Outcome> {
  const reachable = find("kubectl") !== null;
  const target = reachable ? await pin(asked) : asked;
  if (reachable) tell(describe(target));
  const installed = reachable
    ? await readInstalled(target)
    : { denied: "kubectl was not found, so nothing is known about the cluster" };
  const { findings, resources, values, chart } = await checkInstallation(
    release,
    folder,
    profile,
    "found" in installed ? installed.found.settings : null,
  );
  if ("denied" in installed)
    findings.push(cannotTell("Installed settings", `not compared with them: ${installed.denied}`));
  if ("missing" in installed)
    findings.push(fine("Installed settings", "none, so this is a first installation"));
  if ("found" in installed) {
    findings.push(sameVersion("installed chart", installed.found.chart));
    const older = goingBack(installed.found.chart, chart);
    if (older) findings.push(older);
  }

  if (!resources || !values) {
    const why = "these need settings that the chart accepts";
    for (const check of ["Secrets", "Certificate", "DNS", "Database", "Cluster", "Network rules"])
      findings.push(cannotTell(check, why));
  } else {
    const doing = { target, release, resources, values: values as Values };
    findings.push(...(await dns(doing)));
    if (reachable) findings.push(...(await inCluster(doing)));
    else
      for (const check of ["Secrets", "Certificate", "Database", "Cluster", "Network rules"])
        findings.push(cannotTell(check, "kubectl was not found"));
  }
  // Always the same, so it must not decide what the others say together.
  findings.push(
    cannotTell(
      "Backup",
      "nothing here can see whether there is a recent one. Make one now with ssoctl backup create",
      {
        blocks: false,
      },
    ),
  );
  return report(findings);
}

/** The names resolve here. Visitors can get another answer. */
async function dns({ values }: Doing): Promise<Finding[]> {
  const unproven = "that visitors get the same answer, and that it is the address of the edge";
  return Promise.all(
    Object.values(values.hosts ?? {})
      .filter((host): host is string => typeof host === "string")
      .map(async (host) => {
        try {
          const found = await lookup(host, { all: true });
          return fine("DNS", `${host} is ${found.map(({ address }) => address).join(", ")}`, {
            unproven,
          });
        } catch (error) {
          const { code } = error as { code?: string };
          return code === "ENOTFOUND" || code === "DNS_ENOTFOUND"
            ? wrong("DNS", `${host} is unknown here`, { blocks: false })
            : cannotTell("DNS", `${host}: ${code ?? "no answer"}`);
        }
      }),
  );
}

async function inCluster(doing: Doing): Promise<Finding[]> {
  const [versions, secrets, certificate] = await Promise.all([
    clusterVersions(doing),
    checkSecrets(doing),
    checkCertificate(doing),
  ]);
  const secretsFine = secrets.every(({ result }) => result === "fine");
  return [...versions, ...secrets, certificate, ...(await withPods(doing, secretsFine))];
}

async function clusterVersions({ target, release, values }: Doing): Promise<Finding[]> {
  const check = "Cluster";
  const findings: Finding[] = [];
  const { kubeVersion } = await chartFacts(release);
  const answer = await kubectl(target, ["version", "-o", "json"]);
  const version = answer.code === 0 && parsed(answer.stdout, versions)?.serverVersion.gitVersion;
  const [plain] = /\d+\.\d+\.\d+/.exec(String(version)) ?? [];
  if (!plain) findings.push(cannotTell(check, `its version: ${reason(answer)}`));
  else if (!Bun.semver.satisfies(plain, kubeVersion))
    findings.push(wrong(check, `Kubernetes ${plain} does not satisfy ${kubeVersion}`));
  else findings.push(fine(check, `Kubernetes ${plain}`));

  if (values.certificates?.certManager === false) return findings;
  const manager = "cert-manager";
  const groups = await kubectl(target, ["get", "--raw", "/apis"]);
  if (groups.code !== 0) return [...findings, cannotTell(manager, reason(groups))];
  const all = parsed(groups.stdout, interfaces)?.groups;
  if (!all)
    return [...findings, cannotTell(manager, "the cluster gave an answer that can't be read")];
  const group = all.find(({ name }) => name === "cert-manager.io");
  if (!group?.versions.some(({ version: known }) => known === "v1"))
    return [
      ...findings,
      wrong(manager, "it is not installed. Install it, or set certificates.certManager: false"),
    ];
  const label = "jsonpath={.metadata.labels.app\\.kubernetes\\.io/version}";
  const crd = await kubectl(target, ["get", "crd", "certificates.cert-manager.io", "-o", label]);
  const itself = crd.code === 0 ? crd.stdout.trim() : "";
  return [
    ...findings,
    fine(manager, itself || "it offers the interface v1. Its version is not visible to you", {
      unproven: "that it is running and issues certificates",
    }),
  ];
}

interface PodSpec {
  containers?: Container[];
  initContainers?: Container[];
  imagePullSecrets?: { name: string }[];
  volumes?: {
    secret?: { secretName: string; items?: { key: string }[] };
    projected?: { sources?: { secret?: { name: string; items?: { key: string }[] } }[] };
  }[];
}
interface Container {
  env?: { valueFrom?: { secretKeyRef?: { name: string; key: string } } }[];
}
/** Which Secrets the chart's pods read, and which entries, without those cert-manager makes. */
export function neededSecrets(
  resources: Resource[],
  clients: { secret: string; ids: string[] },
): Map<string, Set<string>> {
  const needed = new Map<string, Set<string>>();
  const need = (name: string, keys: string[]) => {
    const known = needed.get(name) ?? new Set();
    for (const key of keys) known.add(key);
    needed.set(name, known);
  };
  for (const { spec } of resources) {
    const inner = spec as {
      template?: { spec: PodSpec };
      jobTemplate?: { spec: { template: { spec: PodSpec } } };
    };
    const pod = (inner?.jobTemplate?.spec ?? inner)?.template?.spec;
    if (!pod) continue;
    for (const { name } of pod.imagePullSecrets ?? []) need(name, [".dockerconfigjson"]);
    const mounted = (pod.volumes ?? []).flatMap(({ secret, projected }) => [
      ...(secret ? [{ name: secret.secretName, items: secret.items }] : []),
      ...(projected?.sources ?? []).flatMap((source) => source.secret ?? []),
    ]);
    for (const { name, items } of mounted)
      need(
        name,
        items?.map(({ key }) => key) ??
          (name === clients.secret ? clients.ids : ["tls.crt", "tls.key", "ca.crt"]),
      );
    for (const { env } of [...(pod.containers ?? []), ...(pod.initContainers ?? [])])
      for (const { valueFrom } of env ?? [])
        if (valueFrom?.secretKeyRef)
          need(valueFrom.secretKeyRef.name, [valueFrom.secretKeyRef.key]);
  }
  for (const { kind, spec } of resources)
    if (kind === "Certificate") needed.delete(String(spec?.secretName));
  return needed;
}

/** Prints the names of the entries and how long they are, never a value. */
const ENTRIES = `{{"found"}}{{range $key, $value := .data}}{{"\\n"}}{{len $value}} {{$key}}{{end}}`;
/** A client secret has at least 32 characters, which are 44 in the way Kubernetes stores them. */
const SHORTEST_CLIENT_SECRET = 44;

/** The upgrade needs no secret of the others. An older catalog has no states. */
export const openClients = (catalog: string): string[] =>
  (JSON.parse(catalog) as { clientId: string; state?: string }[])
    .filter(({ state = "enabled" }) => state === "enabled")
    .map(({ clientId }) => clientId);

async function checkSecrets({ target, release, resources, values }: Doing): Promise<Finding[]> {
  const catalog = configMap(resources, `${release.name}-config`)["applications.json"] ?? "[]";
  const ids = openClients(catalog);
  const clients = values.secrets?.clients ?? "";
  const needed = neededSecrets(resources, { secret: clients, ids });
  return Promise.all(
    [...needed].map(async ([name, keys]) => {
      const how = ["--ignore-not-found", "-o", `go-template=${ENTRIES}`];
      const answer = await get(target, "secret", name, ...how);
      if (answer.code !== 0) return cannotTell("Secrets", reason(answer));
      const [found, ...entries] = answer.stdout.trim().split("\n");
      if (found !== "found") return wrong("Secrets", `${name} is missing`);
      const lengths = new Map(
        entries.map((entry): [string, number] => {
          const at = entry.indexOf(" ");
          return [entry.slice(at + 1), Number(entry.slice(0, at))];
        }),
      );
      const missing = [...keys].filter((key) => !lengths.get(key)).sort();
      if (missing.length > 0) {
        const effect = missing.some((key) => ["admin", "iam-runtime", "password-key"].includes(key))
          ? ". Without it the login service does not start, and nobody can sign in"
          : "";
        return wrong("Secrets", `${name} has no ${missing.join(", ")}${effect}`);
      }
      const short = [...keys].filter(
        (key) => name === clients && (lengths.get(key) ?? 0) < SHORTEST_CLIENT_SECRET,
      );
      if (short.length > 0)
        return wrong("Secrets", `${name}: ${short.join(", ")} must have at least 32 characters`);
      return fine(
        "Secrets",
        `${name} has every entry that is needed: ${[...keys].sort().join(", ")}`,
        {
          unproven: "that they hold the right values",
        },
      );
    }),
  );
}

/** Asks for the certificate only, never for its key. */
async function checkCertificate({ target, values }: Doing): Promise<Finding> {
  const check = "Certificate";
  const name = values.edge?.tlsSecret ?? "";
  const how = ["--ignore-not-found", "-o", entryOnly("tls.crt")];
  const answer = await get(target, "secret", name, ...how);
  if (answer.code !== 0) return cannotTell(check, reason(answer));
  return judgeCertificate(
    name,
    Buffer.from(answer.stdout, "base64").toString(),
    Object.values(values.hosts ?? {}).filter((host) => typeof host === "string"),
    Date.now(),
  );
}
export function judgeCertificate(name: string, pem: string, hosts: string[], now: number): Finding {
  const check = "Certificate";
  let certificate: X509Certificate;
  try {
    certificate = new X509Certificate(pem);
  } catch {
    return wrong(check, `${name} holds no certificate that can be read`);
  }
  const uncovered = hosts.filter((host) => !certificate.checkHost(host, { subject: "never" }));
  if (uncovered.length > 0) return wrong(check, `${name} is not valid for ${uncovered.join(", ")}`);
  const [from, to] = [Date.parse(certificate.validFrom), Date.parse(certificate.validTo)];
  if (now < from) return wrong(check, `${name} is valid only from ${dateOf(from)}`);
  if (now >= to) return wrong(check, `${name} expired on ${dateOf(to)}`);
  const days = Math.floor((to - now) / DAY);
  if (isExpiring(from, to, now))
    return wrong(check, `${name} expires in ${days} days, on ${dateOf(to)}. Renew it`, {
      blocks: false,
    });
  return fine(
    check,
    `${name} covers every host and is valid for ${days} more days, until ${dateOf(to)}`,
    {
      unproven: "that browsers trust it, and that its key belongs to it",
    },
  );
}

/** Everything that needs pods. All of them are removed, also after a mistake or Ctrl-C. */
function withPods(doing: Doing, secretsFine: boolean): Promise<Finding[]> {
  const { target, release, resources, values } = doing;
  return guarded(async (guard) => {
    const probes = new Probes(target, operatorTemplate(release, resources), guard);
    try {
      const results = await Promise.allSettled([
        checkImages(probes, values),
        secretsFine
          ? checkDatabase(probes, doing)
          : [cannotTell("Database", "it needs the Secrets above first")],
        checkRules(probes),
      ]);
      probes.goOn();
      const checks = ["Images", "Database", "Network rules"];
      return results.flatMap((result, at) => {
        if (result.status === "fulfilled") return result.value;
        const { reason: error } = result;
        const why = error instanceof Stop ? error.lines.join(" ") : (error as Error).message;
        return [cannotTell(checks[at] ?? "", why)];
      });
    } finally {
      guard.cleaning();
      await probes.remove();
    }
  });
}

/** Starts each program once, so the cluster has to fetch it. */
async function checkImages(probes: Probes, { images }: Values): Promise<Finding[]> {
  const own = String(probes.template.container.image);
  const all: Record<string, string> = { gatelodge: own, ...images };
  const show: Record<string, object> = {
    gatelodge: { args: ["--version"] },
    nginx: { command: ["nginx", "-v"] },
    hydra: { args: ["version"] },
    cerbos: { args: ["--version"] },
  };
  const job = await probes.start("images", {
    containers: Object.entries(all).map(([name, image]) => ({ name, image, ...show[name] })),
  });
  // A pod with one that fails still tries the others.
  const known = ({ state }: ContainerStatus) =>
    Boolean(state?.running || state?.terminated || cannotPull(state?.waiting?.reason));
  const { statuses } = await probes.settled(job, (list) => list.every(known));
  const unproven = "that other nodes of the cluster can fetch it too";
  return Object.entries(all).map(([name, image]) => {
    const status = statuses.find((one) => one.name === name);
    if (status?.state?.running || status?.state?.terminated)
      return fine("Images", image, { unproven });
    const { reason: why = "it did not start in time", message = "" } = status?.state?.waiting ?? {};
    const text = `${image}: ${why} ${message}`.trim();
    return cannotPull(why) ? wrong("Images", text) : cannotTell("Images", text);
  });
}

/** One container for each role, so that no process holds two passwords. */
async function checkDatabase(probes: Probes, doing: Doing): Promise<Finding[]> {
  const check = "Database";
  const { release, resources, values } = doing;
  const { host = "", port = 5432 } = values.database ?? {};
  const secretName = values.secrets?.database;
  const roles = ["iam-migrate", "iam-runtime", "iam-operator", "iam-worker", "hydra"];
  const { spec, labels } = probes.template;
  const ca = spec.volumes?.find(({ name }) => name === "database-ca");
  const job = await probes.start("database", {
    // The rules of the installation, and perhaps those around the database, go by these.
    labels: { ...labels, "app.kubernetes.io/name": "gatelodge" },
    containers: roles.map((role) => ({
      name: role,
      args: ["-e", "await Bun.sleep(3_600_000)"],
      volumeMounts: [
        { name: role, mountPath: "/run/secret", readOnly: true },
        { name: "database-ca", mountPath: "/run/database", readOnly: true },
      ],
    })),
    volumes: [
      ca ?? {},
      ...roles.map((role) => ({
        name: role,
        secret: { secretName, defaultMode: 0o440, items: [{ key: role, path: "password" }] },
      })),
    ],
  });
  // As the chart will restrict it, so that a wrong address in database.peers is noticed here.
  const chart = resources.find(
    ({ kind, metadata }) => kind === "NetworkPolicy" && metadata.name === `${release.name}-migrate`,
  );
  await probes.policy(job, "database", {
    policyTypes: ["Ingress", "Egress"],
    egress: chart?.spec?.egress ?? [],
  });
  const pod = await probes.ready(job);
  await poll(pod, roles[0] ?? "", host, String(port), true);
  const answers = await Promise.all(
    roles.map(async (role): Promise<[string, DatabaseAnswer]> => {
      const name = role.replace("-", "_");
      const answer = await pod.exec(role, ["database", name, host, String(port)]);
      return [name, answer as DatabaseAnswer];
    }),
  );
  return judgeDatabase(check, answers);
}
export function judgeDatabase(check: string, answers: [string, DatabaseAnswer][]): Finding[] {
  const pending = answers.some(([, answer]) => (answer.pending ?? 0) !== 0);
  return answers.map(([role, { wrong: mistakes, unproven, excess }]) => {
    const all = [...mistakes, ...(excess && !pending ? [excess] : [])];
    if (all.length > 0) return wrong(check, `${role}: ${all.join(". ")}`);
    const open = [
      ...unproven,
      ...(excess ? ["its rights on tables, because migrations are waiting"] : []),
    ];
    return fine(check, `${role} connects with TLS and has no powers it should not have`, {
      ...(open.length > 0 ? { unproven: open.join("; ") } : {}),
    });
  });
}

const connects = (from: Probe, container: string, host: string, port: string) =>
  from.exec(container, ["connect", host, port]);
/** One answer can be an accident, so "blocked" has to hold three times. */
async function poll(
  from: Probe,
  container: string,
  host: string,
  port: string,
  open: boolean,
): Promise<boolean> {
  const end = performance.now() + RULE_SECONDS * 1000;
  for (let same = 0; performance.now() < end; ) {
    same = (await connects(from, container, host, port)) === open ? same + 1 : 0;
    if (same === (open ? 1 : 3)) return true;
    await Bun.sleep(500);
  }
  return false;
}

async function checkRules(probes: Probes): Promise<Finding[]> {
  const sleeping = { args: ["-e", "await Bun.sleep(3_600_000)"] };
  const [server, client] = await Promise.all([
    probes
      .start("server", {
        containers: [{ name: "server", args: ["apps/ssoctl/src/in-pod.ts", "listen", LISTEN] }],
      })
      .then((job) => probes.ready(job)),
    probes
      .start("client", { containers: [{ name: "client", ...sleeping }] })
      .then((job) => probes.ready(job)),
  ]);
  const version = sameVersion("image", String(await client.exec("client", ["version"])));
  return [version, ...(await tryRules(probes, server, client))];
}
/** First that a connection works, then that a rule stops it, then that it works again. */
async function tryRules(probes: Probes, server: Probe, client: Probe): Promise<Finding[]> {
  const check = "Network rules";
  const address = server.pod.status?.podIP ?? "";
  const reaches = (open: boolean) => poll(client, "client", address, LISTEN, open);
  if (!(await reaches(true)))
    return [cannotTell(check, "two test pods could not connect even without a rule")];
  const rules: [string, Probe, string][] = [
    ["Ingress", server, "into"],
    ["Egress", client, "out of"],
  ];
  for (const [type, { job }, direction] of rules) {
    const policy = await probes.policy(job, type.toLowerCase(), { policyTypes: [type] });
    const blocked = await reaches(false);
    await probes.removePolicy(policy);
    if (!blocked)
      return [
        wrong(
          check,
          `a rule against connections ${direction} a pod had no effect. Any pod could reach the private services`,
        ),
      ];
    // Otherwise the server could simply have died.
    if (!(await reaches(true)))
      return [cannotTell(check, "the test pods did not connect again without the rule")];
  }
  return [
    fine(check, "a connection between two pods worked, a rule stopped it, both in and out", {
      unproven: "the same on every node, and later",
    }),
  ];
}
