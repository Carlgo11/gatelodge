// Explains what is wrong, the first cause first. Logs and messages of the cluster are only searched for
// sentences known here. Nothing of them is shown, because they can hold names, addresses and secrets.
import { commands, describe, pin, type Target } from "./cluster.ts";
import { type Clues, type Component, type Facts, lookAround, lookCloser } from "./facts.ts";
import {
  CAUSES,
  cannotTell,
  exitOf,
  type Finding,
  type Fix,
  type Outcome,
  wrong,
} from "./findings.ts";
import type { ContainerStatus, Pod } from "./objects.ts";
import { need } from "./programs.ts";
import { code, FAILED_UPGRADE, judge, NAMES, NO_ANSWER, placed, SIGN_INS, to } from "./status.ts";
import { tell } from "./terminal.ts";

const DAY = 86_400_000;
const NAME = "[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?";

interface Sentence {
  says: RegExp;
  /** Only in the log of these. */
  of: Component[];
  what: string;
  fix: { fix: Fix };
}
const DATABASE: Component[] = ["iam", "worker", "hydra"];
const SETTINGS = "docs/deployment/install.md#2-write-the-settings";
const SENTENCES: Sentence[] = [
  {
    says: /more rights than the service may hold/,
    of: ["iam", "worker"],
    what: "it is older than the database, which a newer version has migrated already",
    fix: to(
      "start",
      "Finish the upgrade to the newer version",
      "docs/deployment/upgrade.md#if-it-stops-halfway",
    ),
  },
  {
    says: /password authentication failed|28P01/,
    of: DATABASE,
    what: "the database refuses its password, or its role is missing",
    fix: to(
      "database",
      "Compare the Secret for the database with the passwords of its roles, or run roles.sql if it was never run. ssoctl preflight tries each one",
      "docs/operations/ssoctl.md#preflight",
    ),
  },
  {
    says: /CERT_HAS_EXPIRED|certificate has expired|UNABLE_TO_VERIFY|SELF_SIGNED|self.signed certificate|ERR_TLS_CERT|x509: /i,
    of: DATABASE,
    what: "it does not accept the certificate of the database or of another service",
    fix: to("certificate", 'See the dates with "ssoctl status"', "docs/operations/certificates.md"),
  },
  {
    says: /ECONNREFUSED|ENOTFOUND|ETIMEDOUT|EAI_AGAIN|ERR_POSTGRES_CONNECTION|connection refused|no such host|i\/o timeout/i,
    of: DATABASE,
    what: "it does not reach the database",
    fix: to(
      "database",
      "See whether the database runs. ssoctl preflight tries the way to it",
      "docs/operations/ssoctl.md#preflight",
    ),
  },
  {
    says: /password.?key/i,
    of: ["iam"],
    what: "the key for passwords is missing or is not the one of the database",
    fix: to("start", "Put the original password-key back into its Secret", FAILED_UPGRADE),
  },
];

const hasNode = ({ spec, status }: Pod) =>
  spec?.nodeName !== undefined ||
  status?.conditions?.some(({ type, status }) => type === "PodScheduled" && status === "True");
/** A container waits for its first start, for a volume or a variable and not for its image. */
function lacksSomething({ status }: Pod): boolean {
  const first = status?.initContainerStatuses ?? [];
  const has = ({ state, restartCount = 0 }: ContainerStatus) =>
    state?.running !== undefined || state?.terminated !== undefined || restartCount > 0;
  // While these are at work, the others only wait for them.
  if (first.some((one) => has(one) && one.state?.terminated?.exitCode !== 0)) return false;
  return [...first, ...(status?.containerStatuses ?? [])].some(
    (one) =>
      !has(one) &&
      /^(ContainerCreating|PodInitializing|CreateContainerConfigError)$/.test(
        one.state?.waiting?.reason ?? "",
      ),
  );
}
/** What the cluster and the last words of a container say about why it does not run. */
export function explain({ target, pods }: Facts, { events, service, ends }: Clues): Finding[] {
  const findings: Finding[] = [];
  const add = (check: string, what: string, fix: { fix: Fix }) =>
    findings.push(wrong(check, what, fix));
  for (const { component, container, failed, text } of ends) {
    if (failed && component === "cerbos" && container === "check")
      add(
        NAMES.cerbos,
        "the policy files are refused, so it does not start and nothing opens",
        to(
          "policies",
          "Read why: ssoctl config validate, or the log of the container check",
          "docs/administration/policies.md#when-policies-lock-everyone-out",
        ),
      );
    if (!("found" in text)) continue;
    const first = SENTENCES.find(({ says, of }) => of.includes(component) && says.test(text.found));
    if (first) add(NAMES[component], first.what, first.fix);
  }
  // Their own health checks ask the database.
  const all = "found" in pods ? pods.found : [];
  for (const component of ["iam", "hydra"] as const) {
    const half = all.some(({ metadata, status }) => {
      const state = (name: string) => status?.containerStatuses?.find((one) => one.name === name);
      return (
        metadata.labels?.["app.kubernetes.io/component"] === component &&
        state(component)?.state?.running &&
        state("proxy")?.state?.running &&
        !state("proxy")?.ready
      );
    });
    if (half && !findings.some(({ check }) => check === NAMES[component]))
      add(
        NAMES[component],
        "it runs but does not get ready, usually because of the database",
        to(
          "database",
          "See whether the database runs. ssoctl preflight tries the way to it",
          "docs/operations/ssoctl.md#preflight",
        ),
      );
  }

  const podOf = (name = "") => all.find(({ metadata }) => metadata.name === name);
  if ("found" in events)
    for (const { reason, message = "", involvedObject } of events.found) {
      // An event stays for an hour, also when the pod is long gone or found what it waited for.
      const pod = podOf(involvedObject?.name);
      if (!pod) continue;
      const [, secret] = new RegExp(`secret "(${NAME})" not found`).exec(message) ?? [];
      const [, key] = /non-existent secret key: ([\w.-]{1,253})/.exec(message) ?? [];
      const create =
        "Make it, as ssoctl secrets create or cert-manager would. ssoctl preflight names all";
      const lacks = lacksSomething(pod);
      if (secret && lacks)
        add("Secrets", `${secret} is missing, so a pod can't start`, to("start", create, SETTINGS));
      else if (key && lacks)
        add(
          "Secrets",
          `the entry ${key} is missing, so a pod can't start`,
          to("start", create, SETTINGS),
        );
      else if (code(reason) === "FailedScheduling" && !hasNode(pod))
        add(
          "Cluster",
          "no node has room for a pod, or none may take it",
          to(
            "start",
            `See what is missing: ${commands(target).kubectl("describe", "pods")}`,
            FAILED_UPGRADE,
          ),
        );
    }
  const waiting = all.flatMap(({ status }) =>
    (status?.containerStatuses ?? []).flatMap(({ state }) => code(state?.waiting?.reason) ?? []),
  );
  if (waiting.some((one) => /^(ErrImage|ImagePull|InvalidImage)/.test(one)))
    add(
      "Images",
      "the cluster can't fetch an image",
      to(
        "start",
        "Look at the name, the digest and imagePullSecrets. ssoctl preflight tries each image",
        FAILED_UPGRADE,
      ),
    );

  if ("found" in service) {
    const { spec, status } = service.found;
    if (spec?.type === "LoadBalancer" && !status?.loadBalancer?.ingress?.length)
      add(
        "Edge",
        "it has no address from outside, so nobody reaches the site",
        to(
          "service",
          "See whether something else has port 443, or the cluster gives no addresses",
          "docs/deployment/install.md#what-you-need",
        ),
      );
  }
  return findings;
}

const NOT_OPEN = "application_not_open";
/** Applications whose sign-in was refused since yesterday. Reason and client come from fixed lists. */
export function refusedSignIns({ logs, installed, now }: Facts): Finding[] {
  if (!("found" in installed)) return [];
  const { clients = [] } = installed.found.iam;
  const counts = new Map<string, number>();
  for (const { component, lines } of logs)
    if (component === "iam" && "found" in lines)
      for (const { at, line } of lines.found) {
        const { signInRefused, client } = line;
        if (typeof signInRefused !== "string" || !/^[a-z_]{1,40}$/.test(signInRefused)) continue;
        const known = clients.find(({ clientId }) => clientId === client);
        if (now - at > DAY || !known || known.state === "removed") continue;
        // Off on purpose, so there is nothing to correct.
        if (known.state === "disabled" && signInRefused === NOT_OPEN) continue;
        const key = `${client}: ${signInRefused}`;
        counts.set(key, (counts.get(key) ?? 0) + 1);
      }
  return [...counts].map(([key, count]) =>
    wrong("Sign-in", `${key}, at least ${count} times since yesterday`, {
      blocks: false,
      ...to(
        "requests",
        key.endsWith(`: ${NOT_OPEN}`)
          ? '"ssoctl app plan" says whether it was closed on purpose. Then there is nothing to do'
          : "Look the reason up, and correct the application",
        SIGN_INS,
      ),
    }),
  );
}

/** Failures of the running services within the last minutes. Only that there were some. */
function recentFailures({ logs, now }: Facts): Finding[] {
  return logs.flatMap(({ component, container, lines }) => {
    if (container === "proxy" || !("found" in lines)) return [];
    const recent = lines.found.filter(
      ({ at, line }) => typeof line.failure === "string" && now - at < 300_000,
    );
    if (recent.length < 3) return [];
    return [
      wrong(
        NAMES[component],
        `it runs, but failed ${recent.length} times in the last five minutes`,
        {
          ...to(
            "database",
            "See whether the database and the issuer run. ssoctl preflight tries the way to the database",
            NO_ANSWER,
          ),
        },
      ),
    ];
  });
}

/** One entry for each cause, in the order in which one follows from the other. */
export function sort(findings: Finding[]): (Finding & { fix: Fix })[] {
  const seen = new Set<string>();
  return findings
    .flatMap((one) => (one.result === "wrong" && one.fix ? [{ ...one, fix: one.fix }] : []))
    .filter(({ check, message }) => {
      const key = `${check}: ${message}`;
      return seen.has(key) ? false : seen.add(key);
    })
    .sort(
      (a, b) => Number(b.blocks) - Number(a.blocks) || CAUSES[a.fix.cause] - CAUSES[b.fix.cause],
    );
}

export async function diagnose(asked: Target): Promise<Outcome> {
  need("kubectl");
  const target = await pin(asked);
  tell(describe(target));
  const facts = await lookAround(target, Date.now());
  const findings = judge(facts);
  if (!("missing" in facts.installed)) {
    const clues = await lookCloser(facts);
    findings.push(...explain(facts, clues), ...recentFailures(facts), ...refusedSignIns(facts));
    const { events, service } = clues;
    if ("denied" in events) findings.push(cannotTell("Events", events.denied));
    if ("denied" in service) findings.push(cannotTell(NAMES.edge, service.denied));
    for (const { component, lines } of facts.logs)
      if ("denied" in lines) findings.push(cannotTell(NAMES[component], lines.denied));
    for (const { component, text } of clues.ends)
      if ("denied" in text) findings.push(cannotTell(NAMES[component], text.denied));
  }
  const all = placed(target, findings);
  const causes = sort(all);
  const unseen = all.filter(
    ({ result, check, message }, at) =>
      result === "cannot tell" &&
      all.findIndex((one) => one.check === check && one.message === message) === at,
  );
  const lines = causes.flatMap(({ check, message, blocks, fix }, at) => [
    `${at + 1}. ${check}: ${message}${blocks ? "" : " (warning)"}`,
    `   Next: ${fix.next}`,
    `   Read: ${fix.docs}`,
  ]);
  return {
    exit: exitOf(findings),
    lines: [
      ...lines,
      ...(causes.filter(({ blocks }) => blocks).length > 1
        ? ["Begin with the first. The others may only follow from it"]
        : []),
      ...(causes.length === 0
        ? [
            "Nothing wrong was found in what could be seen",
            `Not tried: whether the passwords in the Secrets still fit the database. A service reads them only when it starts. "${commands(target).ssoctl("preflight")}", in the folder of the installation, tries them`,
          ]
        : []),
      ...unseen.map(({ check, message }) => `Not seen: ${check}: ${message}`),
      `Not looked at: what only the database knows. "${commands(target).ssoctl("status --database")}" does`,
    ],
    data: { causes, unseen },
  };
}
