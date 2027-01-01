// Says how a running installation is, from what could be seen. What could not be seen is never fine.
import { X509Certificate } from "node:crypto";
import { isExpiring } from "../../iam/src/operator-answers.ts";
import { commands, describe, type Installed, pin, type Target } from "./cluster.ts";
import {
  type CertificateSeen,
  COMPONENTS,
  type Component,
  certificateEvents,
  componentOf,
  type Facts,
  type LogSeen,
  lookAround,
} from "./facts.ts";
import {
  type CAUSES,
  cannotTell,
  type Finding,
  type Fix,
  fine,
  type Outcome,
  report,
  wrong,
} from "./findings.ts";
import type { Issued, Pod } from "./objects.ts";
import { type Done, withOperator } from "./operator-job.ts";
import { need } from "./programs.ts";
import { CLIENT_ID } from "./secrets.ts";
import { sameVersion } from "./settings.ts";
import { dateOf, Stop, tell } from "./terminal.ts";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const CERTIFICATES = "docs/operations/certificates.md";
export const NO_ANSWER =
  "docs/operations/troubleshooting.md#the-site-does-not-answer-or-its-certificate-has-expired";
export const FAILED_UPGRADE = "docs/operations/troubleshooting.md#an-installation-or-upgrade-fails";
export const POLICY_SERVICE =
  "docs/operations/troubleshooting.md#the-policy-service-is-unavailable";
export const SIGN_INS = "docs/operations/troubleshooting.md#signing-in-to-an-application-fails";

export const to = (cause: keyof typeof CAUSES, next: string, docs: string): { fix: Fix } => ({
  fix: { cause, next, docs },
});
const advice = { blocks: false } as const;

/** What follows when one of them does not run. */
export const EFFECTS: Record<Component, string> = {
  hydra: "nobody can sign in to an application",
  iam: "nobody can sign in",
  worker: "sign-outs do not reach the issuer",
  cerbos: "people can sign in, but nothing opens",
  edge: "nobody reaches the site",
};
export const NAMES: Record<Component, string> = {
  hydra: "Issuer (hydra)",
  iam: "Login service (iam)",
  worker: "Worker",
  cerbos: "Policy service (cerbos)",
  edge: "Edge",
};
/** Codes of Kubernetes are one word. Its messages can hold anything, so they are left out. */
export const code = (word: string | undefined) =>
  word !== undefined && /^[A-Za-z]{1,40}$/.test(word) ? word : undefined;

export function judgeWorkloads({ deployments, pods, target }: Facts): Finding[] {
  if ("denied" in deployments) return [cannotTell("Services", deployments.denied)];
  const { kubectl } = commands(target);
  const seen = COMPONENTS.map((component): [Component, Finding] => {
    const name = NAMES[component];
    const effect = EFFECTS[component];
    const found = deployments.found.find(({ metadata }) => componentOf(metadata) === component);
    if (!found)
      return [
        component,
        wrong(name, `it is not installed, so ${effect}`, {
          ...to("installation", "Upgrade with the files of the installation", FAILED_UPGRADE),
        }),
      ];
    const { metadata, spec, status } = found;
    const [want, ready] = [spec.replicas ?? 1, status?.readyReplicas ?? 0];
    if (want === 0)
      return [
        component,
        wrong(name, `it is stopped, so ${effect}`, {
          ...to(
            "stopped",
            `If nobody works on it, start it: ${kubectl("scale", `deployment/${metadata.name}`, "--replicas=1")}`,
            // The others are mostly stopped for a restore.
            component === "cerbos" ? POLICY_SERVICE : "docs/operations/backup-restore.md#restore",
          ),
        }),
      ];
    const why = waitingFor("found" in pods ? pods.found : [], component);
    const log = kubectl(
      ...["logs", `deployment/${metadata.name}`, "--all-containers", "--tail=50"],
    );
    if (ready < 1)
      return [
        component,
        wrong(name, `it is not ready${why}, so ${effect}`, {
          ...to("service", `Read its log: ${log}`, FAILED_UPGRADE),
        }),
      ];
    const current =
      (status?.updatedReplicas ?? 0) >= want &&
      (status?.observedGeneration ?? 0) >= (metadata.generation ?? 0);
    if (ready < want || !current)
      return [
        component,
        wrong(
          name,
          `it works, but ${current ? `only ${ready} of ${want} are` : "the newest version is not"} ready${why}`,
          {
            ...advice,
            ...to(
              "service",
              `Look again in some minutes, then read its log: ${log}`,
              FAILED_UPGRADE,
            ),
          },
        ),
      ];
    return [component, fine(name, `${ready} of ${want} ready`)];
  });
  return seen.map(([, finding]) => finding);
}
function waitingFor(pods: Pod[], component: Component): string {
  const reasons = pods
    .filter(({ metadata }) => componentOf(metadata) === component && !metadata.deletionTimestamp)
    .flatMap(({ status }) => [
      ...(status?.initContainerStatuses ?? []),
      ...(status?.containerStatuses ?? []),
    ])
    .flatMap(({ state }) => code(state?.waiting?.reason) ?? []);
  const [first] = reasons.filter((one) => one !== "PodInitializing");
  return first ? ` (${first})` : "";
}

type FailedJob = [what: string, next: string, blocks: boolean];
const MIGRATION: FailedJob = [
  "the last upgrade stopped at the migrations, so the old version may run on newer tables",
  "Read why in the log of the job, and finish the upgrade soon",
  true,
];
const FAILED_JOBS: Record<string, FailedJob> = {
  "policy-check": [
    "the last upgrade was refused. What was installed before runs on",
    "Read why in the log of the job, correct it and upgrade again",
    false,
  ],
  "migrate-hydra": MIGRATION,
  "migrate-iam": MIGRATION,
  provision: [
    "the last upgrade did not tell the issuer about every application",
    "Read which ones in the log of the job, correct it and upgrade again",
    true,
  ],
};
export function judgeUpgrade({ jobs, target }: Facts): Finding[] {
  const check = "Last upgrade";
  if ("denied" in jobs) return [cannotTell(check, jobs.denied)];
  const failed = new Set(
    jobs.found
      .filter(({ status }) =>
        status?.conditions?.some(({ type, status }) => type === "Failed" && status === "True"),
      )
      .map(({ metadata }) => componentOf(metadata)),
  );
  const findings = Object.entries(FAILED_JOBS)
    .filter(([component]) => failed.has(component))
    .map(([component, [what, next, blocks]]) => {
      const label = `app.kubernetes.io/component=${component.replace(/-(iam|hydra)$/, "")}`;
      const how = ["--all-containers", "--ignore-errors", "--tail=-1"];
      const log = commands(target).kubectl("logs", "-l", label, ...how);
      return wrong(check, what, {
        blocks,
        ...to(
          component === "provision"
            ? "applications"
            : component.startsWith("migrate")
              ? "start"
              : "later",
          `${next}: ${log}`,
          component === "policy-check"
            ? "docs/deployment/upgrade.md#what-the-check-refuses"
            : FAILED_UPGRADE,
        ),
      });
    });
  if (findings.length > 0) return findings;
  return [
    fine(check, "none of its steps is left as failed", {
      unproven: "that it was complete. helm status shows what Helm knows",
    }),
  ];
}

const hostsOf = ({ iam }: Installed) =>
  [iam.issuer, iam.loginOrigin, iam.adminOrigin].flatMap((address) =>
    typeof address === "string" && URL.canParse(address) ? [new URL(address).hostname] : [],
  );
const FILES = {
  public: "the certificate for browsers",
  service: "a certificate",
  client: "a certificate",
  "service-ca": "the CA of the services",
  "database-ca": "the CA of the database",
};
const REASONS = {
  unreadable: "they can't be read",
  pair: "the key does not belong to the certificate",
  names: "the names are not the right ones",
  dates: "it is not valid now",
  chain: "it is not from the CA beside it",
  configuration: "the service does not work with them",
};
const CERTIFICATE = /-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g;
/** The services log the same one: of several CAs, for a change over, the one that lasts longest. */
function theOne(pem: string, entry: CertificateSeen["entry"]): X509Certificate {
  if (entry === "tls.crt") return new X509Certificate(pem);
  return (pem.match(CERTIFICATE) ?? [pem])
    .map((one) => new X509Certificate(one))
    .reduce((a, b) => (Date.parse(b.validTo) > Date.parse(a.validTo) ? b : a));
}
const whose = (uses: CertificateSeen["uses"]) =>
  [...new Set(uses.map(({ component }) => component))].join(", ");

/** The dates are those in the certificate. What each service has loaded is in its log. */
export function judgeCertificates(facts: Facts): Finding[] {
  const check = "Certificates";
  const { certificates, deployments, installed, now } = facts;
  if ("denied" in deployments) return [cannotTell(check, deployments.denied)];
  const hosts = "found" in installed ? hostsOf(installed.found) : null;
  return certificates.flatMap((one) => {
    const { secret, entry, uses, application, pem } = one;
    const name = `${secret} (${application ? `application ${application}` : whose(uses)})`;
    const what = entry === "ca.crt" ? "the CA in " : "";
    const renew = (cause: "certificate" | "later") =>
      to(cause, `Renew or replace it: ${secret}`, CERTIFICATES);
    if ("denied" in pem) return [cannotTell(check, `${what}${name}: ${pem.denied}`)];
    // Without cert-manager, only applications that ask for checks have one.
    if ("missing" in pem)
      return application
        ? [cannotTell(check, `${name}: there is none. Only live checks need it`, advice)]
        : [wrong(check, `${what}${name} is missing`, renew("certificate"))];
    let certificate: X509Certificate;
    try {
      certificate = theOne(pem.found, entry);
    } catch {
      return [wrong(check, `${what}${name} can't be read`, renew("certificate"))];
    }
    const [from, end] = [Date.parse(certificate.validFrom), Date.parse(certificate.validTo)];
    const day = dateOf(end);
    const loaded = inUse(facts, one, end);
    if (now >= end)
      return [
        wrong(check, `${what}${name} ended on ${day}`, renew("certificate")),
        ...loaded.wrong,
      ];
    if (now < from)
      return [
        wrong(check, `${what}${name} is not valid yet`, renew("certificate")),
        ...loaded.wrong,
      ];
    const isPublic = uses.some(({ file }) => file === "public");
    const uncovered = isPublic
      ? (hosts ?? []).filter((host) => !certificate.checkHost(host, { subject: "never" }))
      : [];
    if (uncovered.length > 0)
      return [
        wrong(check, `${name} is not for ${uncovered.join(", ")}`, renew("certificate")),
        ...loaded.wrong,
      ];
    const days = Math.floor((end - now) / DAY);
    const { late, doubt } = renewalOf(facts, one, end, from) ?? {
      late: isExpiring(from, end, now),
    };
    if (late)
      return [
        wrong(check, `${what}${name} ends in ${days} days, on ${day}${doubt ? `. ${doubt}` : ""}`, {
          ...advice,
          ...renew("later"),
          ...("denied" in facts.issued
            ? { details: ["Whether cert-manager renews it in time could not be seen"] }
            : {}),
        }),
        ...loaded.wrong,
      ];
    if (loaded.wrong.length > 0) return loaded.wrong;
    if (isPublic && !hosts)
      return [
        cannotTell(
          check,
          `${name} is valid until ${day}, but not whether for the right hosts, because the settings can't be seen`,
        ),
      ];
    const unproven = [
      ...(loaded.unseen.length > 0 ? [`that ${loaded.unseen.join(", ")} already uses it`] : []),
      ...(doubt ? [`that it is renewed in time. ${doubt}`] : []),
    ];
    return [
      fine(check, `${what}${name} is valid until ${day}`, {
        ...(unproven.length > 0 ? { unproven: unproven.join(", and ") } : {}),
      }),
    ];
  });
}
/**
 * Whether cert-manager does its work, or null if its share of the time has to say it. Its own date
 * counts, because it can begin long after most of the time is over, or before. A Secret holds its CA as
 * it was when the certificate in it was made.
 */
function renewalOf(
  { issued, now, target }: Facts,
  { secret, entry }: CertificateSeen,
  end: number,
  from: number,
): { late: boolean; doubt?: string } | null {
  if ("denied" in issued) return null;
  const own = issued.found.find(({ spec }) => spec.secretName === secret);
  if (!own) return null;
  const isAuthority = ({ metadata, spec }: Issued) =>
    spec.isCA === true && metadata.labels?.["app.kubernetes.io/instance"] === target.release;
  const all = entry === "ca.crt" ? [own, ...issued.found.filter(isAuthority)] : [own];
  if (
    all.some(
      ({ status }) =>
        (status?.failedIssuanceAttempts ?? 0) > 0 ||
        status?.conditions?.some((one) => one.type === "Ready" && one.status === "False"),
    )
  )
    return { late: true, doubt: "cert-manager could not renew it" };
  const due = all.map(({ status }) => Date.parse(status?.renewalTime ?? ""));
  if (due.some(Number.isNaN)) return null;
  if (due.some((date) => date <= now))
    return { late: true, doubt: "cert-manager should have renewed it already" };
  if (end > (due[0] ?? 0)) return { late: false };
  // A new CA comes into this Secret only together with a new certificate.
  if (entry === "ca.crt")
    return { late: true, doubt: "cert-manager renews the certificate beside it only later" };
  // Then its date is about another certificate than the one that is used.
  return {
    late: isExpiring(from, end, now),
    doubt:
      "The date on which cert-manager renews it does not fit, because it is not before the end",
  };
}
/** Both have the date of what is loaded. The second comes daily, when the first may be gone. */
const LOADED = new Set<string>(["certificate.loaded", "certificate.expiring"]);
/** What to do until a service uses new files. Kubernetes takes a minute or two to bring them. */
function takesNew(
  deployments: Facts["deployments"],
  component: Component,
  container: string,
): string {
  const isNginx = container === "edge" || container === "proxy";
  if (isNginx)
    return "Wait: it takes them without a restart within some minutes. If not, restart it";
  const found = "found" in deployments ? deployments.found : [];
  const minutes = found
    .filter(({ metadata }) => componentOf(metadata) === component)
    .flatMap(({ spec }) => spec.template.spec.containers)
    .flatMap(({ name, env = [] }) => (name === container ? env : []))
    .find(({ name }) => name === "SSO_CERTIFICATE_RESTART_MINUTES")?.value;
  if (!minutes || !/^\d{1,4}$/.test(minutes))
    return "It does not restart by itself, because the settings say so. Restart it";
  return `Wait: it starts again by itself, at a random time within ${minutes} minutes and some more. If not, restart it`;
}
/** Every container says in its log which one it has loaded, and which one it refused. */
function inUse(
  { deployments, logs, now, target }: Facts,
  { secret, uses }: CertificateSeen,
  end: number,
): { wrong: Finding[]; unseen: string[] } {
  const check = "Certificates";
  const unseen: string[] = [];
  const findings = uses.flatMap(({ component, container, file }) => {
    // It reads the file for each connection and says nothing.
    if (container === "hydra") return [];
    const own = logs.filter((log) => log.component === component && log.container === container);
    if (own.length === 0) unseen.push(component);
    return own.flatMap(({ lines }) => {
      const events = "found" in lines ? certificateEvents(lines.found) : [];
      const about = events.filter((event) => event.file === file);
      const last = about.findLast(({ event }) => LOADED.has(event));
      const refused = about.findLast(({ event }) => event === "certificate.rejected");
      const deployment = `deployment/${target.release}-${component}`;
      const command = commands(target).kubectl("rollout", "restart", deployment);
      const restart = (next: string) => to("certificate", `${next}: ${command}`, CERTIFICATES);
      const isDatabase = refused?.file === "database-ca" && refused.reason === "chain";
      // It repeats this every hour, so an older one is over.
      if (refused && refused.at > (last?.at ?? 0) && now - refused.at < 2 * HOUR)
        return [
          wrong(
            check,
            `${component} does not take new files from ${secret}, because ${isDatabase ? "the database has a certificate from another CA" : REASONS[refused.reason ?? "unreadable"]}`,
            to(
              "certificate",
              isDatabase
                ? `Put the CA that the database uses now into ${secret} too`
                : `Put the right files into ${secret}`,
              CERTIFICATES,
            ),
          ),
        ];
      if (!last?.expiresAt) {
        unseen.push(component);
        return [];
      }
      const used = Date.parse(last.expiresAt);
      if (used === end) return [];
      if (used <= now)
        return [
          wrong(
            check,
            `${component} still uses ${FILES[file]} that has ended, not ${secret}`,
            restart("Restart it"),
          ),
        ];
      return [
        wrong(
          check,
          `${component} does not use the one in ${secret} yet. The one it has ends on ${dateOf(used)}`,
          { ...advice, ...restart(takesNew(deployments, component, container)) },
        ),
      ];
    });
  });
  return { wrong: findings, unseen: [...new Set(unseen)] };
}

/** What each login service noted when it started and asked the policy service. The worst counts. */
export function judgePolicies({ logs, pods }: Facts): Finding {
  const check = "Policies";
  if ("denied" in pods) return cannotTell(check, pods.denied);
  const own = logs.filter(({ component, container }) => component === "iam" && container === "iam");
  const weight = ({ result, blocks }: Finding) =>
    (blocks ? 3 : 0) + { wrong: 2, "cannot tell": 1, fine: -3 }[result];
  const [worst] = own
    .map(({ lines }) => judgeAnswers(check, lines))
    .sort((a, b) => weight(b) - weight(a));
  return worst ?? cannotTell(check, "the login service does not run, so it has asked nothing");
}
function judgeAnswers(check: string, log: LogSeen["lines"]): Finding {
  if ("denied" in log) return cannotTell(check, log.denied);
  const lines = log.found;
  const ask = '"ssoctl policy ask" asks now';
  const locked = "docs/administration/policies.md#when-policies-lock-everyone-out";
  if (lines.some(({ line }) => line.started === true && line.policies === "none"))
    return wrong(check, "the login service can't use the policy files, so nothing opens", {
      ...to("policies", "Deploy policies that work", locked),
    });
  const answered = lines.findLast(({ line }) => line.policyAnswers !== undefined);
  if (!answered)
    return cannotTell(check, `the log no longer has the answers from the start. ${ask}`, advice);
  const { problems, warnings, policyAnswers } = answered.line;
  const { portal, refused, granted = "allow" } = (policyAnswers ?? {}) as Record<string, unknown>;
  if ([portal, refused, granted].includes("unavailable"))
    return wrong(check, "the policy service did not answer the login service, so nothing opens", {
      ...to("policies", 'Repair the policy service, then run "ssoctl policy ask"', POLICY_SERVICE),
    });
  const see = to(
    "policies",
    'See which with "ssoctl policy ask", then deploy other policies',
    locked,
  );
  if (problems !== undefined || portal === "deny" || refused === "allow")
    return wrong(check, "an owner can't open the portal, or someone without a grant gets in", see);
  if (portal !== "allow" || refused !== "deny")
    return cannotTell(check, `the answers in the log can't be read. ${ask}`);
  // It may be right, because a policy can ask for more than a grant.
  if (warnings !== undefined || granted !== "allow")
    return wrong(check, "someone with a grant could not open an application at the start", {
      ...advice,
      ...see,
    });
  return fine(check, "the policy service answered as expected when the login service started", {
    unproven: `that it still does. ${ask}`,
  });
}

/** Only the database knows these. */
export function judgeDatabase(answer: Done, now: number): Finding[] {
  const { status, applications } = answer;
  if (!status) return [cannotTell("Database", "the operator said nothing about it")];
  const { pendingMigrations, owners, deliveries } = status;
  const findings: Finding[] = [];
  if (pendingMigrations > 0)
    findings.push(
      wrong("Database", `${pendingMigrations} migrations are missing`, {
        ...to("database", "Finish the upgrade", "docs/deployment/upgrade.md#if-it-stops-halfway"),
      }),
    );
  else findings.push(fine("Database", "it answers and has every migration"));

  if (owners.bootstrapPending)
    findings.push(
      wrong("Owners", "the first owner has not finished the setup", {
        ...to(
          "owners",
          'Run "ssoctl owner rotate" for a new code',
          "docs/operations/troubleshooting.md#no-owner-can-sign-in",
        ),
      }),
    );
  else if (owners.active === 0)
    findings.push(
      wrong("Owners", "none is active, so nobody can open the portal", {
        ...to(
          "owners",
          'Run "ssoctl owner init", or "ssoctl owner recover" if there was one',
          "docs/operations/troubleshooting.md#no-owner-can-sign-in",
        ),
      }),
    );
  else if (owners.active === 1 || owners.recovering > 0)
    findings.push(
      wrong(
        "Owners",
        `${owners.active} active, ${owners.recovering} in recovery. Have at least two active ones`,
        {
          ...advice,
          ...to("later", 'Run "ssoctl owner add"', "docs/administration/people.md#more-owners"),
        },
      ),
    );
  else findings.push(fine("Owners", `${owners.active} active`));

  const signOuts = "docs/operations/troubleshooting.md#sign-outs-are-not-delivered";
  const { waiting, failed, oldestWaitingSince } = deliveries;
  if (failed > 0)
    findings.push(
      wrong("Sign-outs", `${failed} never reached the issuer and were given up`, {
        ...to(
          "sign-outs",
          'Repair the way to the issuer, then "ssoctl retry-revocations"',
          signOuts,
        ),
      }),
    );
  else if (oldestWaitingSince && now - Date.parse(oldestWaitingSince) > HOUR)
    findings.push(
      wrong("Sign-outs", `${waiting} wait for the issuer, the oldest for more than an hour`, {
        ...to("sign-outs", "Look at the worker and the issuer", signOuts),
      }),
    );
  else findings.push(fine("Sign-outs", `none was given up, ${waiting} are waiting`));
  return [...findings, ...judgeApplications(applications)];
}
export function judgeApplications(applications: Done["applications"]): Finding[] {
  const check = "Applications";
  if (!applications)
    return [cannotTell(check, "they can only be compared once every migration is made")];
  const findings = applications.flatMap(({ clientId, settings, database, changes }): Finding[] => {
    // It would be in a command that somebody copies.
    if (!CLIENT_ID.test(clientId))
      return [
        wrong(check, "one has a client ID that is none", {
          ...to(
            "applications",
            "Look for it in the files of the applications",
            "docs/administration/applications.md",
          ),
        }),
      ];
    if (settings === null && database === null)
      return [
        wrong(check, `${clientId} is in the catalog, but not in the configuration`, {
          ...to(
            "applications",
            "Give both programs the settings of the same applications. The chart does that",
            "docs/administration/applications.md",
          ),
        }),
      ];
    if (settings === null)
      return database === "removed"
        ? []
        : [
            wrong(check, `${clientId} is registered, but the settings do not have it`, {
              ...to(
                "applications",
                "Put its file back, or give it state: removed, and upgrade",
                "docs/administration/applications.md#remove-an-application",
              ),
            }),
          ];
    if (settings === "removed")
      return database === "removed" || database === null
        ? []
        : [
            wrong(check, `${clientId} is closed, but its removal is not finished`, {
              ...to(
                "applications",
                `Run "ssoctl app remove ${clientId}"`,
                "docs/administration/applications.md#remove-an-application",
              ),
            }),
          ];
    if (database === "removed")
      return [
        wrong(check, `${clientId} was removed, but the settings want it`, {
          ...to(
            "applications",
            "Give it state: removed again, and use a new client ID",
            "docs/administration/applications.md#remove-an-application",
          ),
        }),
      ];
    const apply = to(
      "applications",
      'Run "ssoctl app apply"',
      "docs/administration/applications.md#register-a-change",
    );
    const undo = to(
      "applications",
      'Its file asks for something that can\'t be done. "ssoctl app plan" says what',
      "docs/administration/applications.md#register-a-change",
    );
    if (settings === "enabled" && database === null)
      return [
        wrong(
          check,
          `${clientId} is not registered, so nobody can sign in to it`,
          changes.some(({ refused }) => refused) ? undo : apply,
        ),
      ];
    if (settings === "disabled" && database === "disabled")
      return [
        fine(
          check,
          `${clientId} is off in the database too, because the operator disabled it. Opening it takes both its file and "ssoctl app enable ${clientId}"`,
        ),
      ];
    const stuck = changes.some(({ refused }) => refused);
    return [
      ...(changes.length > 0
        ? [
            wrong(
              check,
              `${clientId} is registered with other settings than are installed`,
              stuck ? undo : apply,
            ),
          ]
        : []),
      ...(settings === "enabled" && database === "disabled"
        ? [
            wrong(check, `${clientId} is closed, because the operator disabled it`, {
              ...advice,
              ...to(
                "later",
                `If it should be open, run "ssoctl app enable ${clientId}"`,
                "docs/administration/applications.md#turn-an-application-off",
              ),
            }),
          ]
        : []),
    ];
  });
  return findings.some(({ result }) => result !== "fine")
    ? findings
    : [...findings, fine(check, "the settings and the database agree about every application")];
}

/** Everything that can be known without a pod of its own. */
export function judge(facts: Facts): Finding[] {
  const { installed, target } = facts;
  if ("missing" in installed)
    return [
      wrong("Installation", `there is no ${target.release} in ${target.namespace}`, {
        ...to(
          "installation",
          "Name the right ones with -n and --release, or install it",
          "docs/deployment/install.md",
        ),
      }),
    ];
  return [
    "found" in installed
      ? {
          ...sameVersion("installed chart", installed.found.chart),
          ...to("later", "Use the ssoctl of the installed version", "docs/operations/ssoctl.md"),
        }
      : cannotTell("Installed settings", installed.denied),
    ...judgeUpgrade(facts),
    ...judgeWorkloads(facts),
    ...judgeCertificates(facts),
    judgePolicies(facts),
    ...("found" in installed ? closedByFile(installed.found) : []),
  ];
}
/** As somebody wanted it, so it is fine. Named all the same, for whoever wonders why it does not open. */
const closedByFile = ({ iam }: Installed): Finding[] =>
  (iam.clients ?? [])
    .filter(({ state }) => state === "disabled")
    .map(({ clientId }) =>
      fine("Applications", `${clientId} is off, because its file says disabled`),
    );

export async function status(asked: Target, database: boolean): Promise<Outcome> {
  need("kubectl");
  const target = await pin(asked);
  if (!database) tell(describe(target));
  // First, because it decides what Ctrl-C does to both.
  const asking = database ? askDatabase(target) : null;
  const [known, facts] = await Promise.all([asking, lookAround(target, Date.now())]);
  const findings = judge(facts);
  if ("missing" in facts.installed) return report(placed(target, findings));
  if (known) findings.push(...known);
  else
    findings.push(
      cannotTell(
        "Database",
        "nothing here looks into it. --database starts a pod that does",
        advice,
      ),
      cannotTell("Applications", "whether they are registered. --database compares them", advice),
    );
  return report(placed(target, findings));
}
/** The commands in them, for the cluster they are about. */
export function placed(target: Target, findings: Finding[]): Finding[] {
  const printed = commands(target);
  const inPlace = (text: string) => printed.within(text);
  return findings.map((one) => ({
    ...one,
    message: inPlace(one.message),
    ...(one.unproven ? { unproven: inPlace(one.unproven) } : {}),
    ...(one.fix ? { fix: { ...one.fix, next: inPlace(one.fix.next) } } : {}),
  }));
}
async function askDatabase(target: Target): Promise<Finding[]> {
  try {
    const answer = await withOperator(target, "read", ({ read }) => read("status"));
    return judgeDatabase(answer, Date.now());
  } catch (error) {
    if (!(error instanceof Stop) || error.exit === 130) throw error;
    const [first = "", ...details] = error.lines.filter((line) => !/^Nothing was/.test(line));
    return [cannotTell("Database", first, { details })];
  }
}
