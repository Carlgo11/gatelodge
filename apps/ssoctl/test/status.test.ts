import { beforeAll, expect, test } from "bun:test";
import { join } from "node:path";
import type { ApplicationAnswer } from "../../iam/src/operator-answers.ts";
import { entryOnly } from "../src/cluster.ts";
import { explain, refusedSignIns, sort } from "../src/diagnose.ts";
import { certificateUses, type Facts, linesOf } from "../src/facts.ts";
import { fine, wrong } from "../src/findings.ts";
import { explainConnection } from "../src/in-pod.ts";
import type { Deployment } from "../src/objects.ts";
import { judgeCertificate } from "../src/preflight.ts";
import {
  judgeApplications,
  judgeCertificates,
  judgeDatabase,
  judgePolicies,
  judgeWorkloads,
  to,
} from "../src/status.ts";
import { scratch, standIn } from "./helpers.ts";
import type { Cluster } from "./stand-in.ts";

const DAY = 86_400_000;
const HOSTS = ["issuer.example.test", "id.example.test", "admin.example.test"];
const PERSON = "canary-person@example.test";
let pem = "";
let ends = 0;
beforeAll(async () => {
  const file = join(await scratch(), "tls.crt");
  const made = Bun.spawnSync([
    ...["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
    ...["-nodes", "-days", "90", "-subj", "/CN=any", "-keyout", "/dev/null", "-out", file],
    ...["-addext", `subjectAltName=${HOSTS.map((host) => `DNS:${host}`).join(",")}`],
  ]);
  expect(made.exitCode).toBe(0);
  pem = await Bun.file(file).text();
  const [, date = ""] =
    /notAfter=(.*)/.exec(
      Bun.spawnSync(["openssl", "x509", "-in", file, "-noout", "-enddate"]).stdout.toString(),
    ) ?? [];
  ends = Date.parse(date);
});

const tls = (name: string) => ({
  name: "tls",
  secret: { secretName: name },
});
/** As the chart makes them, as far as this program looks. */
const VOLUMES: Record<string, object[]> = {
  edge: [
    {
      name: "tls",
      projected: {
        sources: [
          { secret: { name: "public-tls", items: [{ key: "tls.crt" }, { key: "tls.key" }] } },
          {
            secret: { name: "gatelodge-edge-tls", items: [{ key: "ca.crt" }, { key: "tls.crt" }] },
          },
        ],
      },
    },
  ],
  iam: [
    tls("gatelodge-iam-tls"),
    {
      name: "secrets",
      projected: { sources: [{ secret: { name: "x", items: [{ key: "admin" }] } }] },
    },
  ],
  worker: [
    { name: "database-ca", secret: { secretName: "database-ca", items: [{ key: "ca.crt" }] } },
  ],
  hydra: [],
  cerbos: [],
};
const labels = (component: string) => ({
  "app.kubernetes.io/component": component,
  "helm.sh/chart": "gatelodge-0.0.0",
});
const deployment = (component: string, ready = 1, replicas = 1) => ({
  metadata: { name: `gatelodge-${component}`, labels: labels(component), generation: 1 },
  spec: {
    replicas,
    template: {
      spec: {
        containers: [
          {
            name: component,
            volumeMounts: (VOLUMES[component] ?? []).map((one) => ({
              name: (one as { name: string }).name,
            })),
          },
        ],
        volumes: VOLUMES[component] ?? [],
      },
    },
  },
  status: { readyReplicas: ready, updatedReplicas: replicas, observedGeneration: 1 },
});
const pod = (component: string, status: object = { ready: true, state: { running: {} } }) => ({
  metadata: { name: component, uid: component, labels: labels(component) },
  status: { containerStatuses: [{ name: component, ...status }] },
});
const COMPONENTS = Object.keys(VOLUMES);
const stamp = (ago = 0) => new Date(Date.now() - ago).toISOString();
const loaded = (file: string, at = ends) =>
  `${stamp()} {"event":"certificate.loaded","file":"${file}","expiresAt":"${new Date(at).toISOString()}"}\n`;
const answered = (portal = "allow") =>
  `${stamp()} {"started":true}\n${stamp()} {"policyAnswers":{"portal":"${portal}","refused":"deny"}}\n`;

function healthy(): Partial<Cluster> {
  const certificate = Buffer.from(pem).toString("base64");
  return {
    logs: {
      "edge/edge": loaded("public") + loaded("client") + loaded("service-ca"),
      "iam/iam": loaded("client") + loaded("service-ca") + answered(),
      "worker/worker": loaded("database-ca"),
    },
    objects: {
      "configmap gatelodge-config": {
        metadata: { labels: { "helm.sh/chart": "gatelodge-0.0.0" } },
        data: {
          "iam.json": JSON.stringify({
            policyVersion: "r1",
            issuer: `https://${HOSTS[0]}`,
            loginOrigin: `https://${HOSTS[1]}`,
            adminOrigin: `https://${HOSTS[2]}`,
            clients: [
              { clientId: "wiki", serviceIdentity: "wiki" },
              { clientId: "old", serviceIdentity: "old", state: "removed" },
            ],
          }),
          "applications.json": "[]",
        },
      },
      deployments: { items: COMPONENTS.map((one) => deployment(one)) },
      pods: { items: COMPONENTS.map((one) => pod(one)) },
      jobs: { items: [] },
      events: { items: [] },
      ...Object.fromEntries(
        ["public-tls", "gatelodge-edge-tls", "gatelodge-iam-tls", "database-ca"]
          .concat("gatelodge-app-wiki-tls")
          .map((name) => [`secret ${name}`, certificate]),
      ),
    },
  };
}
type Found = { check: string; result: string; blocks: boolean; message: string };
async function statusOf(cluster: Awaited<ReturnType<typeof standIn>>, ...more: string[]) {
  const { code, out, err } = await cluster.ctl("status", "--json", ...more);
  const { findings = [] } = JSON.parse(out) as { findings?: Found[] };
  const bad = findings.filter(({ result }) => result !== "fine");
  return {
    code,
    out: out + err,
    findings,
    bad: bad.map((f) => `${f.result} ${f.check}: ${f.message}`),
  };
}

test("U2-7 a healthy installation is fine, and what only the database knows is not claimed", async () => {
  const cluster = await standIn(healthy());
  const { code, bad, findings } = await statusOf(cluster);
  expect([code, bad.length], bad.join("\n")).toEqual([0, 2]);
  expect(bad.every((line) => /^cannot tell (Database|Applications): /.test(line))).toBeTrue();
  expect(findings.some(({ message }) => message.includes("old"))).toBeFalse();
  // It starts nothing, changes nothing, and never asks for a key.
  const calls = await cluster.calls();
  expect(calls.filter((call) => /create|delete|patch|exec/.test(call))).toEqual([]);
  expect(calls.filter((call) => /tls\.key|get secrets?\b.*-o json/.test(call))).toEqual([]);
});

test("U2-7 with --database a job of another name answers, also while the operator is in use", async () => {
  const wiki: ApplicationAnswer = {
    ...{ clientId: "wiki", settings: "enabled", database: "enabled", changes: [] },
    ...{ openSessions: 0, grants: 0 },
  };
  const job = { metadata: { name: "sso-operator", uid: "9" } };
  const cluster = await standIn({ ...healthy(), applications: [wiki], job, failed: 2 });
  const { code, bad } = await statusOf(cluster, "--database");
  expect([code, bad.length, bad[0]?.includes("2 never reached")]).toEqual([1, 1, true]);
  expect((await cluster.state()).job).toEqual(job);
  await cluster.change({ forbidden: ["status"] });
  const blind = await statusOf(cluster, "--database");
  expect([blind.code, blind.bad.length]).toEqual([3, 1]);
});

test("U2-7 it works while sign-in and the policy service are down, and says so", async () => {
  const start = healthy();
  const crash = {
    ready: false,
    state: { waiting: { reason: "CrashLoopBackOff", message: PERSON } },
  };
  const cluster = await standIn({
    ...start,
    objects: {
      ...start.objects,
      deployments: {
        items: COMPONENTS.map((one) =>
          one === "cerbos" ? deployment(one, 0, 0) : deployment(one, one === "iam" ? 0 : 1),
        ),
      },
      pods: {
        items: COMPONENTS.filter((one) => one !== "cerbos").map((one) =>
          pod(one, one === "iam" ? crash : undefined),
        ),
      },
    },
  });
  const { code, bad, out } = await statusOf(cluster);
  expect(code).toBe(1);
  const text = bad.join("\n");
  expect(text).toContain("it is not ready (CrashLoopBackOff), so nobody can sign in");
  expect(text).toContain("it is stopped, so people can sign in, but nothing opens");
  expect(text).toContain("cannot tell Policies");
  expect(out).not.toContain(PERSON);
});

test("U2-7 without a right it cannot tell, and names nobody", async () => {
  const cluster = await standIn({
    ...healthy(),
    forbidden: ["deployments", "secret", "configmap", "jobs", "pods"].map((kind) => `get ${kind}`),
  });
  const { code, findings, out } = await statusOf(cluster);
  expect(code).toBe(3);
  expect(findings.filter(({ result }) => result === "fine")).toEqual([]);
  expect(out).not.toContain('User "');
});

/** Facts with one public certificate, at some day after it was made. */
const certain = (day: number, log: string, found = pem): Facts => {
  const deployments = [deployment("edge")] as unknown as Deployment[];
  const [first] = certificateUses("gatelodge", deployments);
  if (!first) throw new Error("no certificate");
  return {
    now: Date.now() + day * DAY,
    target: { namespace: "sso", release: "gatelodge" },
    installed: {
      found: {
        settings: {} as never,
        iam: { loginOrigin: `https://${HOSTS[1]}` },
        applications: [],
        chart: "",
      },
    },
    deployments: { found: deployments },
    pods: { found: [] },
    jobs: { found: [] },
    issued: { found: [] },
    certificates: [{ ...first, pem: { found } }],
    logs: [{ component: "edge", container: "edge", lines: { found: linesOf(log) } }],
  };
};
const judged = (...args: Parameters<typeof certain>) =>
  judgeCertificates(certain(...args)).map(
    ({ result, blocks, message, unproven }) =>
      `${result}${blocks ? "" : ", advice"}: ${message}${unproven ? ` / ${unproven}` : ""}`,
  );

test("U2-7 the dates come from the certificate, and whether it is used from the log", () => {
  expect(judged(0, loaded("public"))).toEqual([
    expect.stringMatching(/^fine: public-tls \(edge\) is valid until \S+ \d\d:\d\d UTC$/),
  ]);
  // Not seen is not fine.
  expect(judged(0, "")[0]).toMatch(/^fine: .* \/ that edge already uses it$/);
  expect(judged(65, loaded("public"))[0]).toMatch(/^wrong, advice: public-tls .* ends in 2\d days/);
  expect(judged(91, loaded("public"))[0]).toMatch(/^wrong: .* ended on/);
  expect(judged(-1, loaded("public"))[0]).toMatch(/^wrong: .* is not valid yet/);
  expect(judged(0, loaded("public"), "nothing")[0]).toMatch(/^wrong: .* can't be read/);
  expect(judged(0, loaded("public", ends - 5 * DAY))[0]).toMatch(
    /^wrong, advice: edge does not use/,
  );
  expect(judged(6, loaded("public", Date.now() + 5 * DAY))[0]).toMatch(/^wrong: edge still uses/);
  // The line from the start can be gone, but the warning comes daily.
  expect(judged(0, loaded("public").replace("loaded", "expiring"))[0]).not.toContain(" / ");
  const rejected = (ago: number) =>
    `${stamp(ago)} {"event":"certificate.rejected","file":"public","reason":"names"}\n`;
  const before = loaded("public").replace(/^\S+/, stamp(9 * 3_600_000));
  expect(judged(0, before + rejected(0))[0]).toMatch(/^wrong: edge does not take new files/);
  expect(judged(0, before + rejected(8 * 3_600_000))[0]).toMatch(/^fine/);
});

test("U2-7 what cert-manager renews is late only by its own date, or once it failed", () => {
  const at = (day: number, status: object, authority: object = status, entry = "tls.crt") => {
    const facts = certain(day, loaded("public"));
    const [first] = facts.certificates;
    if (!first) throw new Error("no certificate");
    Object.assign(first, { entry });
    if (entry === "ca.crt") for (const use of first.uses) use.file = "public";
    const labels = { "app.kubernetes.io/instance": "gatelodge" };
    facts.issued = {
      found: [
        { metadata: {}, spec: { secretName: "public-tls" }, status },
        { metadata: { labels }, spec: { secretName: "ca", isCA: true }, status: authority },
      ],
    };
    const [one] = judgeCertificates(facts);
    return `${one?.result}${one?.blocks ? "" : ", advice"}: ${one?.message} ${one?.unproven ?? ""}`;
  };
  const due = (day: number) => ({
    renewalTime: new Date(Date.now() + day * DAY).toISOString(),
    conditions: [{ type: "Ready", status: "True" }],
  });
  expect(at(65, due(80))).toMatch(/^fine/);
  expect(at(50, due(40))).toMatch(/^wrong, advice: .* should have renewed/);
  expect(at(10, { ...due(80), failedIssuanceAttempts: 1 })).toMatch(/^wrong, advice: .* could not/);
  // A date that this certificate does not live to see says nothing about it.
  expect(at(10, due(95))).toMatch(/^fine: .* does not fit/);
  expect(at(89, due(95))).toMatch(/^wrong, advice: .* does not fit/);
  expect(at(89, { renewalTime: new Date(ends).toISOString() })).toMatch(/^wrong, advice/);
  // Without its date nobody promises anything, so a third counts.
  expect(at(65, {})).toMatch(/^wrong, advice: .* ends in 2\d days/);
  expect(at(91, due(95))).toMatch(/^wrong: .* ended on/);
  // The CA beside a certificate changes only together with it.
  expect(at(65, due(80), due(85), "ca.crt")).toMatch(/^fine/);
  expect(at(65, due(80), due(60), "ca.crt")).toMatch(/^wrong, advice/);
  expect(at(65, due(95), due(85), "ca.crt")).toMatch(/^wrong, advice/);
});

test("U2-7 the share that counts as late is the one of the services", () => {
  // A renewal at exactly a third is on time.
  expect(judged(60, loaded("public"))[0]).toMatch(/^fine/);
  expect(judged(60.4, loaded("public"))[0]).toMatch(/^wrong, advice/);
  const hosts = [...HOSTS];
  const start = ends - 90 * DAY;
  expect(judgeCertificate("x", pem, hosts, start + 60.05 * DAY).result).toBe("fine");
  expect(judgeCertificate("x", pem, hosts, start + 60.4 * DAY).result).toBe("wrong");
});

test("U2-7 the advice fits what each service does by itself", () => {
  const advise = (component: string, container: string, minutes?: string) => {
    const facts = certain(0, "");
    const [first] = facts.certificates;
    if (!first || !("found" in facts.deployments)) throw new Error("no certificate");
    first.uses = [{ component, container, file: "client" }] as typeof first.uses;
    const env =
      minutes === undefined ? [] : [{ name: "SSO_CERTIFICATE_RESTART_MINUTES", value: minutes }];
    facts.deployments.found = [
      {
        metadata: { name: `gatelodge-${component}`, labels: labels(component) },
        spec: { template: { spec: { containers: [{ name: container, env }] } } },
      },
    ];
    const line = loaded("client", ends - 5 * DAY);
    facts.logs = [{ component, container, lines: { found: linesOf(line) } }] as typeof facts.logs;
    return judgeCertificates(facts)[0]?.fix?.next ?? "";
  };
  expect(advise("worker", "worker", "45")).toMatch(/^Wait: it starts again by itself.* 45 minutes/);
  expect(advise("worker", "worker")).toMatch(/^It does not restart by itself.*rollout restart/);
  for (const nginx of [advise("edge", "edge"), advise("iam", "proxy", "45")])
    expect(nginx).toMatch(/^Wait: it takes them without a restart/);
});

test("U2-7 a CA that the database's own certificate does not come from is named so", () => {
  const facts = certain(0, "");
  const [first] = facts.certificates;
  if (first) first.uses = [{ component: "worker", container: "worker", file: "database-ca" }];
  const line = `${stamp()} {"event":"certificate.rejected","file":"database-ca","reason":"chain"}`;
  facts.logs = [{ component: "worker", container: "worker", lines: { found: linesOf(line) } }];
  expect(judgeCertificates(facts)[0]?.message).toContain(
    "the database has a certificate from another CA",
  );
});

test("U2-7 an object that is not what it should be is not seen", async () => {
  const start = healthy();
  const config = (iam: object) => ({
    metadata: {},
    data: { "iam.json": JSON.stringify(iam), "applications.json": "[]" },
  });
  for (const [name, object] of [
    ["configmap gatelodge-config", config({ clients: null })],
    ["configmap gatelodge-config", { metadata: null }],
    ["deployments", { items: [{ metadata: { name: "x", labels: labels("iam") } }] }],
    ["deployments", { items: [null] }],
    ["pods", { items: [{ status: {} }] }],
    ["jobs", { items: [{ metadata: null }] }],
  ] as const) {
    const cluster = await standIn({ ...start, objects: { ...start.objects, [name]: object } });
    for (const command of ["status", "diagnose"]) {
      const { code, out, err } = await cluster.ctl(command);
      expect(code, `${command} ${name}: ${out}${err}`).toBe(3);
      expect(out + err).not.toMatch(/undefined|null|not an object/);
      expect(out).toContain("can't be read");
    }
  }
}, 20_000);

test("U2-7 the worst answer of any login service counts, and what can't be read is not fine", () => {
  const judge = (...logs: string[]) => {
    const facts = certain(0, "");
    facts.logs = logs.map((text) => ({
      ...{ component: "iam", container: "iam" },
      lines: { found: linesOf(text) },
    }));
    const { result, blocks } = judgePolicies(facts);
    return `${result}${blocks ? "" : ", advice"}`;
  };
  const line = (more: object) => `${stamp()} ${JSON.stringify(more)}\n`;
  const good = answered();
  expect(judge(good, good)).toBe("fine");
  expect(judge(good, answered("unavailable"))).toBe("wrong");
  expect(judge(good, "")).toBe("cannot tell, advice");
  const granted = { portal: "allow", granted: "deny", refused: "deny" };
  expect(judge(line({ policyAnswers: granted, warnings: ["words"] }))).toBe("wrong, advice");
  for (const policyAnswers of [null, {}, "x"])
    expect(judge(line({ policyAnswers })), String(policyAnswers)).toBe("cannot tell");
  const blind = certain(0, "");
  blind.pods = { denied: "no right" };
  expect(judgePolicies(blind)).toMatchObject({ result: "cannot tell", message: "no right" });
});

test("U2-7 without the settings nobody knows which hosts a certificate has to have", async () => {
  const cluster = await standIn({ ...healthy(), forbidden: ["get configmap"] });
  const { findings } = await statusOf(cluster);
  const found = findings.find(({ message }) => message.startsWith("public-tls"));
  expect(found?.result).toBe("cannot tell");
});

test("U2-7 an answer that is cut off is not seen", async () => {
  for (const kind of ["pods", "deployments", "configmap", "jobs"])
    for (const stdout of ['{"items":[', "{}"]) {
      // An object without anything in it is one, just not a list.
      if (kind === "configmap" && stdout === "{}") continue;
      const cluster = await standIn({ ...healthy(), odd: [{ when: `get ${kind}`, stdout }] });
      const { code, out, err } = await cluster.ctl("status");
      expect(code, `${kind} ${stdout}: ${out}${err}`).toBe(3);
      expect(out).toContain("can't be read");
      expect(out + err).not.toMatch(/JSON|undefined|does not run|not installed/);
    }
});

test("U2-7 a Secret without the entry is missing it, and is not broken", () => {
  const facts = certain(0, "");
  const [first] = facts.certificates;
  if (first) first.pem = { missing: true };
  expect(judgeCertificates(facts)[0]?.message).toContain("is missing");
  expect(entryOnly("tls.crt")).not.toContain("{{index");
});

test("U2-7 a diagnosis blames nothing that has only not finished, or is over", async () => {
  const start = healthy();
  const at = async (name: string, status: object, more: object = {}) => {
    const cluster = await standIn({
      ...start,
      objects: {
        ...start.objects,
        deployments: { items: COMPONENTS.map((one) => deployment(one, one === name ? 0 : 1)) },
        pods: {
          items: COMPONENTS.map((one) =>
            one === name ? { ...pod(one), status, spec: { nodeName: "n1" } } : pod(one),
          ),
        },
        ...more,
      },
    });
    return (await cluster.ctl("diagnose")).out;
  };
  const waiting = (name: string, reason: string) => [
    { name, ready: false, restartCount: 0, state: { waiting: { reason } } },
  ];
  const check = (state: object, restartCount = 0) => ({
    initContainerStatuses: [{ name: "check", ready: false, restartCount, state }],
    containerStatuses: waiting("cerbos", "PodInitializing"),
  });
  expect(await at("cerbos", check({ running: {} }))).not.toContain("policy files are refused");
  const refused = await at("cerbos", check({ waiting: { reason: "CrashLoopBackOff" } }, 2));
  // The cause comes before what follows from it.
  expect(refused).toMatch(/^1\. .*policy files are refused[\s\S]*2\. .*it is not ready/);
  const events = {
    items: ["FailedScheduling", "FailedMount"].map((reason) => ({
      ...{ reason, message: 'secret "public-tls" not found' },
      involvedObject: { name: "iam" },
    })),
  };
  const image = { containerStatuses: waiting("iam", "ImagePullBackOff") };
  expect(await at("iam", image, { events })).toMatch(/^1\. Images: /);
});

test("U2-7 a diagnosis names every right that it lacks", async () => {
  for (const kind of ["pods", "events", "service", "configmap"]) {
    const cluster = await standIn({ ...healthy(), forbidden: [`get ${kind}`] });
    const { code, out } = await cluster.ctl("diagnose");
    expect(code, `${kind}: ${out}`).toBe(3);
    expect(out).toMatch(/^Not seen: .*Forbidden/m);
    expect(out).not.toContain("does not run");
  }
});

test("U2-7 of several CAs the one that lasts longest counts, as for the services", async () => {
  const file = join(await scratch(), "short.crt");
  Bun.spawnSync([
    ...["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
    ...["-nodes", "-days", "1", "-subj", "/CN=short", "-keyout", "/dev/null", "-out", file],
  ]);
  const facts = certain(2, loaded("database-ca"), `${await Bun.file(file).text()}${pem}`);
  const [first] = facts.certificates;
  if (!first) throw new Error("no certificate");
  Object.assign(first, { entry: "ca.crt" });
  for (const use of first.uses) use.file = "database-ca";
  expect(judgeCertificates(facts)).toEqual([expect.objectContaining({ result: "fine" })]);
});

test("U2-7 a certificate for other names than the hosts is wrong", () => {
  const facts = certain(0, loaded("public"));
  if ("found" in facts.installed) facts.installed.found.iam.issuer = "https://new.example.test";
  expect(judgeCertificates(facts)[0]).toMatchObject({ result: "wrong", blocks: true });
});

test("U2-7 whatever is off is named, whichever side turned it off", async () => {
  const start = healthy();
  const name = "configmap gatelodge-config";
  const config = start.objects?.[name] as { data: Record<string, string> };
  const iam = JSON.parse(config.data["iam.json"] ?? "");
  iam.clients[0].state = "disabled";
  const data = { ...config.data, "iam.json": JSON.stringify(iam) };
  const wiki = (database: string) =>
    ({
      ...{ clientId: "wiki", settings: "disabled", database, changes: [] },
      ...{ openSessions: 0, grants: 0 },
    }) as ApplicationAnswer;
  const objects = { ...start.objects, [name]: { ...config, data } };
  const cluster = await standIn({ ...start, objects, applications: [wiki("enabled")] });
  const byFile = "wiki is off, because its file says disabled";
  for (const more of [[], ["--database"]]) {
    const { code, findings } = await statusOf(cluster, ...more);
    expect(code).toBe(0);
    const [found, ...others] = findings.filter(({ message }) => message.includes(byFile));
    expect([found?.result, others.length]).toEqual(["fine", 0]);
  }
  await cluster.change({ applications: [wiki("disabled")] });
  const { findings } = await statusOf(cluster, "--database");
  expect(findings.map(({ message }) => message).join("\n")).toMatch(
    /wiki is off in the database too, because the operator disabled it/,
  );
});

test("U2-7 nobody is told to correct an application that is off on purpose", () => {
  const facts = certain(0, "");
  const line = (reason: string) => `${stamp()} {"signInRefused":"${reason}","client":"wiki"}\n`;
  const of = (state: "enabled" | "disabled" | "removed", reason: string) => {
    if ("found" in facts.installed)
      facts.installed.found.iam.clients = [{ clientId: "wiki", serviceIdentity: "wiki", state }];
    facts.logs = [{ component: "iam", container: "iam", lines: { found: linesOf(line(reason)) } }];
    return refusedSignIns(facts).map(({ fix }) => fix?.next ?? "");
  };
  expect(of("removed", "application_not_open")).toEqual([]);
  expect(of("removed", "missing_nonce")).toEqual([]);
  expect(of("disabled", "application_not_open")).toEqual([]);
  expect(of("enabled", "missing_nonce")).toEqual([expect.stringContaining("correct")]);
  // Only the database knows whether the operator closed it.
  const [unknown = ""] = of("enabled", "application_not_open");
  expect(unknown).toMatch(/"ssoctl app plan" .*on purpose/);
  expect(unknown).not.toContain("correct");
});

test("U2-7 a diagnosis that finds nothing says what it did not try", async () => {
  const { code, out } = await (await standIn(healthy())).ctl("diagnose");
  expect(code, out).toBe(0);
  expect(out).toMatch(/^Not tried: .*passwords.*"ssoctl preflight --context=test -n gatelodge"/m);
});

test("U2-7 a stopped policy service leads to its own part of the guide", () => {
  const facts = certain(0, "");
  facts.deployments = {
    found: ["cerbos", "iam"].map((one) => deployment(one, 0, 0)) as unknown as Deployment[],
  };
  const of = (check: string) => judgeWorkloads(facts).find((one) => one.check.includes(check));
  expect(of("cerbos")?.fix?.docs).toEndWith("troubleshooting.md#the-policy-service-is-unavailable");
  expect(of("iam")?.fix?.docs).toEndWith("backup-restore.md#restore");
});

test("U1-4 a refused password may be a role that nobody made", () => {
  const said = explainConnection({ errno: "28P01", code: "ERR_POSTGRES_SERVER_ERROR" });
  expect(said).toBe(
    "the password is not the one in the database, or the role is missing: was roles.sql run?",
  );
  const none = { events: { denied: "" }, service: { denied: "" } };
  const text = { found: "password authentication failed" };
  const end = { component: "worker", container: "worker", failed: true, text } as const;
  expect(explain(certain(0, ""), { ...none, ends: [end] })[0]?.message).toContain(
    "role is missing",
  );
});

test("U2-7 it names what the settings and the database disagree about", () => {
  const judge = (settings: string | null, database: string | null, changed = false) =>
    judgeApplications([
      {
        ...{ clientId: "wiki", settings, database, openSessions: 0, grants: 0 },
        changes: changed ? [{ what: "a name", refused: false }] : [],
      } as ApplicationAnswer,
    ]).map(({ result, blocks }) => `${result}${blocks ? "" : ", advice"}`);
  expect(judge("enabled", "enabled")).toEqual(["fine"]);
  expect(judge("disabled", "enabled")).toEqual(["fine"]);
  expect(judge("removed", "removed")).toEqual(["fine"]);
  expect(judge(null, "removed")).toEqual(["fine"]);
  expect(judge("enabled", "disabled")).toEqual(["wrong, advice"]);
  for (const [settings, database, changed] of [
    [null, "enabled", false],
    ["removed", "enabled", false],
    ["enabled", "removed", false],
    ["enabled", null, false],
    ["enabled", "enabled", true],
  ] as const)
    expect(judge(settings, database, changed), `${settings} ${database}`).toEqual(["wrong"]);
  const [first] = judgeDatabase({ version: 1, command: "status", result: "done" }, 0);
  expect(first?.result).toBe("cannot tell");
});

test("U2-7 a diagnosis begins with the cause and shows nothing of a log", async () => {
  const start = healthy();
  const secretText = "hunter2-canary";
  const crash = {
    ready: false,
    restartCount: 3,
    state: { waiting: { reason: "CrashLoopBackOff" } },
  };
  const stuck = { ready: false, state: { waiting: { reason: "ContainerCreating" } } };
  const cluster = await standIn({
    ...start,
    logs: {
      ...start.logs,
      "worker/worker/previous": `connect ECONNREFUSED postgres ${secretText} ${PERSON}\n`,
    },
    objects: {
      ...start.objects,
      deployments: {
        items: COMPONENTS.map((one) => deployment(one, ["worker", "edge"].includes(one) ? 0 : 1)),
      },
      pods: { items: COMPONENTS.map((one) => pod(one, { worker: crash, edge: stuck }[one])) },
      events: {
        items: [
          {
            reason: "FailedMount",
            message: `MountVolume.SetUp failed: secret "public-tls" not found ${secretText}`,
            involvedObject: { name: "edge" },
          },
          {
            reason: "FailedMount",
            message: 'secret "long-gone" not found',
            involvedObject: { name: "edge-before" },
          },
        ],
      },
    },
  });
  const { code, out, err } = await cluster.ctl("diagnose");
  expect(code, out).toBe(1);
  const at = (text: string) => out.indexOf(text);
  expect(out).toMatch(/^1\. Secrets: public-tls is missing/);
  expect(at("does not reach the database")).toBeGreaterThan(at("public-tls is missing"));
  expect(at("Worker: it is not ready")).toBeGreaterThan(at("does not reach the database"));
  expect(out).toMatch(/Next: [\s\S]*Read: docs\//);
  for (const hidden of [secretText, PERSON, "long-gone", "ECONNREFUSED", "MountVolume"])
    expect(out + err).not.toContain(hidden);
  expect((await cluster.calls()).filter((call) => /create|exec|delete/.test(call))).toEqual([]);
});

test("U2-7 a diagnosis finds nothing in a healthy installation, and says what it left out", async () => {
  const start = healthy();
  // From the installation, when the pod waited for cert-manager. It starts long since.
  const event = {
    reason: "FailedMount",
    message: 'secret "public-tls" not found',
    involvedObject: { name: "edge" },
  };
  const cluster = await standIn({
    ...start,
    objects: { ...start.objects, events: { items: [event] } },
  });
  const { code, out } = await cluster.ctl("diagnose");
  expect([code, out.includes("Nothing wrong was found")], out).toEqual([0, true]);
  expect(out).toContain("status --database");
  const empty = await standIn();
  const missing = await empty.ctl("diagnose");
  expect([missing.code, /^1\. Installation: there is no/.test(missing.out)]).toEqual([1, true]);
});

test("U2-7 causes are in order, each once, and warnings come last", () => {
  const one = (cause: Parameters<typeof to>[0], blocks = true) =>
    wrong(cause, "x", { blocks, ...to(cause, "", "") });
  const sorted = sort([
    fine("a", ""),
    one("start", false),
    one("policies"),
    one("database"),
    one("policies"),
    one("installation"),
  ]);
  expect(sorted.map(({ check }) => check)).toEqual([
    "installation",
    "database",
    "policies",
    "start",
  ]);
});

test("U2-7 refused sign-ins are counted by fixed reasons and known applications only", () => {
  const facts = certain(0, "");
  if ("found" in facts.installed)
    facts.installed.found.iam.clients = [{ clientId: "wiki", serviceIdentity: "wiki" }];
  const line = (reason: string, client: string) =>
    `${stamp()} {"signInRefused":"${reason}","client":"${client}"}\n`;
  const text =
    line("missing_nonce", "wiki").repeat(2) + line("missing_nonce", PERSON) + line(PERSON, "wiki");
  facts.logs = [{ component: "iam", container: "iam", lines: { found: linesOf(text) } }];
  expect(refusedSignIns(facts).map(({ message }) => message)).toEqual([
    "wiki: missing_nonce, at least 2 times since yesterday",
  ]);
  const nothing = { events: { denied: "" }, service: { denied: "" }, ends: [] };
  expect(explain(facts, nothing)).toEqual([]);
});
