// What the chart produces, without a cluster.
import { afterAll, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { REFUSED_NAMES } from "../../apps/iam/src/claims.ts";
import { parseConfig } from "../../apps/iam/src/config.ts";
import { readPolicies } from "../../apps/iam/src/policy-package.ts";
import { checkCatalog } from "../../apps/iam/src/registry.ts";
import { ROOT, run } from "../integration/stack.ts";
import { CHART, HELM, helm, helmCommand, VALUES } from "./helm.ts";

interface Container {
  name: string;
  image: string;
  securityContext: object;
  resources: { requests?: object };
  args?: string[];
  command?: string[];
  env?: unknown[];
  restartPolicy?: string;
  volumeMounts?: { name: string; mountPath: string; subPath?: string; readOnly?: boolean }[];
}
interface PodSpec {
  containers: Container[];
  initContainers?: Container[];
  securityContext: object;
  volumes: {
    name: string;
    configMap?: { name: string };
    emptyDir?: { medium?: string; sizeLimit?: string };
  }[];
}
interface Resource {
  kind: string;
  metadata: { name: string; annotations?: Record<string, string> };
  data?: Record<string, string>;
  binaryData?: Record<string, string>;
  /** A ConfigMap has none. */
  spec?: Record<string, unknown> & { template?: { spec: PodSpec } };
}
const work = await mkdtemp(join(tmpdir(), "sso-chart-"));
afterAll(() => rm(work, { recursive: true, force: true }));

async function template(...args: string[]) {
  const command = ["template", "gatelodge", CHART, "-n", "sso", "-f", VALUES, ...args];
  const { code, stdout, stderr } = await helm(...command);
  if (code !== 0) throw new Error(stderr);
  return stdout;
}
const parse = (text: string) =>
  text
    .split(/^---$/m)
    .map((part) => Bun.YAML.parse(part) as Resource | null)
    .filter((resource) => resource !== null);
const text = await template();
const resources = parse(text);
test("R01 a stopped installation runs nothing that anyone can reach", async () => {
  const stopped = parse(await template("--set", "stopped=true"));
  const count = (name: string, from: Resource[]) => find("Deployment", name, from).spec?.replicas;
  for (const name of ["edge", "iam", "worker", "hydra"])
    expect([count(name, resources), count(name, stopped)], name).toEqual([1, 0]);
  // The checks and migrations still run. Registering applications needs the issuer.
  const jobs = stopped.filter(({ kind }) => kind === "Job").map(({ metadata }) => metadata.name);
  expect(jobs.sort()).toEqual(
    ["migrate-hydra", "migrate-iam", "policy-check"].map((name) => `gatelodge-${name}`),
  );
});

const find = (kind: string, name: string, from = resources) => {
  const found = from.find((r) => r.kind === kind && r.metadata.name === `gatelodge-${name}`);
  if (!found) throw new Error(`no ${kind} ${name}`);
  return found;
};
const podOf = (resource: Resource): PodSpec | undefined => {
  const job = resource.spec?.jobTemplate as Pick<Resource, "spec"> | undefined;
  return (job?.spec ?? resource.spec)?.template?.spec;
};
const pods = resources.flatMap((resource) => {
  const spec = podOf(resource);
  return spec ? [{ name: resource.metadata.name.replace("gatelodge-", ""), spec }] : [];
});

test("D01 the chart passes strict linting", async () => {
  const { code, stdout } = await helm("lint", "--strict", CHART, "-f", VALUES);
  expect(code, stdout).toBe(0);
});

test("D01 rendering is repeatable and contains no secret", async () => {
  expect(await template()).toBe(text);
  expect(resources.filter((r) => r.kind === "Secret")).toEqual([]);
  expect(text).not.toContain("local-plaintext");
  expect(text).toContain("sslmode=verify-full");
});

test("D01 every pod is confined and every image has a digest", () => {
  expect(pods.map((pod) => pod.name).sort()).toEqual([
    ...["cerbos", "edge", "hydra", "iam", "migrate-hydra", "migrate-iam"],
    ...["operator", "policy-check", "provision", "worker"],
  ]);
  for (const { name, spec } of pods) {
    expect(spec, name).toMatchObject({
      automountServiceAccountToken: false,
      enableServiceLinks: false,
      securityContext: {
        runAsNonRoot: true,
        runAsUser: 65532,
        seccompProfile: { type: "RuntimeDefault" },
      },
    });
    for (const container of [...(spec.initContainers ?? []), ...spec.containers]) {
      expect(container, name).toMatchObject({
        securityContext: {
          allowPrivilegeEscalation: false,
          readOnlyRootFilesystem: true,
          capabilities: { drop: ["ALL"] },
        },
        resources: { requests: { cpu: expect.anything(), memory: expect.anything() } },
      });
      expect(container.image, name).toMatch(/@sha256:[0-9a-f]{64}$/);
    }
  }
});

test("D01 third-party images are the ones the other suites test", async () => {
  const compose = await Bun.file(join(ROOT, "deploy/dev/compose.yml")).text();
  const values = Bun.YAML.parse(
    await Bun.file(join(ROOT, "deploy/helm/gatelodge/values.yaml")).text(),
  ) as { images: Record<string, string> };
  for (const image of Object.values(values.images))
    expect(compose).toContain(image.replace(/^docker\.io\/(library\/)?/, ""));
});

test("D01 each password and key is mounted only where it is used", () => {
  const holders = (needle: string) =>
    pods.filter(({ spec }) => JSON.stringify(spec).includes(needle)).map((pod) => pod.name);
  expect(holders('"iam-operator"')).toEqual(["operator"]);
  expect(holders('"iam-runtime"')).toEqual(["iam"]);
  expect(holders('"iam-worker"')).toEqual(["worker"]);
  expect(holders('"iam-migrate"')).toEqual(["migrate-iam"]);
  expect(holders('"hydra-system"')).toEqual(["hydra"]);
  expect(holders('"gatelodge-clients"').sort()).toEqual(["iam", "provision"]);
  expect(holders('"password-key"')).toEqual([]);
});

test("D01 the service accepts the configuration built from the values", async () => {
  const { data = {} } = find("ConfigMap", "config");
  const config = parseConfig(JSON.parse(data["iam.json"] ?? ""));
  expect(config).toMatchObject({
    rpId: "id.example.test",
    database: { user: "iam_runtime", tls: { mode: "verify" } },
    clients: [{ clientId: "demo", serviceIdentity: "demo" }],
  });
  expect(config.passwords).toBeUndefined();
  const catalog = JSON.parse(data["applications.json"] ?? "") as { clientId: string }[];
  expect(catalog.map((entry) => entry.clientId)).toEqual(["admin", "demo"]);
  const passwords = parse(await template("--set", "passwords.enabled=true"));
  const turnedOn = find("ConfigMap", "config", passwords).data?.["iam.json"] ?? "";
  expect(parseConfig(JSON.parse(turnedOn)).passwords).toBeDefined();
  expect(JSON.stringify(find("Deployment", "iam", passwords))).toContain('"password-key"');
});

const revisionIn = async (folder: string) => (await readPolicies(join(ROOT, folder))).revision;
const RELEASED = await revisionIn("policies");
const RECOVERY = await revisionIn("recovery-policies");
const configOf = (from: Resource[]) =>
  parseConfig(JSON.parse(find("ConfigMap", "config", from).data?.["iam.json"] ?? ""));
const container = (spec: PodSpec | undefined, name: string) => {
  const found = [...(spec?.initContainers ?? []), ...(spec?.containers ?? [])].find(
    (one) => one.name === name,
  );
  if (!found) throw new Error(`no container ${name}`);
  return found;
};
const mounted = (from: Container, volume: string) =>
  from.volumeMounts?.filter(({ name }) => name === volume);
/** Files one by one, because the service refuses the links in a whole ConfigMap. */
const oneByOne = (folder: string, names: string[]) =>
  names.map((name) => ({
    ...{ name: "policies", mountPath: `${folder}/${name}` },
    ...{ subPath: name, readOnly: true },
  }));

test("D01 the login service gets the reviewed files and the catalog", async () => {
  const { data = {} } = find("ConfigMap", "policies");
  const policies = join(work, "policies");
  for (const [name, content] of Object.entries(data))
    await Bun.write(join(policies, name), content);
  expect(await readPolicies(policies)).toEqual(await readPolicies(join(ROOT, "policies")));
  const spec = podOf(find("Deployment", "iam"));
  expect(mounted(container(spec, "iam"), "policies")).toEqual(
    oneByOne("/run/sso/policies", Object.keys(data).sort()),
  );
  const { policyService, policyVersion } = configOf(resources);
  expect(policyVersion).toBe(RELEASED);
  expect(policyService.applications).toBe("/run/sso/config/applications.json");
  // The operator registers the applications from the same file.
  for (const pod of [spec, podOf(find("CronJob", "operator"))])
    expect(pod?.volumes.find(({ name }) => name === "config")).toEqual({
      name: "config",
      configMap: {
        name: "gatelodge-config",
        items: ["iam.json", "applications.json"].map((key) => ({ key, path: key })),
      },
    } as never);
});

test("PV9 the policy service starts only with a checked copy", () => {
  const spec = podOf(find("Deployment", "cerbos"));
  const files = Object.keys(find("ConfigMap", "policies").data ?? {}).sort();
  expect(spec?.initContainers?.map(({ name }) => name)).toEqual(["check"]);
  const check = container(spec, "check");
  expect(check.image).toMatch(/^gatelodge@/);
  expect(check.args).toEqual([
    ...["apps/iam/src/policy-tool.ts", "copy", "/files", "/policies"],
    ...[RELEASED, "/catalog/applications.json"],
  ]);
  expect(check.resources).toHaveProperty("limits.memory");
  expect(mounted(check, "policies")).toEqual(oneByOne("/files", files));
  expect(mounted(check, "checked")).toEqual([{ name: "checked", mountPath: "/policies" }]);
  const cerbos = container(spec, "cerbos");
  expect(mounted(cerbos, "policies")).toEqual([]);
  expect(mounted(cerbos, "checked")).toEqual([
    { name: "checked", mountPath: "/policies", readOnly: true },
  ]);
  expect(spec?.volumes.find(({ name }) => name === "checked")?.emptyDir?.sizeLimit).toBeDefined();
});

test("PV9 a job checks the new files before anything changes, and can reach nothing", () => {
  const hooks = resources
    .filter(({ metadata }) => metadata.annotations?.["helm.sh/hook"] === "pre-install,pre-upgrade")
    .map(({ kind, metadata }) => ({
      name: `${kind} ${metadata.name.replace("gatelodge-", "")}`,
      weight: Number(metadata.annotations?.["helm.sh/hook-weight"]),
      deleted: metadata.annotations?.["helm.sh/hook-delete-policy"],
    }));
  for (const { name, deleted } of hooks)
    expect(deleted, name).toBe("before-hook-creation,hook-succeeded");
  const weight = (wanted: string) =>
    hooks.find(({ name }) => name === wanted)?.weight ?? Number.NaN;
  const job = weight("Job policy-check");
  expect(weight("ConfigMap policy-check")).toBeLessThan(job);
  expect(weight("NetworkPolicy policy-check")).toBeLessThan(job);
  expect(job).toBeLessThan(weight("Job migrate-hydra"));
  // An earlier login service may not start again after its own migration, so that one is the last step.
  expect(weight("Job migrate-hydra")).toBeLessThan(weight("Job migrate-iam"));

  const spec = podOf(find("Job", "policy-check"));
  expect([...(spec?.initContainers ?? []), ...(spec?.containers ?? [])].map((c) => c.name)).toEqual(
    ["check", "compile", "cerbos", "settings", "ask"],
  );
  // The new files are not in the cluster yet, so it brings them. The first time nothing is installed.
  for (const { name, configMap, ...other } of spec?.volumes ?? []) {
    if (name === "installed")
      expect(configMap).toEqual({ name: "gatelodge-config", optional: true } as never);
    else if (configMap) expect(configMap.name, name).toBe("gatelodge-policy-check");
    else expect(Object.keys(other), name).toEqual(["emptyDir"]);
  }
  expect(JSON.stringify(spec)).not.toMatch(/secret/i);
  const { data = {} } = find("ConfigMap", "policy-check");
  expect(data).toMatchObject(find("ConfigMap", "policies").data ?? {});
  expect(data["applications.json"]).toBe(find("ConfigMap", "config").data?.["applications.json"]);
  const inPod = container(podOf(find("Deployment", "cerbos")), "check");
  expect(container(spec, "check")).toEqual(inPod);
  expect(container(spec, "cerbos").restartPolicy).toBe("Always");
  for (const name of ["compile", "cerbos"])
    expect(mounted(container(spec, name), "checked")?.[0]?.readOnly, name).toBe(true);
  expect(container(spec, "ask").args?.slice(2)).toEqual([
    ...["http://127.0.0.1:3592", RELEASED, "/catalog/applications.json", "UTC"],
  ]);

  // Policies add up, so every one that selects the pod counts.
  const component = "app.kubernetes.io/component";
  interface Selector {
    matchLabels: Record<string, string>;
    matchExpressions?: { key: string; operator: string; values: string[] }[];
  }
  const applied = resources.filter(({ kind, spec }) => {
    if (kind !== "NetworkPolicy" || !spec) return false;
    const { matchLabels, matchExpressions = [] } = spec.podSelector as Selector;
    const named = matchLabels[component];
    return (
      (named === undefined || named === "policy-check") &&
      matchExpressions.every(
        ({ operator, values }) => values.includes("policy-check") === (operator === "In"),
      )
    );
  });
  expect(applied.map(({ metadata }) => metadata.name).sort()).toEqual([
    "gatelodge-deny",
    "gatelodge-policy-check",
  ]);
  for (const { spec } of applied) {
    expect(spec?.policyTypes).toEqual(["Ingress", "Egress"]);
    expect([spec?.ingress, spec?.egress]).toEqual([undefined, undefined]);
  }
});

const OWN = `office_1_${"0".repeat(64)}`;
const mine = ["--set-string", "policies.files.application\\.yaml=mine"];
test("P07 own files need a version of their own", async () => {
  await expect(template(...mine)).rejects.toThrow("belong to the policies of this project");
  for (const name of [RECOVERY, "R2", "Recovery_x"])
    await expect(template(...mine, "--set", `policies.version=${name}`)).rejects.toThrow(
      "belong to the policies of this project",
    );
  // The login service would accept nobody.
  await expect(template("--set", "policies.version=r2")).rejects.toThrow("have another version");
  const own = parse(await template(...mine, "--set", `policies.version=${OWN}`));
  expect(find("ConfigMap", "policies", own).data).toEqual({ "application.yaml": "mine" });
  expect(configOf(own).policyVersion).toBe(OWN);
  // A name the schema allows, and that the job must not mix up with its own settings.
  const odd = await template(
    ...["--set-string", "policies.files.cerbos\\.yaml=mine"],
    ...["--set", `policies.version=${OWN}`],
  );
  const { data = {} } = find("ConfigMap", "policy-check", parse(odd));
  expect(data["cerbos.yaml"]).toBe("mine");
});

test("PV10 the recovery package replaces everything else, own files included", async () => {
  const recovery = await Bun.file(join(ROOT, "recovery-policies/application.yaml")).text();
  const broken = [...mine, "--set", "policies.version=r1_mistake"];
  for (const values of [[], broken]) {
    const from = parse(await template(...values, "--set", "policies.recovery=true"));
    expect(find("ConfigMap", "policies", from).data).toEqual({ "application.yaml": recovery });
    expect(configOf(from).policyVersion).toBe(RECOVERY);
    for (const [kind, name] of [
      ["Deployment", "cerbos"],
      ["Job", "policy-check"],
    ] as const)
      expect(container(podOf(find(kind, name, from)), "check").args, kind).toContain(RECOVERY);
  }
});

test("P07 both services start again when only a policy or the catalog changes", async () => {
  const sums = async (content: string, label = "Staging") => {
    const from = parse(
      await template(
        ...["--set", `policies.version=${OWN}`],
        ...["--set-string", `policies.files.application\\.yaml=${content}`],
        ...["--set", `applications.demo.resources[0].label=${label}`],
      ),
    );
    return ["iam", "cerbos"].map(
      (name) =>
        (
          find("Deployment", name, from).spec as unknown as {
            template: { metadata: { annotations: Record<string, string> } };
          }
        ).template.metadata.annotations["checksum/config"],
    );
  };
  const all = [await sums("one"), await sums("two"), await sums("one", "Stage")];
  for (const i of [0, 1]) expect(new Set(all.map((sum) => sum[i])).size).toBe(3);
});

test("D01 a package holds the policies themselves and no tests", async () => {
  const script = `helm package ${CHART} --version 1.2.3 --app-version 1.2.3 -d /tmp >/dev/null
    tar -xzf /tmp/gatelodge-1.2.3.tgz -C /tmp && cd /tmp/gatelodge/files && ls policies recovery-policies && cat policies/application.yaml`;
  const mounts = ["deploy", "policies", "recovery-policies"].flatMap((path) => [
    ...["-v", `${join(ROOT, path)}:/repo/${path}:ro`],
  ]);
  const command = ["docker", "run", "--rm", "--network", "none", ...mounts];
  const { stdout } = await run([...command, "--entrypoint", "sh", HELM, "-c", script]);
  const policy = await Bun.file(join(ROOT, "policies/application.yaml")).text();
  expect(stdout).toBe(
    `policies:\napplication.yaml\nproject.yaml\nrole.yaml\n\nrecovery-policies:\napplication.yaml\n${policy}`,
  );
});

test("U3-2 without metrics there is no port, rule, certificate or listener for them", async () => {
  expect(
    parseConfig(JSON.parse(find("ConfigMap", "config").data?.["iam.json"] ?? "")).metrics,
  ).toBe(true);
  const off = await template("--set", "metrics.enabled=false");
  expect(off).not.toMatch(/8448|3002|metrics/);
  // Turned on without saying for whom lets nobody in.
  const nobody = parse(await template("--set-json", "metrics.from=[]"));
  const rules = (from: Resource[]) =>
    from.filter(({ kind, metadata }) => kind === "NetworkPolicy" && /metrics/.test(metadata.name));
  expect([rules(resources).length, rules(nobody).length]).toEqual([1, 0]);
});

test("D01 certificates name exactly the known workloads", async () => {
  const leaves = resources
    .filter((r) => r.kind === "Certificate" && !r.spec?.isCA)
    .map(({ spec }) => `${spec?.commonName} ${(spec as { usages: string[] }).usages.at(-1)}`);
  expect(leaves.sort()).toEqual([
    "demo client auth",
    "edge client auth",
    "hydra-admin server auth",
    "hydra-provisioner client auth",
    "iam client auth",
    "iam-server server auth",
    "metrics-reader client auth",
    "pdp server auth",
    "revocation-worker client auth",
  ]);
  const own = await template("--set", "certificates.certManager=false");
  expect(own).not.toContain("cert-manager.io");
});

test("U2-8 nginx gets copies in memory, and only its liveness asks for the watcher", () => {
  const proxies = pods.flatMap(({ name, spec }) =>
    spec.containers
      .filter(({ image }) => image.includes("/nginx:"))
      .map((nginx) => ({ name, spec, nginx })),
  );
  expect(proxies.map(({ name }) => name).sort()).toEqual(["cerbos", "edge", "hydra", "iam"]);
  for (const { name, spec, nginx } of proxies) {
    expect(nginx.command, name).toEqual(["sh", "/etc/nginx/certificates.sh", "serve"]);
    const at = (path: string) => nginx.volumeMounts?.find(({ mountPath }) => mountPath === path);
    expect(at("/etc/tls-given")?.readOnly, name).toBe(true);
    const copies = spec.volumes.find((volume) => volume.name === at("/etc/tls")?.name);
    expect(copies?.emptyDir, name).toEqual({ medium: "Memory", sizeLimit: "8Mi" });
    // A whole folder would change under a running nginx, which reads it again with each certificate.
    for (const file of ["conf.d/default.conf", "certificates.sh"])
      expect(at(`/etc/nginx/${file}`)?.subPath, name).toBe(file.replace("conf.d/", ""));
    const { livenessProbe, readinessProbe } = nginx as unknown as Record<string, object>;
    expect(JSON.stringify(livenessProbe), name).toContain('"alive"');
    expect(JSON.stringify(readinessProbe), name).not.toContain("certificates.sh");
  }
});

test("U2-8 only the login service and the worker restart by themselves, unless that is off", async () => {
  const waits = (from: Resource[]) =>
    from.flatMap((resource) =>
      (podOf(resource)?.containers ?? []).flatMap(({ name, env = [] }) =>
        (env as { name: string; value: string }[])
          .filter((one) => one.name === "SSO_CERTIFICATE_RESTART_MINUTES")
          .map(({ value }) => `${name} ${value}`),
      ),
    );
  expect(waits(resources).sort()).toEqual(["iam 30", "worker 30"]);
  expect(waits(parse(await template("--set", "certificates.renewal.restart=false")))).toEqual([]);
  // Nothing would start them again there.
  for (const path of ["deploy/dev/compose.yml", "deploy/evaluate/compose.yml"])
    expect(await Bun.file(join(ROOT, path)).text(), path).not.toContain("CERTIFICATE_RESTART");
});

const application = (serviceIdentity: string) =>
  `applications.x=${JSON.stringify({ serviceIdentity, name: "X", callbacks: ["https://x.example.test/cb"] })}`;
test("D01 a certificate names an identity that looks like a number or a word of YAML", async () => {
  for (const name of ["123", "null", "true"]) {
    const own = parse(await template("--set-json", application(name)));
    expect(find("Certificate", `app-${name}`, own).spec?.commonName).toBe(name);
  }
});

/** Files for Helm in this folder, which the container sees under another name. */
async function filesOf(files: Record<string, string>) {
  const folder = await mkdtemp(join(work, "files-"));
  for (const [name, content] of Object.entries(files)) await Bun.write(join(folder, name), content);
  return (...names: string[]) =>
    run(
      helmCommand(
        ["--network", "none", "-v", `${folder}:/files:ro`],
        [
          ...["template", "gatelodge", CHART, "-n", "sso", "-f", VALUES],
          ...names.flatMap((name) => ["-f", `/files/${name}`]),
        ],
      ),
    );
}
const oneApplication = (id: string, more: object = {}) => {
  const callbacks = [`https://${id}.example.test/cb`];
  return { serviceIdentity: id, name: id, callbacks, ...more };
};
const inFile = (id: string, more?: object) =>
  JSON.stringify({ applications: { [id]: oneApplication(id, more) } });
test("U1-2 each application has a file of its own, in any order", async () => {
  const render = await filesOf({
    "wiki.yaml": inFile("wiki", { nonce: "optional", challenge: "session" }),
    "git.yaml": inFile("git"),
  });
  const [one, other] = await Promise.all([
    render("wiki.yaml", "git.yaml"),
    render("git.yaml", "wiki.yaml"),
  ]);
  expect(one.code, one.stderr).toBe(0);
  expect(one.stdout).toBe(other.stdout);
  const { data = {} } = find("ConfigMap", "config", parse(one.stdout));
  const { clients } = JSON.parse(data["iam.json"] ?? "") as { clients: { clientId: string }[] };
  expect(clients.map(({ clientId }) => clientId)).toEqual(["demo", "git", "wiki"]);
  expect(clients[1]).toEqual({
    clientId: "git",
    serviceIdentity: "git",
    callbacks: ["https://git.example.test/cb"],
  } as never);
  const catalog = JSON.parse(data["applications.json"] ?? "") as Record<string, unknown>[];
  expect(catalog.map(({ clientId, nonce, challenge }) => [clientId, nonce, challenge])).toEqual([
    ["admin", undefined, undefined],
    ["demo", undefined, undefined],
    ["git", undefined, undefined],
    ["wiki", "optional", "session"],
  ]);
});

test("U1-2 a list of applications is refused with an example of the map", async () => {
  const old = JSON.stringify({
    applications: [{ clientId: "wiki", ...oneApplication("wiki") }],
  });
  const render = await filesOf({ "old.yaml": old, "none.yaml": '{"applications":[]}' });
  for (const file of ["old.yaml", "none.yaml"]) {
    const { code, stderr } = await render(file);
    expect(code, file).not.toBe(0);
    expect(stderr).toContain("applications: this is now a map");
    expect(stderr).toContain("  wiki:\n    serviceIdentity: wiki\n");
  }
});

test("U2-5 a removed application stays in both files, without a certificate of its own", async () => {
  const render = await filesOf({
    "wiki.yaml": inFile("wiki", { state: "removed", confirmed: "https://wiki.example.test/out" }),
    "old.yaml": JSON.stringify({
      applications: { old: { serviceIdentity: "old", state: "removed" } },
    }),
    "git.yaml": inFile("git", { state: "disabled" }),
    "same.yaml": inFile("same", { state: "enabled" }),
  });
  const { stdout, stderr, code } = await render("wiki.yaml", "old.yaml", "git.yaml", "same.yaml");
  expect(code, stderr).toBe(0);
  const made = parse(stdout);
  const { "iam.json": iam = "", "applications.json": catalog = "" } = settingsOf(made);
  const { clients } = JSON.parse(iam) as { clients: { clientId: string }[] };
  const by = (all: { clientId: string }[], id: string) =>
    all.find(({ clientId }) => clientId === id);
  for (const id of ["wiki", "old"]) {
    expect(by(clients, id)).toEqual({
      clientId: id,
      serviceIdentity: id,
      state: "removed",
    } as never);
    expect(by(JSON.parse(catalog), id)).toEqual({ clientId: id, state: "removed" } as never);
  }
  expect(by(clients, "git")).toMatchObject({ state: "disabled" });
  expect(by(JSON.parse(catalog), "git")).toMatchObject({ state: "disabled", name: "git" });
  // Nothing changes for one that says what is usual.
  for (const all of [clients, JSON.parse(catalog)])
    expect(by(all, "same")).not.toHaveProperty("state");
  const certificates = made.filter(({ kind }) => kind === "Certificate");
  const names = certificates
    .map(({ metadata }) => metadata.name)
    .filter((name) => /-app-/.test(name));
  expect(names.map((name) => name.replace(/.*-app-/, "")).sort()).toEqual(["demo", "git", "same"]);
  expect((await checked(made)).code).toBe(0);
});

test("U2-5 a removed application comes back only if its file says so", async () => {
  const render = await filesOf({
    "gone.yaml": inFile("wiki", { state: "removed" }),
    "back.yaml": inFile("wiki"),
    "meant.yaml": inFile("wiki", { confirmReturn: true }),
  });
  const of = async (file: string) => parse((await render(file)).stdout);
  const installed = settingsOf(await of("gone.yaml"));
  const back = await checked(await of("back.yaml"), installed);
  expect([back.code, back.said]).toEqual([
    1,
    expect.stringContaining("WRONG applications.wiki.state: "),
  ]);
  expect((await checked(await of("meant.yaml"), installed)).code).toBe(0);
});

test("U2-5 the file of a removed application may go only if the values say so", async () => {
  const render = await filesOf({ "gone.yaml": inFile("wiki", { state: "removed" }) });
  const installed = settingsOf(parse((await render("gone.yaml")).stdout));
  const without = async (...more: string[]) => checked(parse(await template(...more)), installed);
  const lost = await without();
  expect([lost.code, lost.said]).toEqual([1, expect.stringContaining("WRONG applications.wiki: ")]);
  expect((await without("--set", "policies.recovery=true")).code).toBe(0);
  expect((await without("--set", "confirmForget={wiki}")).code).toBe(0);
});

/** Exactly what the job gets, in the program it runs. */
async function checked(from: Resource[], installed: Record<string, string> = {}) {
  const folder = await mkdtemp(join(work, "job-"));
  const job = podOf(find("Job", "policy-check", from));
  const { args = [], volumeMounts = [] } = container(job, "settings");
  const given = {
    new: find("ConfigMap", "policy-check", from).data ?? {},
    installed: { "..data": "", ...installed },
  };
  for (const [name, data] of Object.entries(given))
    for (const [file, content] of Object.entries(data))
      await Bun.write(join(folder, name, file), content);
  expect(volumeMounts.map(({ mountPath, readOnly }) => [mountPath, readOnly])).toEqual([
    ["/new", true],
    ["/installed", true],
  ]);
  const [program = "", ...folders] = args;
  const paths = folders.map((path) => join(folder, path));
  const { code, stdout, stderr } = await run([process.execPath, join(ROOT, program), ...paths]);
  return { code, said: stdout + stderr };
}
const settingsOf = (from: Resource[]) => find("ConfigMap", "config", from).data ?? {};

test("U1-1 the job checks the settings, and only an upgrade or installation runs it", async () => {
  expect(await checked(resources)).toEqual({ code: 0, said: "The settings can be used.\n" });
  const { annotations = {} } = find("Job", "policy-check").metadata;
  expect(annotations["helm.sh/hook"]).toBe("pre-install,pre-upgrade");
  // Whoever upgrades sees the reason.
  expect(annotations["helm.sh/hook-output-log-policy"]).toBe("hook-succeeded,hook-failed");
  const wrong = parse(
    await template("--set", "applications.demo.launch=https://elsewhere.example.test/"),
  );
  const { code, said } = await checked(wrong);
  expect([code, said]).toEqual([1, expect.stringContaining("WRONG applications.demo.launch: ")]);
});

test("U1-2 the job compares with the installed settings", async () => {
  const installed = settingsOf(resources);
  const { "applications-format": format, ...fromList } = installed;
  expect(format).toBe("map");
  const gone = parse(await template("--set-json", "applications={}"));
  const forgotten = await checked(gone, installed);
  expect([forgotten.code, forgotten.said]).toEqual([
    1,
    expect.stringContaining("WRONG applications.demo: "),
  ]);
  expect((await checked(gone, fromList)).said).toContain("WRONG applications.demo: ");
  const urgent = parse(
    await template(
      "--set-json",
      "applications=null",
      "--set-json",
      "applications={}",
      "--set",
      "stopped=true",
    ),
  );
  expect((await checked(urgent, fromList)).said).toContain("WARNING applications.demo: ");
  const moved = ["--set", "hosts.login=new.example.test"];
  expect((await checked(parse(await template(...moved)), installed)).said).toContain(
    "WRONG hosts.login: ",
  );
  const confirmed = await template(...moved, "--set", "hosts.confirmChange={new.example.test}");
  expect((await checked(parse(confirmed), installed)).code).toBe(0);
  // Where nobody can look up what is installed, as in Argo CD, the job still notices.
  const own = parse(await template(...mine, "--set", `policies.version=${OWN}`));
  expect((await checked(resources, settingsOf(own))).said).toContain("WRONG policies: ");
  const dropped = parse(await template("--set", "policies.dropOwn=true"));
  expect((await checked(dropped, settingsOf(own))).code).toBe(0);
});

test("U1-3 a logo comes as a file, and is left out in an emergency", async () => {
  const svg = Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'/>").toString("base64");
  const logo = (type: string, data = svg) => [
    ...["--set", `branding.logo.type=${type}`],
    ...["--set-string", `branding.logo.data=${data}`],
  ];
  const good = parse(await template(...logo("svg")));
  expect(find("ConfigMap", "config", good).binaryData).toEqual({ "logo.svg": svg });
  const path = "/run/sso/branding/logo.svg";
  expect(configOf(good).branding.logoFile).toBe(path);
  const spec = podOf(find("Deployment", "iam", good));
  expect(mounted(container(spec, "iam"), "branding")?.[0]?.mountPath).toBe("/run/sso/branding");
  expect(spec?.volumes.find(({ name }) => name === "branding")?.configMap).toEqual({
    name: "gatelodge-config",
    items: [{ key: "logo.svg", path: "logo.svg" }],
  } as never);
  expect((await checked(good)).code).toBe(0);
  // Only the content differs, and the login service reads it once.
  const other = parse(await template(...logo("svg", Buffer.from("<svg />").toString("base64"))));
  const sum = (from: Resource[]) => JSON.stringify(find("Deployment", "iam", from).spec);
  expect(sum(other)).not.toBe(sum(good));

  const large = Buffer.alloc(97 * 1024, "<svg >").toString("base64");
  const file = await filesOf({
    "large.yaml": JSON.stringify({ branding: { logo: { type: "svg", data: large } } }),
  });
  const broken = [
    parse((await file("large.yaml")).stdout),
    ...[logo("png"), logo("gif"), logo("svg", "%%%")].map(async (args) =>
      parse(await template(...args)),
    ),
  ];
  for (const from of await Promise.all(broken))
    expect((await checked(from)).said).toContain("WRONG branding.logo: ");
  for (const setting of ["policies.recovery=true", "stopped=true"]) {
    const from = parse(await template(...logo("svg", "%%%"), "--set", setting));
    expect(find("ConfigMap", "config", from).binaryData).toBeUndefined();
    expect(configOf(from).branding.logoFile).toBeUndefined();
    const { code, said } = await checked(from);
    expect([code, said]).toEqual([0, expect.stringContaining("WARNING branding.logo: ")]);
  }
});

test("W5-3 W5-4 a second logo and a background come as files, and neither stops anything", async () => {
  const svg = Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'/>").toString("base64");
  const args = [
    ...["logo", "logoDark"].flatMap((name) => [
      ...["--set", `branding.${name}.type=svg`],
      ...["--set-string", `branding.${name}.data=${svg}`],
    ]),
    ...["--set", "branding.background.configMap=pictures,branding.background.type=webp"],
    ...["--set", "branding.attribution=false,branding.apps.branded=false"],
    ...["--set", "branding.supportEmail=help@example.test"],
  ];
  const good = parse(await template(...args));
  expect(configOf(good).branding).toMatchObject({
    logoFile: "/run/sso/branding/logo.svg",
    logoDarkFile: "/run/sso/branding/logo-dark.svg",
    backgroundFile: "/run/sso/background/background.webp",
    attribution: false,
    apps: { branded: false },
    supportEmail: "help@example.test",
  });
  expect(Object.keys(find("ConfigMap", "config", good).binaryData ?? {})).toEqual([
    "logo.svg",
    "logo-dark.svg",
  ]);
  const spec = podOf(find("Deployment", "iam", good));
  expect(mounted(container(spec, "iam"), "background")?.[0]?.mountPath).toBe("/run/sso/background");
  expect(spec?.volumes.find(({ name }) => name === "background")?.configMap).toEqual({
    name: "pictures",
    optional: true,
    items: [{ key: "background.webp", path: "background.webp" }],
  } as never);
  expect((await checked(good)).code).toBe(0);
  const urgent = parse(await template(...args, "--set", "stopped=true"));
  const { logoFile, logoDarkFile, backgroundFile, supportEmail } = configOf(urgent).branding;
  expect([logoFile, logoDarkFile, backgroundFile]).toEqual([undefined, undefined, undefined]);
  expect(supportEmail).toBe("help@example.test");
});

test("W5-8 an application can be hidden and have an icon, from a name or a file", async () => {
  const good = parse(
    await template(
      ...["--set", "applications.demo.hidden=true,applications.demo.icon=demo.svg"],
      ...["--set", "branding.icons.configMap=pictures"],
    ),
  );
  const { clients, branding } = configOf(good);
  expect(clients[0]).toMatchObject({ clientId: "demo", hidden: true, icon: "demo.svg" });
  expect(branding).toMatchObject({ iconsFolder: "/run/sso/icons" });
  expect(branding).not.toHaveProperty("icons");
  const spec = podOf(find("Deployment", "iam", good));
  expect(mounted(container(spec, "iam"), "icons")?.[0]?.mountPath).toBe("/run/sso/icons");
  expect(spec?.volumes.find(({ name }) => name === "icons")?.configMap).toEqual({
    name: "pictures",
    optional: true,
  } as never);
  expect((await checked(good)).said).not.toContain("icon");
  const unknown = await checked(
    parse(await template("--set", "applications.demo.icon=nosuchicon")),
  );
  expect([unknown.code, unknown.said]).toEqual([
    0,
    expect.stringContaining("WARNING applications.demo.icon: "),
  ]);
});

/** The schema refuses at once, but never what the service would take. */
const shapes = {
  "a short session": ["sessions.absoluteMinutes=4"],
  "a session of days": ["sessions.absoluteMinutes=1441"],
  "a long idle time": ["sessions.idleMinutes=1441"],
  "too many checks": ["checksPerMinute=1000001"],
  "a color by name": ["branding.colors.accent=red"],
  "a color of My apps by name": ["branding.apps.colors.accent=red"],
  "a backdrop by name": ["branding.colors.backdrop={red,green,blue}"],
  "a query in a callback": ["applications.demo.callbacks={https://demo.example.test/cb?a=b}"],
  "a space in an address": ["applications.demo.launch=https://demo.example.test/a b"],
  "a wildcard": ["applications.demo.confirmed=https://*.example.test/cb"],
};
test.each(Object.entries(shapes))("U1-1 the schema and the service refuse %s", async (_, set) => {
  const args = set.flatMap((one) => ["--set", one]);
  await expect(template(...args)).rejects.toThrow("the schema");
  const from = parse(await template(...args, "--skip-schema-validation"));
  expect(() => configOf(from)).toThrow("Invalid configuration");
});

test("U1-1 the schema for one application's file knows the same entry, and more of the catalog", async () => {
  const read = (name: string) => Bun.file(join(ROOT, "deploy/helm/gatelodge", name)).json();
  const [one, all] = await Promise.all([
    read("application.schema.json"),
    read("values.schema.json"),
  ]);
  expect(Object.keys(one.$defs)).toContain("application");
  for (const name of Object.keys(one.$defs)) expect(one.$defs[name], name).toEqual(all.$defs[name]);
  // Helm checks the values of any chart against a schema, so it can try this one.
  const chart = {
    "Chart.yaml": "apiVersion: v2\nname: x\nversion: 1.0.0\n",
    "values.schema.json": JSON.stringify(one),
  };
  const project = { kind: "project", key: "a", label: "A" };
  const actions = { project: ["read"] };
  const claims = { name: "name", email: "email", groups: "roles" };
  const role = { kind: "role", key: "editor", label: "Editor" };
  const roles = { resources: [role], actions: { role: ["hold"] } };
  const own = one.properties.applications.additionalProperties.allOf[2].properties.claims;
  expect(own.propertyNames.not.enum).toEqual(REFUSED_NAMES);
  const cases: [boolean, object][] = [
    [true, { applications: { wiki: oneApplication("wiki", { resources: [project], actions }) } }],
    [true, { applications: { wiki: oneApplication("wiki", { state: "disabled" }) } }],
    [true, { applications: { wiki: oneApplication("wiki", { state: "removed" }) } }],
    [true, { applications: { wiki: { serviceIdentity: "wiki", state: "removed" } } }],
    [true, { applications: { wiki: oneApplication("wiki", { confirmReturn: true }) } }],
    [false, { applications: { wiki: { serviceIdentity: "wiki", state: "disabled" } } }],
    [false, { applications: { wiki: oneApplication("wiki", { state: "paused" }) } }],
    [false, {}],
    [false, { applications: {} }],
    [false, { application: { wiki: oneApplication("wiki") } }],
    [false, { applications: { admin: oneApplication("admin") } }],
    [false, { applications: { wiki: oneApplication("wiki", { typo: 1 }) } }],
    [false, { applications: { wiki: oneApplication("wiki", { name: "x".repeat(201) }) } }],
    [true, { applications: { wiki: oneApplication("wiki", { ...roles, claims }) } }],
    ...[{ sub: "roles" }, { Groups: "roles" }, { name: "email" }, { groups: "name" }].map(
      (wrong): [boolean, object] => [
        false,
        { applications: { wiki: oneApplication("wiki", { ...roles, claims: wrong }) } },
      ],
    ),
    [false, { applications: { wiki: oneApplication("wiki", { actions: { Project: ["read"] } }) } }],
    [false, { applications: { wiki: oneApplication("wiki", { actions: { iam: ["read"] } }) } }],
    [false, { applications: { wiki: oneApplication("wiki", { actions: { project: [] } }) } }],
    [
      false,
      {
        applications: {
          wiki: oneApplication("wiki", { resources: [{ ...project, id: "x" }], actions }),
        },
      },
    ],
    [
      false,
      { applications: { wiki: oneApplication("wiki", { policy: { idleMinutes: 50_000 } }) } },
    ],
  ];
  const folder = await mkdtemp(join(work, "schema-"));
  for (const [name, content] of Object.entries(chart)) await Bun.write(join(folder, name), content);
  for (const [i, [, values]] of cases.entries())
    await Bun.write(join(folder, `case-${i}.json`), JSON.stringify(values));
  const results = await Promise.all(
    cases.map((_, i) =>
      run(
        helmCommand(
          ["--network", "none", "-v", `${folder}:/x:ro`],
          ["template", "x", "/x", "-f", `/x/case-${i}.json`],
        ),
      ),
    ),
  );
  expect(results.map(({ code }) => code === 0)).toEqual(cases.map(([good]) => good));
  // The catalog refuses all of those too.
  for (const [good, { applications = {} }] of cases as [boolean, { applications?: object }][]) {
    const entries = Object.entries(applications).map(([clientId, entry]) => {
      const { serviceIdentity: _, callbacks: __, confirmReturn: ___, ...rest } = entry;
      return { clientId, resources: [], actions: {}, ...rest };
    });
    if (entries.length === 0) continue;
    const configured = entries.map(({ clientId, state = "enabled" }) => ({ clientId, state }));
    const { problems } = checkCatalog(configured, entries, ["passkey", "password"]);
    if (!configured.some(({ clientId }) => clientId === "admin"))
      expect(problems.length === 0).toBe(good);
  }
});

const refused: [string, string[]][] = [
  ["the portal among the applications", ["--set-json", "applications.admin={}"]],
  ["a client ID that no address can hold", ["--set-json", `applications={"a b":{}}`]],
  ["another word for a nonce", ["--set", "applications.demo.nonce=never"]],
  ["an icon from another site", ["--set", "applications.demo.icon=https://x.test/a.svg"]],
  ["another word for a challenge", ["--set", "applications.demo.challenge=always"]],
  ["a client ID inside the entry", ["--set", "applications.demo.clientId=demo"]],
  ["an unknown setting", ["--set", "databse.host=x"]],
  ["an unknown setting further in", ["--set", "edge.service.typo=x"]],
  ["a wrong type", ["--set-string", "database.port=5432"]],
  ["a recovery package by name", ["--set-string", "policies.recovery=true"]],
  ["a missing image digest", ["--set", "image.digest="]],
  ["an image without a digest", ["--set", "images.nginx=nginx:latest"]],
  // It would get a certificate with that name before the service could refuse it.
  ["an application that poses as the edge", ["--set", "applications.demo.serviceIdentity=edge"]],
  ["a missing host", ["--set", "hosts.login="]],
  ["a host that would change the proxy's rules", ["--set-string", "hosts.login=a.test;b.test"]],
  ...["iam", "edge", "pdp", "hydra-admin", "hydra-provisioner", "revocation-worker"].map(
    (name): [string, string[]] => [
      `an application that would get the certificate of ${name}`,
      ["--set-json", application(name)],
    ],
  ),
  ["a database that no rule names", ["--set-json", "database.peers=[]"]],
  ["trusting addresses from nobody", ["--set", "edge.visitorAddress.from=x-forwarded-for"]],
  [
    "trusting addresses from everyone",
    [
      "--set",
      "edge.visitorAddress.from=x-forwarded-for,edge.visitorAddress.trustedCidrs={0.0.0.0/0}",
    ],
  ],
];
test.each(refused)("D01 refuses %s", async (_, args) => {
  const { code, stderr } = await helm("template", "x", CHART, "-f", VALUES, ...args);
  expect(code).not.toBe(0);
  expect(stderr).toContain("values don't meet the specifications of the schema");
});

test("D01 the edge believes another visitor address only from the named networks", async () => {
  const edge = (output: string) =>
    find("ConfigMap", "config", parse(output)).data?.["edge.conf"] ?? "";
  expect(edge(text)).not.toContain("real_ip");
  const from = (kind: string) =>
    template(
      "--set",
      `edge.visitorAddress.from=${kind},edge.visitorAddress.trustedCidrs={192.0.2.0/24}`,
    );
  const forwarded = edge(await from("x-forwarded-for"));
  expect(forwarded).toContain("set_real_ip_from 192.0.2.0/24;\nreal_ip_header X-Forwarded-For;");
  expect(forwarded).not.toContain("proxy_protocol");
  const protocol = edge(await from("proxy-protocol"));
  expect(protocol).toContain("set_real_ip_from 192.0.2.0/24;\nreal_ip_header proxy_protocol;");
  expect(protocol.match(/listen 8443 ssl proxy_protocol/g)).toHaveLength(3);
});

test("U3-1 the edge tries a failed connection once more, and lets go of it before the other end does", () => {
  const edge = find("ConfigMap", "config").data?.["edge.conf"] ?? "";
  const upstreams = [...edge.matchAll(/^upstream \w+ \{ (.*) \}$/gm)].map(([, one = ""]) => one);
  expect(upstreams).toHaveLength(2);
  for (const one of upstreams)
    expect(one).toMatch(/^(server [^;]+ max_fails=0; )\1keepalive 32; keepalive_timeout 30s;$/);
});

test("O07 the edge describes the issuer that is configured, with the routes it opens", () => {
  const { data } = find("ConfigMap", "config");
  const edge = data?.["edge.conf"] ?? "";
  const { issuer } = JSON.parse(data?.["iam.json"] ?? "") as { issuer: string };
  const server = edge.split(/^server \{$/m)[2] ?? "";
  expect(server).toContain(`server_name ${new URL(issuer).host};`);
  const text = /return 200 '([^']+)';/.exec(server)?.[1] ?? "";
  const described = JSON.parse(text.replaceAll("$server_name", new URL(issuer).host));
  expect(described.issuer).toBe(issuer);
  const named = Object.entries(described)
    .filter(([field, value]) => field !== "issuer" && typeof value === "string")
    .map(([, value]) => String(value).replace(issuer, "= "));
  const open = [...server.matchAll(/^\s*location (.+?) \{/gm)].map(([, path]) => path);
  expect(open.sort()).toEqual(["/", "= /.well-known/openid-configuration", ...named].sort());
});
