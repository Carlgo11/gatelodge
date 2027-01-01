// U2-8: how nginx takes new certificates, with the image, the script and the settings of the chart.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { chmod, mkdir, mkdtemp, rename, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { certificateEvent } from "../../apps/iam/src/operator-answers.ts";
import { type Authority, authority, type Pair, WEAK_KEYS } from "../authority.ts";
import { run } from "../integration/stack.ts";
import { CHART, helm, VALUES } from "./helm.ts";

const HOSTS = ["issuer", "id", "admin"].map((name) => `${name}.example.test`);
const PDP = ["pdp.internal", "gatelodge-cerbos.sso.svc"];
const UPSTREAMS = ["gatelodge-iam.sso.svc", "gatelodge-hydra.sso.svc"];

let work: string;
let ca: Authority;
const started: string[] = [];
beforeAll(async () => {
  work = await mkdtemp(join(tmpdir(), "sso-nginx-"));
  ca = await authority(work);
});
afterAll(async () => {
  if (started.length > 0) await run(["docker", "rm", "-fv", ...started]);
  await rm(work, { recursive: true, force: true });
});

interface Container {
  name: string;
  image: string;
  command: string[];
  env: { name: string; value: string }[];
  livenessProbe: { exec: { command: string[] } };
  volumeMounts: { name: string; mountPath: string; subPath?: string }[];
}
interface Resource {
  kind: string;
  metadata: { name: string };
  data?: Record<string, string>;
  spec?: {
    template?: {
      spec: {
        containers: Container[];
        volumes: { name: string; configMap?: { items: { key: string; path: string }[] } }[];
      };
    };
  };
}
async function rendered(...set: string[]) {
  const { code, stdout, stderr } = await helm(
    ...["template", "gatelodge", CHART, "-n", "sso", "-f", VALUES, ...set],
  );
  if (code !== 0) throw new Error(stderr);
  return stdout.split(/^---$/m).map((part) => Bun.YAML.parse(part) as Resource | null);
}

type Files = Record<string, string>;
/** What the pod of a deployment does with nginx, with files of ours in place of its Secrets. */
async function start(deployment: "edge" | "cerbos", files: Files, ...options: string[]) {
  // One that a test can fill.
  const tiny = options.includes("--tiny");
  const set = options.filter((option) => option !== "--tiny");
  const resources = await rendered(...set);
  const named = (kind: string, name: string) =>
    resources.find((r) => r?.kind === kind && r.metadata.name === `gatelodge-${name}`);
  const pod = named("Deployment", deployment)?.spec?.template?.spec;
  const nginx = pod?.containers.find(({ image }) => image.includes("nginx"));
  if (!pod || !nginx) throw new Error(`no nginx in ${deployment}`);
  const folder = await mkdtemp(join(work, "pod-"));
  const given = join(folder, "given");
  let round = 0;
  /** Changes all files at once, as Kubernetes does: they are behind a link. */
  const give = async (next: Files) => {
    const name = `..${round++}`;
    await mkdir(join(given, name), { recursive: true });
    for (const [file, content] of Object.entries(next))
      await Bun.write(join(given, name, file), content);
    await run(["ln", "-s", name, join(given, "..new")]);
    await rename(join(given, "..new"), join(given, "..data"));
    for (const file of Object.keys(files))
      await run(["ln", "-sfn", `..data/${file}`, join(given, file)]);
    // The container has another user.
    await run(["chmod", "-R", "a+rX", folder]);
  };
  await give(files);
  const config = named("ConfigMap", "config")?.data ?? {};
  const mounts: string[] = [];
  // Not in memory, because a container that starts again has to find what it had, as in a pod.
  const volumes: string[] = [];
  for (const { name, mountPath, subPath } of nginx.volumeMounts) {
    const items = pod.volumes.find((volume) => volume.name === name)?.configMap?.items;
    if (mountPath === "/etc/tls-given") mounts.push("-v", `${given}:${mountPath}:ro`);
    else if (items) {
      const key = items.find(({ path }) => path === subPath)?.key ?? "";
      const file = join(folder, subPath ?? "");
      await Bun.write(file, config[key] ?? "");
      await chmod(file, 0o644);
      mounts.push("-v", `${file}:${mountPath}:ro`);
    } else if (tiny && mountPath === "/etc/tls") {
      mounts.push("--tmpfs", `${mountPath}:size=64k,mode=1777`);
    } else {
      mounts.push("--mount", `type=volume,dst=${mountPath}`);
      volumes.push(mountPath);
    }
  }
  await run(["chmod", "a+rx", work, folder]);
  const container = `sso-nginx-${crypto.randomUUID().slice(0, 8)}`;
  started.push(container);
  const [entrypoint = "", ...args] = nginx.command;
  const created = await run([
    ...["docker", "create", "--name", container, "--network", "none", "--read-only"],
    ...["--user", "65532:65532", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"],
    ...UPSTREAMS.flatMap((host) => ["--add-host", `${host}:127.0.0.1`]),
    ...nginx.env.flatMap(({ name, value }) => ["-e", `${name}=${value}`]),
    ...["-e", "CHECK_SECONDS=1", ...mounts, "--entrypoint", entrypoint, nginx.image, ...args],
  ]);
  if (created.code !== 0) throw new Error(created.stderr);
  // New volumes belong to root. Kubernetes gives them to the group of the pod.
  const opened = await run([
    ...["docker", "run", "--rm", "--network", "none", "--volumes-from", container],
    ...["--entrypoint", "chmod", nginx.image, "1777", ...volumes],
  ]);
  if (opened.code !== 0) throw new Error(opened.stderr);
  await run(["docker", "start", container]);
  const inside = (...command: string[]) => run(["docker", "exec", container, ...command]);
  const log = async () => {
    const { stdout, stderr } = await run(["docker", "logs", container]);
    return stdout + stderr;
  };
  return {
    container,
    image: nginx.image,
    give,
    inside,
    log,
    alive: async () => (await inside(...nginx.livenessProbe.exec.command)).code === 0,
    /** Every line for ssoctl has the agreed form, or this fails. */
    events: async () =>
      (await log())
        .split("\n")
        .filter((line) => line.startsWith("{"))
        .map((line) => certificateEvent.parse(JSON.parse(line))),
    /** The serial number of what nginx serves for a host. */
    served: async (host: string, ...more: string[]) => {
      const { stdout } = await inside(
        ...["curl", "-qsk", "-o", "/dev/null", "--resolve", `${host}:8443:127.0.0.1`],
        ...["-w", "%{certs}", ...more, `https://${host}:8443/`],
      );
      const [pem] = /-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/.exec(stdout) ?? [];
      return pem ? new X509Certificate(pem).serialNumber : undefined;
    },
  };
}
type Nginx = Awaited<ReturnType<typeof start>>;

const serial = ({ cert }: Pair) => new X509Certificate(cert).serialNumber;
async function until(what: string, ready: () => Promise<boolean>, seconds = 20) {
  const end = performance.now() + seconds * 1000;
  while (!(await ready())) {
    if (performance.now() > end) throw new Error(`waited too long for ${what}`);
    await Bun.sleep(200);
  }
}
const says = (nginx: Nginx, file: string, reason: string) =>
  until(`${file} ${reason}`, async () =>
    (await nginx.events()).some(
      (e) => e.event === "certificate.rejected" && e.file === file && e.reason === reason,
    ),
  );

const pdp = (issuer: Authority, { cert, key }: Pair): Files => ({
  "server.pem": cert,
  "server.key": key,
  "ca.pem": issuer.cert,
});
const edge = (open: Pair, client: Pair, issuer = ca): Files => ({
  "server.pem": open.cert,
  "server.key": open.key,
  "client.pem": client.cert,
  "client.key": client.key,
  "service-ca.pem": issuer.cert,
});
const forPdp = (more = {}) => ca.issue({ cn: "pdp", hosts: PDP, ...more });
const forBrowsers = (more = {}) => ca.issue({ cn: HOSTS[0] ?? "", hosts: HOSTS, ...more });
const forEdge = (more = {}) => ca.issue({ cn: "edge", usage: "clientAuth", ...more });

test("U2-8 nginx keeps its certificate until a usable one is there, and then serves it", async () => {
  const first = await forPdp();
  const nginx = await start("cerbos", pdp(ca, first));
  const serves = (pair: Pair) => async () => (await nginx.served("pdp.internal")) === serial(pair);
  await until("nginx", serves(first));
  expect(await nginx.alive()).toBe(true);
  expect((await nginx.events()).map(({ event, file }) => `${event} ${file}`)).toEqual([
    "certificate.loaded service",
    "certificate.loaded service-ca",
  ]);
  // The keys are for this user only, and in memory in the pod.
  const { stdout } = await nginx.inside(
    "sh",
    "-c",
    "stat -L -c %a /etc/tls/service /etc/tls/server.key",
  );
  expect(stdout).toMatch(/^700\n[46]00\n$/);

  const stranger = await authority(work);
  const good = await forPdp();
  const files = pdp(ca, good);
  const wrong: [string, string, Files][] = [
    ["service", "pair", { ...files, "server.key": first.key }],
    ["service", "dates", pdp(ca, await forPdp({ from: -2, to: -1 }))],
    ["service", "dates", pdp(ca, await forPdp({ from: 1, to: 2 }))],
    ["service", "names", pdp(ca, await forPdp({ hosts: PDP.slice(1) }))],
    ["service", "names", pdp(ca, await forPdp({ hosts: [] }))],
    ["service", "chain", pdp(stranger, good)],
    ["service", "chain", pdp(ca, await forPdp({ usage: "clientAuth" }))],
    ["service", "unreadable", { ...files, "server.pem": good.cert.slice(0, 300) }],
    ["service", "unreadable", { ...files, "server.key": "" }],
    ["service", "unreadable", { "ca.pem": ca.cert }],
    ["service-ca", "unreadable", { ...files, "ca.pem": ca.cert.slice(0, 200) }],
    ["service-ca", "unreadable", { ...files, "ca.pem": ca.cert + stranger.cert }],
  ];
  for (const [file, reason, next] of wrong) {
    await nginx.give(files);
    await until("the good one", serves(good));
    const refusals = async () =>
      (await nginx.events()).filter(({ event }) => event === "certificate.rejected");
    const before = (await refusals()).length;
    await nginx.give(next);
    await until(`${file} ${reason}`, async () => (await refusals()).length > before);
    // Said once, however often it looks.
    await Bun.sleep(2500);
    const said = (await refusals()).slice(before);
    expect(said).toEqual([{ event: "certificate.rejected", file, reason } as never]);
    expect(await serves(good)()).toBe(true);
  }
  // Whoever reads the log has to see that nothing is wrong any more.
  await nginx.give(files);
  await until("the end of the refusal", async () => {
    const last = (await nginx.events()).slice(-2).map(({ event, file }) => `${event} ${file}`);
    return last.join() === "certificate.loaded service,certificate.loaded service-ca";
  });
  expect(await nginx.alive()).toBe(true);
}, 120_000);

test("U2-8 nginx follows another CA and two changes in quick succession", async () => {
  const nginx = await start("cerbos", pdp(ca, await forPdp()));
  const other = await authority(work);
  const moved = await other.issue({ cn: "pdp", hosts: PDP });
  await nginx.give(pdp(other, moved));
  await until("the other CA", async () => (await nginx.served("pdp.internal")) === serial(moved));
  const [passing, last] = await Promise.all([forPdp(), forPdp()]);
  await nginx.give(pdp(ca, passing));
  await nginx.give(pdp(ca, last));
  await until("the last one", async () => (await nginx.served("pdp.internal")) === serial(last));
  // Renewed with the same key, so what it signed before still fits.
  const renewed = await authority(work, ca.key);
  await nginx.give(pdp(renewed, last));
  await until("the renewed CA", async () => {
    const { stdout } = await nginx.inside("cat", "/etc/tls/ca.pem");
    return stdout === renewed.cert;
  });
  await Bun.sleep(1500);
  const { stdout } = await nginx.inside("sh", "-c", "ls -A /etc/tls | grep -c '^\\.service'");
  expect(stdout.trim(), "copies that are left").toBe("1");
  expect(await nginx.log()).not.toContain("rejected");
}, 60_000);

test("U2-8 at the edge, a broken browser certificate does not hold up the other one", async () => {
  const [open, client, next] = await Promise.all([forBrowsers(), forEdge(), forEdge()]);
  const nginx = await start("edge", edge(open, client));
  await until("the edge", async () => (await nginx.served("id.example.test")) === serial(open));
  const narrow = await forBrowsers({ hosts: HOSTS.slice(0, 2) });
  await nginx.give(edge(narrow, next));
  await says(nginx, "public", "names");
  const used = async () => (await nginx.inside("cat", "/etc/tls/client.pem")).stdout;
  await until("the new client certificate", async () => (await used()) === next.cert);
  expect(await nginx.served("id.example.test")).toBe(serial(open));

  const better = await forBrowsers({ hosts: ["*.example.test"] });
  await nginx.give(edge(better, await ca.issue({ cn: "iam", usage: "clientAuth" })));
  await says(nginx, "client", "names");
  await until("a wildcard", async () => (await nginx.served("id.example.test")) === serial(better));
  expect(await used()).toBe(next.cert);

  // With what should have signed it, and with something else.
  const [chained, stranger] = await Promise.all([forBrowsers(), authority(work)]);
  const withChain = (issuer: Authority) => ({ ...chained, cert: chained.cert + issuer.cert });
  await nginx.give(edge(withChain(stranger), next));
  await says(nginx, "public", "chain");
  await nginx.give(edge(withChain(ca), next));
  await until("a chain", async () => (await nginx.served("id.example.test")) === serial(chained));
}, 60_000);

test("U2-8 the edge finds out what it serves behind the PROXY protocol too", async () => {
  const [open, client, next] = await Promise.all([forBrowsers(), forEdge(), forBrowsers()]);
  const nginx = await start(
    "edge",
    edge(open, client),
    ...["--set", "edge.visitorAddress.from=proxy-protocol"],
    ...["--set", "edge.visitorAddress.trustedCidrs={192.0.2.0/24}"],
  );
  const serves = (pair: Pair) => async () =>
    (await nginx.served("id.example.test", "--haproxy-protocol")) === serial(pair);
  await until("the edge", serves(open));
  await nginx.give(edge(next, client));
  await until("the next one", serves(next));
  await Bun.sleep(1500);
  expect(await nginx.log()).not.toContain("rejected");
}, 60_000);

test("U2-8 a key that no connection works with is refused, also where nginx would not notice", async () => {
  const [open, client] = await Promise.all([forBrowsers(), forEdge()]);
  const nginx = await start("edge", edge(open, client));
  await until("the edge", async () => (await nginx.served("id.example.test")) === serial(open));
  const refused = async (file: string) =>
    (await nginx.events()).filter((e) => e.file === file && e.reason === "configuration").length;
  for (const [i, newKey] of WEAK_KEYS.entries()) {
    await nginx.give(edge(await forBrowsers({ newKey }), await forEdge({ newKey })));
    await until(
      `${newKey}`,
      async () => (await refused("public")) > i && (await refused("client")) > i,
    );
  }
  expect(await nginx.served("id.example.test")).toBe(serial(open));
  expect((await nginx.inside("cat", "/etc/tls/client.pem")).stdout).toBe(client.cert);
}, 60_000);

test("U2-8 a full volume is reported once, and the old files stay", async () => {
  const first = await forPdp();
  const nginx = await start("cerbos", pdp(ca, first), "--tiny");
  await until("nginx", async () => (await nginx.served("pdp.internal")) === serial(first));
  await nginx.inside("sh", "-c", "head -c 1000000 /dev/zero > /etc/tls/fill");
  await nginx.give(pdp(ca, await forPdp()));
  await says(nginx, "service", "configuration");
  await Bun.sleep(3000);
  const log = await nginx.log();
  expect(log.match(/"certificate.rejected"/g)?.length).toBe(1);
  expect(log).not.toContain("No space left");
  expect(await nginx.served("pdp.internal")).toBe(serial(first));
  await nginx.inside("rm", "/etc/tls/fill");
  const next = await forPdp();
  await nginx.give(pdp(ca, next));
  await until("the next one", async () => (await nginx.served("pdp.internal")) === serial(next));
}, 60_000);

test("U2-8 what nginx itself refuses is taken back", async () => {
  const first = await forPdp();
  const nginx = await start("cerbos", pdp(ca, first));
  await until("nginx", async () => (await nginx.served("pdp.internal")) === serial(first));
  // The check does not read the rest of the file.
  const good = await forPdp();
  const torn = { ...good, cert: `${good.cert}${ca.cert.slice(0, 300)}` };
  await nginx.give(pdp(ca, torn));
  await says(nginx, "service", "configuration");
  expect(await nginx.served("pdp.internal")).toBe(serial(first));
  await nginx.give(pdp(ca, good));
  await until("the good one", async () => (await nginx.served("pdp.internal")) === serial(good));
}, 60_000);

test("U2-8 without usable files nginx does not start, and says what is missing", async () => {
  const [open, client, expired] = await Promise.all([
    forBrowsers(),
    forEdge(),
    forBrowsers({ from: -2, to: -1 }),
  ]);
  const cases: [Files, string][] = [
    [edge(expired, client), "The certificate for browsers is not valid now"],
    [
      edge({ ...open, key: client.key }, client),
      "The certificate for browsers does not fit its key",
    ],
    [{ ...edge(open, client), "client.pem": "" }, "The certificate of this service cannot be read"],
    [{ ...edge(open, client), "service-ca.pem": "" }, "The private CA cannot be read"],
  ];
  for (const [files, sentence] of cases) {
    const nginx = await start("edge", files);
    const { stdout } = await run(["docker", "wait", nginx.container]);
    expect(stdout.trim()).toBe("1");
    const log = await nginx.log();
    expect(log).toContain(sentence);
    expect(log).toContain("nginx does not start");
    expect((await nginx.events()).map(({ event }) => event)).toContain("certificate.rejected");
    expect(log).not.toContain("start worker process");
  }
}, 60_000);

test("U2-8 failed starts leave nothing behind, and the repaired files are used", async () => {
  const [good, expired] = await Promise.all([forPdp(), forPdp({ from: -2, to: -1 })]);
  const nginx = await start("cerbos", pdp(ca, expired));
  const ended = () => run(["docker", "wait", nginx.container]);
  for (let i = 0; i < 3; i++) {
    await ended();
    await run(["docker", "start", nginx.container]);
  }
  await ended();
  // Counted before a good start tidies up. The volume is small, and pods can fail for days.
  const left = "ls -A /etc/tls | grep -c '^\\.service'";
  const look = ["docker", "run", "--rm", "--network", "none", "--volumes-from", nginx.container];
  const { stdout: count } = await run([...look, "--entrypoint", "sh", nginx.image, "-c", left]);
  expect(Number(count)).toBeLessThanOrEqual(1);
  await nginx.give(pdp(ca, good));
  await run(["docker", "start", nginx.container]);
  await until("nginx", async () => (await nginx.served("pdp.internal")) === serial(good));
  const { stdout } = await nginx.inside("sh", "-c", "ls -A /etc/tls | grep -c '^\\.service'");
  expect(stdout.trim()).toBe("1");
}, 60_000);

test("U2-8 what a killed watcher left does not cost the files in use", async () => {
  const [first, next] = await Promise.all([forPdp(), forPdp()]);
  const nginx = await start("cerbos", pdp(ca, first));
  await until("nginx", async () => (await nginx.served("pdp.internal")) === serial(first));
  await nginx.inside("ln", "-s", "elsewhere", "/etc/tls/.link");
  await nginx.give(pdp(ca, next));
  await until("the next one", async () => (await nginx.served("pdp.internal")) === serial(next));
  expect((await nginx.inside("cat", "/etc/tls/server.key")).stdout).toBe(next.key);
}, 60_000);

test("U2-8 a container that starts again goes on with the last good files", async () => {
  const [first, expired] = await Promise.all([forPdp(), forPdp({ from: -2, to: -1 })]);
  const nginx = await start("cerbos", pdp(ca, first));
  const serves = (pair: Pair) => async () => (await nginx.served("pdp.internal")) === serial(pair);
  await until("nginx", serves(first));
  await nginx.give(pdp(ca, expired));
  await run(["docker", "restart", nginx.container]);
  await until("nginx again", serves(first));
  await says(nginx, "service", "dates");
  const next = await forPdp();
  await nginx.give(pdp(ca, next));
  await run(["docker", "restart", nginx.container]);
  await until("the new one", serves(next));
}, 60_000);

test("U2-8 a dead watcher is noticed, and nginx ends in its ordinary way", async () => {
  const pair = await forPdp();
  const nginx = await start("cerbos", pdp(ca, pair));
  await until("nginx", async () => (await nginx.served("pdp.internal")) === serial(pair));
  const { stdout } = await nginx.inside(
    "sh",
    "-c",
    "cat /proc/1/comm; grep -l '^Name:.sh$' /proc/[0-9]*/status",
  );
  const [first, watcher] = stdout.split("\n");
  expect(first).toBe("nginx");
  const pid = /\d+/.exec(watcher ?? "")?.[0] ?? "";
  await nginx.inside("sh", "-c", `kill -9 ${pid}`);
  expect(await nginx.alive(), "so soon").toBe(true);
  await nginx.inside("touch", "-d", "3 minutes ago", "/etc/tls/.alive");
  await Bun.sleep(2500);
  expect(await nginx.alive()).toBe(false);
  // The clock was set back, so the last sign of life seems to be ahead.
  await nginx.inside("touch", "-d", "3 hours", "/etc/tls/.alive");
  expect(await nginx.alive(), "a sign of life from the future").toBe(false);
  // It still serves.
  expect(await nginx.served("pdp.internal")).toBe(serial(pair));
  // Nobody is left who has ended and was not noticed.
  const zombies = await nginx.inside("sh", "-c", "cat /proc/[0-9]*/status | grep -c '^State:.Z'");
  expect(zombies.stdout.trim()).toBe("0");
  await run(["docker", "stop", "-t", "10", nginx.container]);
  const code = await run(["docker", "inspect", "-f", "{{.State.ExitCode}}", nginx.container]);
  expect(code.stdout.trim()).toBe("0");
  expect(await nginx.log()).toContain("gracefully shutting down");
}, 60_000);

test("U2-8 a certificate with a third of its time left is mentioned once a day", async () => {
  const old = await forPdp({ from: -70, to: 30 });
  const nginx = await start("cerbos", pdp(ca, old));
  await until("a warning", async () => (await nginx.events()).length > 2);
  await Bun.sleep(2500);
  const expiring = (await nginx.events()).filter(({ event }) => event === "certificate.expiring");
  expect(expiring).toEqual([
    {
      event: "certificate.expiring",
      file: "service",
      expiresAt: new Date(new X509Certificate(old.cert).validTo).toISOString().replace(".000", ""),
    },
  ]);
}, 60_000);
