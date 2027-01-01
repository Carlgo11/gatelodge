// What every part of the chart suite begins and ends with.
import { join } from "node:path";
import { codeFrom, inTerminal } from "../e2e/terminal.ts";
import { ROOT, run } from "../integration/stack.ts";
import { build, type Cluster, kubectl, load, loadBuilt, must, tryKubectl } from "./cluster.ts";
import { check, deploy, equal, lines, logs, read, step } from "./steps.ts";

export const OWNER = "canary-owner@example.test";
/** The chart's third-party images, and those of the probes. */
async function loadOthers(cluster: Cluster) {
  const { images } = Bun.YAML.parse(await read("deploy/helm/gatelodge/values.yaml")) as {
    images: Record<string, string>;
  };
  const find = async (path: string, name: string) => {
    const image = new RegExp(`${name}:\\S+@sha256:[0-9a-f]{64}`).exec(await read(path))?.[0];
    if (!image) throw new Error(`${path} names no ${name}`);
    return image;
  };
  const curl = await find("tests/integration/compose.test.yml", "curlimages/curl");
  await load(cluster, [
    ...Object.values(images).map((image) => ({ from: image, as: image })),
    { from: await find("deploy/dev/compose.yml", "postgres"), as: "test/postgres:latest" },
    { from: curl, as: "test/curl:latest" },
  ]);
}

async function createSecret(
  cluster: Cluster,
  namespace: string,
  name: string,
  data: Record<string, string>,
) {
  const metadata = { name, namespace };
  const secret = { apiVersion: "v1", kind: "Secret", metadata, stringData: data };
  await kubectl(cluster, ["create", "-f", "-"], JSON.stringify(secret));
}

/** Everything docs/deployment/install.md asks for before the chart: a database, Secrets and a certificate. */
async function prepare(cluster: Cluster, images: Promise<unknown>) {
  const at = (path: string) => join(cluster.work, path);
  const text = (path: string) => Bun.file(at(path)).text();
  const [tls] = await Promise.all([
    must([
      ...["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
      ...["-nodes", "-days", "1", "-subj", "/CN=postgres"],
      ...["-addext", "subjectAltName=DNS:postgres.database.svc"],
      ...["-keyout", at("database.key"), "-out", at("database.pem")],
    ]),
    must(["mkdir", at("tls")]).then(() => must(["deploy/dev/certificates.sh", at("tls"), "1"])),
    must(["deploy/helm/create-secrets.sh", at("secrets"), "demo"]),
    // Kubernetes waits longer each time it does not find an image.
    images.then(async () =>
      kubectl(cluster, ["apply", "-f", "-"], await read("tests/chart/probes.yaml")),
    ),
  ]);
  check(tls === "", "openssl printed something");
  const hba = ["local all all trust", "host all all 127.0.0.1/32 trust"];
  await Promise.all([
    createSecret(cluster, "database", "tls", {
      "tls.crt": await text("database.pem"),
      "tls.key": await text("database.key"),
      "pg_hba.conf": `${[...hba, "hostssl all all all scram-sha-256"].join("\n")}\n`,
      superuser: crypto.randomUUID(),
    }),
    createSecret(cluster, "sso", "database-ca", { "ca.crt": await text("database.pem") }),
    createSecret(cluster, "sso", "public-tls", {
      "tls.crt": await text("tls/public/edge.pem"),
      "tls.key": await text("tls/public/edge.key"),
    }),
    // The right name from the wrong CA.
    createSecret(cluster, "sso", "foreign-tls", {
      "tls.crt": await text("tls/service/iam.pem"),
      "tls.key": await text("tls/service/iam.key"),
    }),
    kubectl(cluster, ["create", "-n", "sso", "-f", "-"], await text("secrets/secrets.yaml")),
  ]);
}
export const psql = (cluster: Cluster, input: string, database = "postgres") => {
  const command = ["psql", "-h", "127.0.0.1", "-U", "postgres", "-d", database, "-qAt", "-f", "-"];
  const pod = ["exec", "-i", "-n", "database", "deployment/postgres", "--"];
  return kubectl(cluster, [...pod, ...command], input);
};

/** Starts the operator's pod, uses it and removes it. */
export async function withOperator<T>(
  cluster: Cluster,
  use: (operator: (command: string, answers?: string[]) => ReturnType<typeof inTerminal>) => T,
) {
  const job = ["-n", "sso", "job/sso-operator"];
  const from = "--from=cronjob/gatelodge-operator";
  await kubectl(cluster, ["create", "job", "sso-operator", "-n", "sso", from]);
  const ready = ["wait", "--for=jsonpath={.status.ready}=1", "--timeout=60s"];
  await kubectl(cluster, [...ready, ...job]);
  const result = await use((command, answers) =>
    inTerminal(
      [
        ...["docker", "exec", "-it", cluster.name, "kubectl", "exec", "-it", ...job, "--"],
        ...["bun", "apps/iam/src/operator.ts", ...command.split(" ")],
      ],
      answers,
    ),
  );
  equal(await kubectl(cluster, ["logs", ...job]), "", "the log of the operator's pod");
  await kubectl(cluster, ["delete", ...job]);
  return result;
}
/** The browser suite's container, on the network of the cluster. */
export const browser = (cluster: Cluster, file: string) =>
  run([
    ...["docker", "run", "--rm", "--name", `${cluster.name}-browser`, "--network", cluster.name],
    ...["--ipc", "host", "--init", "--user", "pwuser"],
    ...["tests/e2e", "node_modules", "package.json"].flatMap((path) => [
      ...["-v", `${join(ROOT, path)}:/repo/${path}:ro`],
    ]),
    ...["-v", `${join(cluster.work, "tls/public/ca.pem")}:/tls/public-ca.pem:ro`],
    ...["-v", `${join(cluster.work, "exchange")}:/exchange`],
    ...["--entrypoint", "/repo/tests/e2e/browser.sh", "sso-e2e-browser:local", file],
  ]);

/** Another file that adds an application, and the entry it needs in a Secret. */
export const WIKI = ["-f", "/repo/tests/chart/upgrade.yaml"];
export async function addWikiSecret(cluster: Cluster) {
  const added = JSON.stringify({ stringData: { wiki: crypto.randomUUID() } });
  const patch = ["patch", "secret", "gatelodge-clients", "-n", "sso", "--patch-file", "/dev/stdin"];
  await kubectl(cluster, patch, added);
}

/** An installation with its applications registered, and a code for the first owner. */
export async function begin(cluster: Cluster, { wiki = false, values = [] as string[] } = {}) {
  step("the cluster is up");
  const others = loadOthers(cluster);
  const [digest] = await Promise.all([
    build(cluster, "first").then((tag) => loadBuilt(cluster, tag)),
    prepare(cluster, others),
  ]);
  const roles = await Bun.file(join(cluster.work, "secrets/roles.sql")).text();
  await kubectl(cluster, ["rollout", "status", "-n", "database", "deployment/postgres"]);
  await psql(cluster, roles);
  if (wiki) await addWikiSecret(cluster);
  await cluster.certManager;
  step("images, database and Secrets are ready");

  const image = ["--set", `image.digest=${digest}`];
  await deploy(cluster, "install", ...image, ...(wiki ? WIKI : []), ...values);
  step("the chart is installed");
  await kubectl(cluster, ["apply", "-f", "-"], await read("tests/chart/insiders.yaml"));
  const pipe = ["exec", "-n", "sso", "job/sso-operator", "--", "bun", "apps/iam/src/operator.ts"];
  const code = await withOperator(cluster, async (operator) => {
    const piped = await tryKubectl(cluster, [...pipe, "init"]);
    check(piped.code !== 0 && piped.stdout === "", "the operator must refuse a pipe");
    const { screen } = await operator("register-applications");
    const names = ["admin", "demo", ...(wiki ? ["wiki"] : [])];
    equal(
      lines(screen),
      names.map((name) => `${name}: registered`),
      "registration",
    );
    return codeFrom((await operator("init", [OWNER, "Canary Person"])).screen);
  });
  await Bun.write(join(cluster.work, "exchange/bootstrap"), code);
  const pods = ["pod/neighbor", "pod/insider"];
  await kubectl(cluster, ["wait", "--for=condition=Ready", "-n", "sso", ...pods, "--timeout=90s"]);
  step("the owner has a code");
  return { digest, image, code };
}
export const buildBrowser = () =>
  must(["docker", "build", "-q", "-t", "sso-e2e-browser:local", "tests/e2e"]);

/** Nothing healthy was restarted. */
export async function checkEvents(cluster: Cluster) {
  const events = await kubectl(cluster, ["get", "events", "-n", "sso"]);
  check(!events.includes("Liveness probe failed"), `a healthy service was restarted:\n${events}`);
}
/** A04. Takes the codes of this part by name, and the logs of pods that are gone. */
export async function checkLogs(cluster: Cluster, codes: Record<string, string>, earlier = "") {
  const written = `${earlier}${await logs(cluster)}`;
  check(written.includes('"started":true'), "the service's log is missing");
  // Hydra writes a random page_token for its list of clients, and now and then one contains "ory_".
  const searched = written.replace(/page_token=[^&>\s]+/g, "");
  /** The first line with it, and nothing in that which could be a secret itself. */
  const where = (found: (line: string) => boolean) =>
    lines(searched)
      .find(found)
      ?.replace(/[\w-]{16,}|(?<=(code|challenge)=)[^&\s"]+/g, "HIDDEN")
      .slice(0, 1500);
  for (const [name, private_] of Object.entries({
    ...codes,
    OWNER,
  }))
    check(!written.includes(private_), `A04: ${name} reached a log`);
  for (const private_ of [/Canary Person/, /code=/, /login_challenge=/, /ory_/])
    check(
      !private_.test(searched),
      `A04: ${private_} reached a log: ${where((line) => private_.test(line))}`,
    );
  step("no private text is in any log");
}
