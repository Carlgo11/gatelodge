// U2-8: certificates are renewed, replaced and broken while other programs go on asking.
import { X509Certificate } from "node:crypto";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { authority } from "../authority.ts";
import { question } from "./boundaries.ts";
import { type Cluster, kubectl, must, until } from "./cluster.ts";
import { check, commandsOf, equal, inCluster, lines, step } from "./steps.ts";

/** Changed Secrets reach the pods within this many seconds, not within a minute as usual. */
export const FAST_SECRETS = "--kubelet-arg=sync-frequency=10s";

const NS = ["-n", "sso"];
interface Question {
  /** Whose certificate the asking pod shows. Browsers have none. */
  as?: "demo" | "iam" | "provision";
  url: string;
  body?: string;
  /** Only this counts. nginx answers 400 to a certificate that it refuses. */
  answer: 200 | 400 | 401;
}
const CHALLENGE = "https://id.example.test/login?login_challenge=unknown";
const EDGE = "gatelodge-edge.sso.svc:443";
const questions = (policyVersion: string) =>
  ({
    // The login service asks the issuer about it.
    login: { url: CHALLENGE, answer: 400 },
    // From here on nothing but a working service gives this answer.
    keys: { url: "https://issuer.example.test/.well-known/jwks.json", answer: 200 },
    // Looks for the session in the database.
    checks: {
      as: "demo",
      url: "https://gatelodge-iam.sso.svc:8447/internal/v1/check",
      body: question,
      answer: 401,
    },
    // Reads the issuer's database.
    issuer: {
      as: "provision",
      url: "https://gatelodge-hydra.sso.svc:8445/admin/clients",
      answer: 200,
    },
    policies: {
      as: "iam",
      url: "https://gatelodge-cerbos.sso.svc:8443/api/check/resources",
      body: JSON.stringify({
        requestId: "r",
        principal: {
          id: "person",
          roles: ["authenticated"],
          attr: { actionsHere: ["open"], boundProof: false, signals: {} },
        },
        resources: [
          {
            actions: ["open"],
            resource: {
              id: "resource",
              kind: "application",
              policyVersion,
              attr: { application: "demo", key: "self" },
            },
          },
        ],
      }),
      answer: 200,
    },
  }) satisfies Record<string, Question>;
type Asked = keyof ReturnType<typeof questions>;
const ALL: Asked[] = ["login", "keys", "checks", "issuer", "policies"];
let policyVersion = "";

/** Only the login service itself shows Hydra the certificate of this name, because no question does. */
async function loginReachesIssuer(cluster: Cluster, what: string) {
  const answered = async () =>
    (await log(cluster, "hydra", "proxy")).filter((line) => line === "iam GET 404").length;
  const before = await answered();
  const to = ["--connect-to", `id.example.test:443:${EDGE}`, CHALLENGE];
  await kubectl(cluster, ["exec", ...NS, "insider", "--", "curl", "-sk", "-o", "/dev/null", ...to]);
  const reached = `${what}: the login service to reach the issuer`;
  await until(reached, async () => (await answered()) > before, 10);
}

interface Seen {
  asked: number;
  failed: number;
  /** From the first failure to the last. */
  seconds: number;
}
/** Asks everything several times a second while something happens, each time over a new connection. */
async function whileAsking(cluster: Cluster, what: string, happen: () => Promise<unknown>) {
  const id = crypto.randomUUID().slice(0, 8);
  const asked = questions(policyVersion);
  // The certificates are read each time, as an application should.
  const script = `mkdir /tmp/${id}; cd /tmp/${id}
    ${ALL.map((name) => {
      const { as, url, body }: Question = asked[name];
      const trust = as
        ? `--cacert ${name}/ca.crt --cert ${name}/tls.crt --key ${name}/tls.key`
        : `-k --connect-to ${new URL(url).hostname}:443:${EDGE}`;
      const post = body ? `-H content-type:application/json -d '${body}'` : "";
      // Copies, as in insiders.yaml, from one moment. The pod's files change on their own.
      const copy = as ? `cp /secrets/${as}/..data/* ${name}/` : ":";
      return `mkdir ${name}; while [ ! -e stop ]; do ${copy}; code=$(curl -s -o /dev/null -w '%{http_code}:%{exitcode}' --max-time 5 ${trust} ${post} '${url}')
        echo "${name} $code $(cut -d' ' -f1 /proc/uptime)"; sleep 0.1; done &`;
    }).join("\n")}
    wait`;
  const asking = kubectl(cluster, ["exec", ...NS, "insider", "--", "sh", "-c", script]);
  // Its failure is thrown below.
  asking.catch(() => {});
  try {
    await Bun.sleep(3000);
    await happen();
    await Bun.sleep(3000);
  } finally {
    await kubectl(cluster, ["exec", ...NS, "insider", "--", "touch", `/tmp/${id}/stop`]);
  }
  const answers = lines(await asking).map((line) => line.split(" "));
  const result = {} as Record<Asked, Seen>;
  for (const name of ALL) {
    // 58: curl could not use its own files, because they changed while it copied them.
    const own = answers.filter(([one, code]) => one === name && !code?.endsWith(":58"));
    const right = `${asked[name].answer}:0`;
    const [, first] = own[0] ?? [];
    check(first === right, `${what}: ${name} answered ${first}, not ${right}, before it began`);
    const bad = own.filter(([, code]) => code !== right).map(([, , at]) => Number(at));
    const seconds = bad.length > 0 ? Math.max(...bad) - Math.min(...bad) : 0;
    result[name] = { asked: own.length, failed: bad.length, seconds };
  }
  await loginReachesIssuer(cluster, what);
  const total = ALL.map(
    (name) =>
      `${name} ${result[name].failed}/${result[name].asked}${result[name].failed ? ` in ${result[name].seconds.toFixed(1)} s` : ""}`,
  );
  step(`${what}. Failed: ${total.join(", ")}`);
  return result;
}
const none = (seen: Record<Asked, Seen>, names: Asked[], what: string) => {
  for (const name of names) equal(seen[name].failed, 0, `${what}: failed requests for ${name}`);
};

const inSecret = async (cluster: Cluster, name: string, key = "tls.crt") => {
  const path = `jsonpath={.data.${key.replace(".", "\\.")}}`;
  return atob(await kubectl(cluster, ["get", "secret", ...NS, name, "-o", path]));
};
const serial = (pem: string) => new X509Certificate(pem).serialNumber;
/** What a server shows to someone who connects to it. */
async function shown(cluster: Cluster, host: string, address = host) {
  const curl = ["curl", "-sk", "-o", "/dev/null", "-w", "%{certs}"];
  const to = ["--connect-to", `${host}:${address}`, `https://${host}/`];
  const text = await kubectl(cluster, ["exec", ...NS, "insider", "--", ...curl, ...to]);
  return serial(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/.exec(text)?.[0] ?? "");
}
const SERVERS = {
  "iam-server": "gatelodge-iam.sso.svc:8447",
  hydra: "gatelodge-hydra.sso.svc:8445",
  cerbos: "gatelodge-cerbos.sso.svc:8443",
};
const showsSecret = async (cluster: Cluster, name: keyof typeof SERVERS) =>
  (await shown(cluster, SERVERS[name], SERVERS[name])) ===
  serial(await inSecret(cluster, `gatelodge-${name}-tls`));
const shownToBrowsers = (cluster: Cluster) =>
  shown(cluster, "id.example.test:443", "gatelodge-edge.sso.svc:443");
const usedByEdge = (cluster: Cluster) =>
  kubectl(cluster, [
    "exec",
    ...NS,
    "deployment/gatelodge-edge",
    "--",
    "cat",
    "/etc/tls/client.pem",
  ]);

/** Asks cert-manager for a new certificate now, as the guide says. */
export async function renew(cluster: Cluster, name: string) {
  const guide = ["operations/certificates.md", "## Renew one certificate now"] as const;
  const [ask = "", ...more] = await commandsOf(...guide);
  check(ask.includes(" gatelodge-iam ") && more.length === 0, "the guide's way to renew one");
  const before = await inSecret(cluster, `gatelodge-${name}-tls`);
  await inCluster(cluster, ask.replace(" gatelodge-iam ", ` gatelodge-${name} `));
  await until(
    `a new certificate for ${name}`,
    async () => (await inSecret(cluster, `gatelodge-${name}-tls`)) !== before,
  );
}
/** How often each container was started again, such as "iam/proxy". */
async function restarts(cluster: Cluster): Promise<Record<string, number>> {
  const each = `{range .status.containerStatuses[*]}{.name}={.restartCount}={.ready} {end}`;
  const path = `{range .items[*]}{.metadata.labels.app\\.kubernetes\\.io/component} ${each}{"\\n"}{end}`;
  const running = ["-l", "app.kubernetes.io/component in (edge,iam,worker,hydra,cerbos)"];
  const all = await kubectl(cluster, ["get", "pods", ...NS, ...running, "-o", `jsonpath=${path}`]);
  return Object.fromEntries(
    lines(all).flatMap((line) => {
      const [pod, ...containers] = line.trim().split(" ");
      return containers.map((one) => {
        const [name, count, ready] = one.split("=");
        return [`${pod}/${name}`, ready === "true" ? Number(count) : -1];
      });
    }),
  );
}
const restarted = (
  cluster: Cluster,
  which: string[],
  before: Record<string, number>,
  seconds = 120,
) =>
  until(
    `${which.join(" and ")} to start again`,
    async () => {
      const now = await restarts(cluster);
      return which.every((name) => (now[name] ?? 0) > (before[name] ?? 0));
    },
    seconds,
  );
const log = async (cluster: Cluster, name: string, container: string, ...more: string[]) =>
  lines(
    await kubectl(cluster, [
      "logs",
      ...NS,
      `deployment/gatelodge-${name}`,
      "-c",
      container,
      ...more,
    ]),
  );
const rejected = (file: string, reason: string) =>
  JSON.stringify({ event: "certificate.rejected", file, reason });

async function changeSecret(cluster: Cluster, namespace: string, name: string, data: object) {
  const patch = ["patch", "secret", "-n", namespace, name, "--patch-file", "/dev/stdin"];
  await kubectl(cluster, patch, JSON.stringify({ stringData: data }));
}

/** One after the other, so that each number belongs to one certificate. */
async function renewEach(cluster: Cluster) {
  const before = await restarts(cluster);
  for (const name of Object.keys(SERVERS) as (keyof typeof SERVERS)[]) {
    const seen = await whileAsking(cluster, `renewed ${name}`, async () => {
      await renew(cluster, name);
      await until(`${name} to show it`, () => showsSecret(cluster, name));
    });
    none(seen, ALL, name);
  }
  const edge = await whileAsking(cluster, "renewed the edge's own", async () => {
    await renew(cluster, "edge");
    const next = await inSecret(cluster, "gatelodge-edge-tls");
    await until("the edge to use it", async () => (await usedByEdge(cluster)) === next);
  });
  none(edge, ALL, "the edge");
  equal(await restarts(cluster), before, "restarts when nginx has new certificates");

  const worker = await whileAsking(
    cluster,
    "renewed the worker's, which starts again",
    async () => {
      await renew(cluster, "worker");
      await restarted(cluster, ["worker/worker"], before);
    },
  );
  none(worker, ALL, "the worker");
  const iam = await whileAsking(
    cluster,
    "renewed the login service's, which starts again",
    async () => {
      await renew(cluster, "iam");
      await restarted(cluster, ["iam/iam"], before);
    },
  );
  none(iam, ["keys", "issuer", "policies"], "the login service");
  check(iam.login.seconds < 30, "the login service was away too long");
  const previous = await log(cluster, "iam", "iam", "--previous");
  check(
    previous.some((line) => line.includes('"certificate.restarting"')),
    previous.join("\n"),
  );
  check(!previous.some((line) => line.includes("stop_timeout")), "the login service did not close");
}

/** As cert-manager does it in eight years: another certificate for the same key. */
async function renewCaWithSameKey(cluster: Cluster) {
  const before = await restarts(cluster);
  const key = await inSecret(cluster, "gatelodge-ca-tls", "tls.key");
  const old = await inSecret(cluster, "gatelodge-hydra-tls", "ca.crt");
  // Hydra's proxy then has the renewed one, and everybody else the old one.
  const seen = await whileAsking(
    cluster,
    "renewed the private CA with its key, then hydra",
    async () => {
      await renew(cluster, "ca");
      await Bun.sleep(5000);
      await renew(cluster, "hydra");
      await until("hydra to show it", () => showsSecret(cluster, "hydra"));
    },
  );
  equal(await inSecret(cluster, "gatelodge-ca-tls", "tls.key"), key, "the key of the CA");
  check(old !== (await inSecret(cluster, "gatelodge-hydra-tls", "ca.crt")), "still the old CA");
  none(seen, ALL, "a renewed CA");
  equal(await restarts(cluster), before, "restarts for a renewed CA");
}

async function breakBrowserCertificate(
  cluster: Cluster,
  ca: Awaited<ReturnType<typeof authority>>,
) {
  const hosts = ["issuer", "id", "admin"].map((name) => `${name}.example.test`);
  const before = await shownToBrowsers(cluster);
  const [next, narrow] = await Promise.all([
    ca.issue({ cn: "edge", hosts }),
    ca.issue({ cn: "edge", hosts: hosts.slice(1) }),
  ]);
  const seen = await whileAsking(
    cluster,
    "a wrong browser certificate, then a good one",
    async () => {
      await changeSecret(cluster, "sso", "public-tls", {
        "tls.crt": narrow.cert,
        "tls.key": narrow.key,
      });
      await until("the edge to refuse it", async () =>
        (await log(cluster, "edge", "edge")).includes(rejected("public", "names")),
      );
      equal(await shownToBrowsers(cluster), before, "the certificate that browsers get");
      await changeSecret(cluster, "sso", "public-tls", {
        "tls.crt": next.cert,
        "tls.key": next.key,
      });
      await until(
        "the good one",
        async () => (await shownToBrowsers(cluster)) === serial(next.cert),
      );
    },
  );
  none(seen, ALL, "the browser certificate");
}

/** Every service finds its way back without a hand, also when all of them have to change over. */
async function replaceCa(cluster: Cluster) {
  const before = await restarts(cluster);
  const old = await inSecret(cluster, "gatelodge-iam-tls", "ca.crt");
  const [block = "", compare = ""] = await commandsOf(
    "operations/certificates.md",
    "## Replace a leaked certificate",
  );
  const withoutRestart = block.replace(/^kubectl .*rollout restart.*$/m, "");
  check(withoutRestart !== block, "the guide restarts in another way");
  await whileAsking(cluster, "another private CA, and nobody restarts anything", async () => {
    await inCluster(cluster, withoutRestart);
    check(old !== (await inSecret(cluster, "gatelodge-iam-tls", "ca.crt")), "still the old CA");
    await restarted(cluster, ["iam/iam", "worker/worker"], before, 180);
    for (const name of Object.keys(SERVERS) as (keyof typeof SERVERS)[])
      await until(`${name} to show it`, () => showsSecret(cluster, name));
    const next = await inSecret(cluster, "gatelodge-edge-tls");
    await until("the edge to use it", async () => (await usedByEdge(cluster)) === next);
    // The pod that asks gets its files at another moment.
    const own = ["exec", ...NS, "insider", "--", "cat", "/secrets/iam/tls.crt"];
    const mine = await inSecret(cluster, "gatelodge-iam-tls");
    await until("the asking pod", async () => (await kubectl(cluster, own)) === mine);
  });
  equal(lines(await inCluster(cluster, compare)).length, 1, "private CAs after the replacement");
  // The same answers as before, from everyone.
  none(await whileAsking(cluster, "with the other CA", () => Bun.sleep(5000)), ALL, "the other CA");
  const after = await restarts(cluster);
  for (const name of Object.keys(before).filter((one) => !/^(iam\/iam|worker\/)/.test(one)))
    equal(after[name], before[name], `restarts of ${name} for another CA`);
}

/** The guide's order, with its commands. PostgreSQL loads its files again without a restart. */
async function changeDatabaseCa(cluster: Cluster, psql: (input: string) => Promise<string>) {
  const blocks = (
    await commandsOf("operations/certificates.md", "## Change the CA of the database")
  ).map((block) => block.replace(/^ {3}/gm, ""));
  const [both, narrow, ...more] = blocks;
  if (!both || !narrow || more.length > 0) throw new Error("the guide has other steps");
  const folder = join(cluster.work, "database-ca");
  await mkdir(folder);
  const [ca, stranger] = [await authority(folder), await authority(folder)];
  const server = await ca.issue({ cn: "postgres", hosts: ["postgres.database.svc"] });
  const files = {
    "old-ca.crt": await inSecret(cluster, "database-ca", "ca.crt"),
    "new-ca.crt": ca.cert,
  };
  for (const [name, content] of Object.entries(files))
    await must(["docker", "exec", "-i", cluster.name, "sh", "-c", `cat > ${name}`], content);

  // In the wrong order nothing ends, because the login service tries it first.
  const before = await restarts(cluster);
  await changeSecret(cluster, "sso", "database-ca", { "ca.crt": stranger.cert });
  for (const name of ["iam", "worker"])
    await until(`${name} to refuse it`, async () =>
      (await log(cluster, name, name)).includes(rejected("database-ca", "chain")),
    );
  equal(await restarts(cluster), before, "restarts for a CA that the database does not use");
  await changeSecret(cluster, "sso", "database-ca", { "ca.crt": files["old-ca.crt"] });
  step("a CA that does not fit the database is refused");

  const ROLES = "('hydra', 'iam_runtime', 'iam_worker')";
  const issuer = (await restarts(cluster))["hydra/hydra"];
  /** Whatever is open says nothing about new connections, so everyone has to make some. */
  const works = async (what: string) => {
    const since = (await psql("SELECT now();")).trim();
    await psql(
      `SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE usename IN ${ROLES};`,
    );
    // The first request may meet a connection that was just closed.
    await Bun.sleep(3000);
    none(await whileAsking(cluster, what, () => Bun.sleep(5000)), ALL, what);
    const opened = `SELECT DISTINCT a.usename, s.ssl FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid)
      WHERE a.usename IN ${ROLES} AND a.backend_start > '${since}' ORDER BY 1;`;
    equal(await psql(opened), "hydra|t\niam_runtime|t\niam_worker|t\n", `${what}: new connections`);
  };
  await inCluster(cluster, both);
  await works("the services trust both CAs of the database");
  await changeSecret(cluster, "database", "tls", { "tls.crt": server.cert, "tls.key": server.key });
  const loaded = ["exec", "-n", "database", "deployment/postgres", "--", "cat", "/tls/tls.crt"];
  await until(
    "the database's new files",
    async () => (await kubectl(cluster, loaded)) === server.cert,
  );
  await psql("SELECT pg_reload_conf();");
  await works("the database has a certificate from its new CA");
  const last = await restarts(cluster);
  await inCluster(cluster, narrow);
  await restarted(cluster, ["iam/iam", "worker/worker"], last);
  await works("only the new CA of the database is left");
  equal((await restarts(cluster))["hydra/hydra"], issuer, "restarts of the issuer");
}

async function readPolicyVersion(cluster: Cluster) {
  const path = "jsonpath={.data.iam\\.json}";
  const config = ["get", "configmap", ...NS, "gatelodge-config", "-o", path];
  ({ policyVersion } = JSON.parse(await kubectl(cluster, config)) as { policyVersion: string });
}
export async function renewServices(cluster: Cluster) {
  await readPolicyVersion(cluster);
  await renewEach(cluster);
}
export async function renewCas(cluster: Cluster, psql: (input: string) => Promise<string>) {
  const folder = join(cluster.work, "renewals");
  await mkdir(folder);
  await readPolicyVersion(cluster);
  await renewCaWithSameKey(cluster);
  await breakBrowserCertificate(cluster, await authority(folder));
  await replaceCa(cluster);
  await changeDatabaseCa(cluster, psql);
}

/** Call it after the search for failed liveness checks, because this makes one fail. */
export async function killWatcher(cluster: Cluster) {
  const before = await restarts(cluster);
  // A shell whose parent is nginx. The one that looks for it has none here.
  const find = `cat /proc/[0-9]*/status | awk '/^Name:/{n=$2} /^Pid:/{p=$2} /^PPid:/{if (n == "sh" && $2 == 1) print p}'`;
  // As if it had died minutes ago, so that nobody has to wait for that. Only the cluster's own check
  // notices it, and starts the container again.
  const kill = `kill -9 $(${find}) && touch -d '3 minutes ago' /etc/tls/.alive`;
  const seen = await whileAsking(
    cluster,
    "the watcher of the edge died, and it started again",
    async () => {
      await kubectl(cluster, ["exec", ...NS, "deployment/gatelodge-edge", "--", "sh", "-c", kill]);
      await restarted(cluster, ["edge/edge"], before, 300);
    },
  );
  none(seen, ["checks", "issuer", "policies"], "a dead watcher at the edge");
  check(seen.login.seconds < 15, "the edge was away too long");
}
