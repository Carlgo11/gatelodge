// Who reaches what in the cluster, and what the proxies answer to those who do.
import { type Cluster, kubectl, tryKubectl, until } from "./cluster.ts";
import { psql } from "./setup.ts";
import { check, equal } from "./steps.ts";

const PORTS = [3000, 3001, 3002, 3592, 3593, 4444, 4445, 8443, 8444, 8445, 8446, 8447, 8448];
const LOGIN = "/admin/oauth2/auth/requests/login?login_challenge=unknown";
const CHECK = "/internal/v1/check";
const METADATA = "/.well-known/openid-configuration";
export const question = JSON.stringify({
  session: "A".repeat(43),
  action: "read",
  resourceId: "5a5a5a5a-0000-4000-8000-000000000001",
});

/** Every port of the installation and the database, as "component:port" with its address. */
async function targets(cluster: Cluster) {
  const list = async (namespace: string, label: string) => {
    const path = `{range .items[*]}{.metadata.labels.${label}} {.status.podIP}{"\\n"}{end}`;
    const running = "--field-selector=status.phase=Running";
    const all = ["get", "pods", "-n", namespace, running, "-l", label.replaceAll("\\", "")];
    const lines = await kubectl(cluster, [...all, "-o", `jsonpath=${path}`]);
    return lines
      .trim()
      .split("\n")
      .map((line) => line.split(" ") as [string, string]);
  };
  const pods = await list("sso", "app\\.kubernetes\\.io/component");
  const [database] = await list("database", "app");
  const found = pods.flatMap(([name, address]) =>
    PORTS.map((port): [string, string] => [`${name}:${port}`, `${address}:${port}`]),
  );
  return new Map([...found, ["postgres:5432", `${database?.[1]}:5432`]]);
}

/** Which of the targets accept a connection from inside a container. */
async function reached(cluster: Cluster, where: string[], all: Map<string, string>) {
  const distroless = where.some((part) => part.endsWith("-worker"));
  const script = distroless
    ? `await Promise.all(process.argv.slice(1).map(async (target) => {
        const [hostname, port] = target.split(":");
        const open = Bun.connect({ hostname, port: Number(port), socket: { data() {} } });
        const late = Bun.sleep(3000).then(() => null);
        if (await Promise.race([open.catch(() => null), late])) console.log(target);
      })); process.exit(0)`
    : `for t in "$@"; do (
        curl -sk -o /dev/null --connect-timeout 3 --max-time 5 -w "$t %{time_connect}\\n" "https://$t/"
      ) & done | grep -v ' 0.000000$' | cut -d' ' -f1; wait`;
  const shell = distroless ? ["bun", "-e", script] : ["sh", "-c", script, "sh"];
  const output = await kubectl(cluster, ["exec", ...where, "--", ...shell, ...all.values()]);
  const open = output.trim().split("\n");
  return [...all].flatMap(([name, address]) => (open.includes(address) ? [name] : [])).sort();
}

/** Compares everything at once, so that one run shows every difference. */
export async function checkBoundaries(cluster: Cluster) {
  const all = await targets(cluster);
  const inPod = (deployment: string, container: string) => [
    ...["-n", "sso", `deployment/gatelodge-${deployment}`, "-c", container],
  ];
  const callers: [string, string[], string[]][] = [
    ["a stranger", ["-n", "elsewhere", "stranger"], ["edge:8443"]],
    ["a neighbor in the same namespace", ["-n", "sso", "neighbor"], ["edge:8443"]],
    [
      "an application",
      ["-n", "applications", "application"],
      ["edge:8443", "iam:8447", "iam:8448"],
    ],
    ["the edge", inPod("edge", "edge"), ["hydra:8444", "iam:8446"]],
    [
      "the login service",
      inPod("iam", "proxy"),
      ["cerbos:8443", "hydra:8444", "hydra:8445", "postgres:5432"],
    ],
    ["the issuer", inPod("hydra", "proxy"), ["postgres:5432"]],
    ["the policy service", inPod("cerbos", "proxy"), []],
    ["the worker", inPod("worker", "worker"), ["hydra:8445", "postgres:5432"]],
  ];
  const status = async (identity: string, method: string, at: string, path: string) => {
    const [service, port] = at.split(":");
    const own = `/tmp/tls/${identity}`;
    const certificate =
      identity === "nobody" ? [] : ["--cert", `${own}/tls.crt`, "--key", `${own}/tls.key`];
    const command = [
      ...["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8"],
      ...["--cacert", "/tmp/tls/iam/ca.crt", ...certificate, "-X", method],
      ...["-H", port === "8446" ? "host: id.example.test" : "x-probe: 1"],
      ...(method === "POST" ? ["-H", "content-type: application/json", "-d", question] : []),
      `https://gatelodge-${service}.sso.svc:${port}${path}`,
    ];
    const wrapped = ["sh", "-c", '"$@" || true', "sh", ...command];
    return Number(await kubectl(cluster, ["exec", "-n", "sso", "insider", "--", ...wrapped]));
  };
  await until(
    "the insider's network policy",
    async () => (await status("iam", "GET", "hydra:8445", LOGIN)) === 404,
  );
  const network = callers.map(async ([who, where, expected]) => {
    // A pod always reaches itself.
    const own = /gatelodge-(\w+)/.exec(where.join(" "))?.[1];
    const others = new Map([...all].filter(([name]) => name.split(":")[0] !== own));
    equal(await reached(cluster, where, others), expected, `what ${who} reaches`);
  });
  const answers: [string, string, string, string, number][] = [
    ["unknown", "GET", "hydra:8445", LOGIN, 403],
    ["demo", "GET", "hydra:8445", LOGIN, 403],
    ["edge", "GET", "hydra:8445", LOGIN, 403],
    ["iam", "GET", "hydra:8445", "/admin/clients", 403],
    ["worker", "GET", "hydra:8445", "/admin/clients", 403],
    ["provision", "GET", "hydra:8445", "/admin/clients", 200],
    ["unknown", "GET", "hydra:8444", METADATA, 403],
    ["edge", "GET", "hydra:8444", METADATA, 200],
    ["unknown", "POST", "cerbos:8443", "/api/check/resources", 403],
    ["edge", "POST", "cerbos:8443", "/api/check/resources", 403],
    ["unknown", "GET", "iam:8446", "/login", 403],
    ["iam", "GET", "iam:8446", "/login", 403],
    ["edge", "GET", "iam:8446", "/login", 200],
    ["unknown", "POST", "iam:8447", CHECK, 403],
    ["edge", "POST", "iam:8447", CHECK, 403],
    // Known, but nobody has that session.
    ["demo", "POST", "iam:8447", CHECK, 401],
    ["metrics", "GET", "iam:8448", "/metrics", 200],
    ["metrics", "POST", "iam:8448", "/metrics", 403],
    ["metrics", "GET", "iam:8448", "/login", 404],
    // It opens nothing else, and no other opens this.
    ["metrics", "POST", "iam:8447", CHECK, 403],
    ["metrics", "GET", "iam:8446", "/login", 403],
    ["metrics", "GET", "hydra:8445", LOGIN, 403],
    ["metrics", "POST", "cerbos:8443", "/api/check/resources", 403],
    ["demo", "GET", "iam:8448", "/metrics", 403],
    ["iam", "GET", "iam:8448", "/metrics", 403],
    ["edge", "GET", "iam:8448", "/metrics", 403],
    // No certificate, one from another CA with the right name, and one that is only for servers.
    ...["nobody", "foreign", "iam-server"].flatMap(
      (identity): [string, string, string, string, number][] => [
        [identity, "GET", "hydra:8445", LOGIN, 400],
        [identity, "GET", "hydra:8444", METADATA, 400],
        [identity, "POST", "cerbos:8443", "/api/check/resources", 400],
        [identity, "GET", "iam:8446", "/login", 400],
        [identity, "POST", "iam:8447", CHECK, 400],
        [identity, "GET", "iam:8448", "/metrics", 400],
      ],
    ),
  ];
  const proxies = answers.map(async ([identity, method, at, path, expected]) =>
    equal(await status(identity, method, at, path), expected, `${identity} ${method} ${at}${path}`),
  );

  const browse = async (host: string, path: string, ...options: string[]) => {
    const address = "gatelodge-edge.sso.svc";
    const command = [
      ...["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "8"],
      ...["--connect-to", `${host}:443:${address}:443`, ...options, `https://${host}${path}`],
    ];
    const wrapped = ["sh", "-c", '"$@" || true', "sh", ...command];
    return Number(
      await kubectl(cluster, ["exec", "-n", "elsewhere", "stranger", "--", ...wrapped]),
    );
  };
  const visits: [string, string, string[], number][] = [
    ["issuer.example.test", METADATA, [], 200],
    ["issuer.example.test", "/admin/clients", [], 404],
    ["issuer.example.test", "/health/ready", [], 404],
    ["id.example.test", "/login", [], 200],
    ["id.example.test", "/health", [], 404],
    ["id.example.test", CHECK, [], 404],
    ["id.example.test", "/login", ["-H", "x-forwarded-host: admin.example.test"], 200],
    // The handshake is refused, and so is a name that differs from the one in it.
    ["unknown.example.test", "/", [], 0],
    ["id.example.test", "/login", ["-H", "host: unknown.example.test"], 421],
  ];
  const edge = visits.map(async ([host, path, options, expected]) =>
    equal(await browse(host, path, ...options), expected, `a visit to ${host}${path} ${options}`),
  );
  const results = await Promise.allSettled([...network, ...proxies, ...edge]);
  const wrong = results.flatMap((r) => (r.status === "rejected" ? [String(r.reason)] : []));
  if (wrong.length > 0) throw new Error(`Boundaries:\n${wrong.join("\n")}`);
  return results.length;
}

/** Every connection is encrypted, and a server with another name is refused. */
export async function checkDatabase(cluster: Cluster) {
  const open = `SELECT DISTINCT a.usename, s.ssl FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid)
    WHERE a.client_addr <> '127.0.0.1' ORDER BY 1;`;
  equal(
    await psql(cluster, open),
    "hydra|t\niam_runtime|t\niam_worker|t\n",
    "database connections",
  );
  const inPod = (name: string) => ["exec", "-n", "sso", `deployment/gatelodge-${name}`, "-c", name];
  const issuer = await tryKubectl(cluster, [
    ...[...inPod("hydra"), "--", "sh", "-c"],
    `DSN=$(echo "$DSN" | sed s/postgres.database/impostor.database/) timeout 10 hydra migrate sql status --read-from-env`,
  ]);
  check(issuer.code !== 0, "the issuer accepted a database with another name");
  check(/certificate is valid for/.test(issuer.stdout + issuer.stderr), issuer.stderr);
  const script = `import { connectDatabase } from "/app/apps/iam/src/database.ts";
    const { database } = await Bun.file(process.env.SSO_CONFIG).json();
    const sql = await connectDatabase({ ...database, host: "impostor.database.svc" }, 1);
    console.log(await sql\`SELECT 1\`.then(() => "accepted", (error) => error.code));
    process.exit(0);`;
  const service = await kubectl(cluster, [...inPod("iam"), "--", "bun", "-e", script]);
  equal(service.trim(), "ERR_TLS_CERT_ALTNAME_INVALID", "the login service and a wrong database");
}
