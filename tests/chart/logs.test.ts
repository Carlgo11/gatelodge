// A04: what nginx writes when it runs out of connections. At the levels "alert" and "crit" it quotes
// the request with its query, which holds codes and challenges, and anybody on the network can cause it.
import { afterAll, beforeAll, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type Authority, authority } from "../authority.ts";
import { ROOT, run } from "../integration/stack.ts";
import { CHART, helm, VALUES } from "./helm.ts";

const read = (path: string) => Bun.file(join(ROOT, path)).text();
const FILES = "deploy/helm/gatelodge/files/nginx";
const HOSTS = ["issuer", "id", "admin", "demo", "other"].map((name) => `${name}.example.test`);
const INSIDE = ["iam.internal", "hydra-admin.internal", "hydra-public.internal", "pdp.internal"];
const PODS = ["iam", "hydra", "cerbos"].map((name) => `gatelodge-${name}.sso.svc`);

let work: string;
let ca: Authority;
const started: string[] = [];
beforeAll(async () => {
  work = await mkdtemp(join(tmpdir(), "sso-logs-"));
  ca = await authority(work);
});
afterAll(async () => {
  if (started.length > 0) await run(["docker", "rm", "-fv", ...started]);
  await rm(work, { recursive: true, force: true });
});

/** The image's own main file, with these below it, one worker and few connections. */
async function start(configs: Record<string, string>, client: string) {
  const folder = await mkdtemp(join(work, "nginx-"));
  const put = (name: string, content: string) => Bun.write(join(folder, name), content);
  const [server, own] = await Promise.all([
    ca.issue({ cn: "server", hosts: [...HOSTS, ...INSIDE] }),
    ca.issue({ cn: client, usage: "clientAuth" }),
  ]);
  const tls = {
    ...{ "server.pem": server.cert, "server.key": server.key, "ca.pem": ca.cert },
    ...{ "client.pem": own.cert, "client.key": own.key, "service-ca.pem": ca.cert },
  };
  for (const [name, content] of Object.entries(tls)) await put(`tls/${name}`, content);
  for (const [name, content] of Object.entries(configs)) await put(`conf.d/${name}`, content);
  await put("discovery.conf", await read(`${FILES}/discovery.conf`));
  await run(["chmod", "-R", "a+rX", work]);
  const image =
    /nginx:1\S+@sha256:[0-9a-f]{64}/.exec(await read("deploy/dev/compose.yml"))?.[0] ?? "";
  const name = `sso-logs-${crypto.randomUUID().slice(0, 8)}`;
  started.push(name);
  const few =
    "sed -e 's/worker_connections .*/worker_connections 24;/' -e 's/^worker_processes .*/worker_processes 1;/' /etc/nginx/nginx.conf > /tmp/nginx.conf";
  const main = `${few} && mkdir -p /tmp/conf.d && sed -i 's#include /etc/nginx/conf.d#include /given/conf.d#; s#include  *mime#include /etc/nginx/mime#' /tmp/nginx.conf && exec nginx -c /tmp/nginx.conf -g 'daemon off;'`;
  const { code, stderr } = await run([
    ...["docker", "run", "-d", "--name", name, "--network", "none"],
    ...[...INSIDE, ...PODS].flatMap((host) => ["--add-host", `${host}:127.0.0.1`]),
    ...["-v", `${folder}:/given:ro`, "-v", `${join(folder, "tls")}:/etc/tls:ro`],
    ...["-v", `${join(folder, "discovery.conf")}:/etc/nginx/discovery.conf:ro`],
    ...["--entrypoint", "sh", image, "-c", main],
  ]);
  if (code !== 0) throw new Error(stderr);
  return {
    inside: (script: string) => run(["docker", "exec", name, "bash", "-c", script]),
    log: async () => {
      const { stdout, stderr: errors } = await run(["docker", "logs", name]);
      return stdout + errors;
    },
    ended: async () => (await run(["docker", "wait", name])).stdout.trim(),
  };
}

const rendered = async () => {
  const { stdout } = await helm("template", "gatelodge", CHART, "-n", "sso", "-f", VALUES);
  const config = stdout
    .split(/^---$/m)
    .map(
      (part) =>
        Bun.YAML.parse(part) as {
          metadata: { name: string };
          data?: Record<string, string>;
        } | null,
    )
    .find((one) => one?.metadata.name === "gatelodge-config" && one.data);
  return config?.data?.["edge.conf"] ?? "";
};
const dev = async (...names: string[]) =>
  Object.fromEntries(
    await Promise.all(
      names.map(async (name, i) => [`${i}-${name}`, await read(`deploy/dev/nginx/${name}`)]),
    ),
  ) as Record<string, string>;

const LOGIN = "https://id.example.test";
const AUTH = "https://issuer.example.test";
type Case = [string, string, string[], () => Promise<Record<string, string>>];
const cases: Case[] = [
  [
    "the edge",
    "edge",
    [`${LOGIN}:8443/login`, `${AUTH}:8443/oauth2/auth`],
    async () => ({ "a.conf": await rendered() }),
  ],
  [
    "the proxy of the login service",
    "edge",
    ["https://iam.internal:8446/login"],
    async () => ({ "a.conf": await read(`${FILES}/iam.conf`) }),
  ],
  [
    "its port for applications",
    "demo",
    ["https://iam.internal:8447/internal/v1/check"],
    async () => ({ "a.conf": await read(`${FILES}/iam.conf`) }),
  ],
  [
    "the proxy of the issuer",
    "iam",
    ["https://hydra-admin.internal:8445/admin/oauth2/auth/requests/login"],
    async () => ({ "a.conf": await read(`${FILES}/hydra-admin.conf`) }),
  ],
  [
    "the issuer's public port",
    "edge",
    ["https://hydra-admin.internal:8444/oauth2/auth"],
    async () => ({ "a.conf": await read(`${FILES}/hydra-admin.conf`) }),
  ],
  [
    "the proxy of the policy service",
    "iam",
    ["https://pdp.internal:8443/api/check/resources"],
    async () => ({ "a.conf": await read(`${FILES}/pdp.conf`) }),
  ],
  [
    "the edge in development",
    "edge",
    [`${LOGIN}/login`, `${AUTH}/oauth2/auth`],
    () => dev("edge.conf", "edge-iam.conf"),
  ],
  [
    "the demo's edge",
    "edge",
    ["https://demo.example.test/auth/callback"],
    // Here no name server knows the application, and nginx has to get as far as asking it.
    async () => {
      const all = await dev("edge.conf", "edge-demo.conf");
      const demo = all["1-edge-demo.conf"] ?? "";
      const direct = demo.replace("http://$application-app:3000", "http://127.0.0.1:3000");
      if (direct === demo) throw new Error("the demo's edge changed");
      return { ...all, "1-edge-demo.conf": direct };
    },
  ],
];
test.each(cases)(
  "A04 %s never quotes a request in its log",
  async (_, client, urls, configs) => {
    const nginx = await start(await configs(), client);
    const port = /:(\d+)\//.exec(urls[0] ?? "")?.[1] ?? "443";
    const post = /check/.test(urls[0] ?? "") ? "-X POST" : "";
    const ask = urls
      .map((url) => {
        const { hostname } = new URL(url);
        const own = "--cert /etc/tls/client.pem --key /etc/tls/client.key";
        return `curl -qsk -o /dev/null -w '%{http_code}\\n' --max-time 2 ${own} ${post} --resolve ${hostname}:${port}:127.0.0.1 '${url}?code=canary&login_challenge=canary'`;
      })
      .join("\n");
    // Each has begun a handshake, because nginx closes silent ones when it needs room.
    // One connection more each time, so that at some point nginx takes the request and nothing is left for
    // the rest of its way.
    const { stdout } = await nginx.inside(
      `for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:${port}/ && break; sleep 0.1; done
     for i in $(seq 26); do exec {held}<>/dev/tcp/127.0.0.1/${port}; printf '\\x16\\x03\\x01' >&$held; ${ask}; done`,
    );
    const codes = stdout.split("\n");
    expect(codes, "a request that was taken and had no connection left").toContain("500");
    const log = await nginx.log();
    expect(log).not.toContain("canary");
    // What is left to find it by. The login service's proxy writes none, and the edge in front of it does.
    if (!urls[0]?.includes("//iam.internal")) expect(log).toMatch(/ 500$/m);
  },
  60_000,
);

/** What stands behind a proxy, and answers with headers of about this size. */
const behind = (port: string, size: number) => `server {
  listen ${port}${port.startsWith("8") ? " ssl" : ""};
  ssl_certificate /etc/tls/server.pem;
  ssl_certificate_key /etc/tls/server.key;
  location / { ${`add_header X-Part ${"x".repeat(990)} always; `.repeat(size / 1000)} return 302 /; }
}`;
const LARGE = 7000;
const ways: [string, string, string, () => Promise<Record<string, string>>][] = [
  [
    "the edge, from the login service",
    `${LOGIN}:8443/login`,
    "8446",
    async () => ({ "a.conf": await rendered() }),
  ],
  [
    "the edge, from the issuer",
    `${AUTH}:8443/oauth2/auth`,
    "8444",
    async () => ({ "a.conf": await rendered() }),
  ],
  [
    "the edge in development, from the login service",
    `${LOGIN}:443/login`,
    "8446",
    () => dev("edge.conf", "edge-iam.conf"),
  ],
  [
    "the edge in development, from the issuer",
    `${AUTH}:443/oauth2/auth`,
    "8444",
    () => dev("edge.conf", "edge-iam.conf"),
  ],
  [
    "the proxy of the login service",
    "https://iam.internal:8446/login",
    "3000",
    async () => ({ "a.conf": await read(`${FILES}/iam.conf`) }),
  ],
  [
    "the issuer's public port",
    "https://hydra-admin.internal:8444/oauth2/auth",
    "4444",
    async () => ({ "a.conf": await read(`${FILES}/hydra-admin.conf`) }),
  ],
];
test.each(ways)(
  "O01 the long answers of a sign-in get through %s",
  async (_, url, port, configs) => {
    const nginx = await start({ ...(await configs()), "z.conf": behind(port, LARGE) }, "edge");
    const { hostname, port: at } = new URL(url);
    const ask = `curl -qsk -o /dev/null -w '%{http_code} %{size_header}' --cert /etc/tls/client.pem --key /etc/tls/client.key --resolve ${hostname}:${at || 443}:127.0.0.1 '${url}'`;
    const { stdout } = await nginx.inside(
      `for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:${at || 443}/ && break; sleep 0.1; done; ${ask}`,
    );
    const [code, size] = stdout.split(" ");
    expect([code, Number(size) > LARGE], await nginx.log()).toEqual(["302", true]);
  },
  30_000,
);

test("A04 a wrong configuration and a missing certificate are still said", async () => {
  const good = await read(`${FILES}/pdp.conf`);
  const wrong: [string, string][] = [
    [good.replace("client_max_body_size", "client_max_nonsense"), "unknown directive"],
    [good.replace("/etc/tls/server.pem", "/etc/tls/gone.pem"), "cannot load certificate"],
    [
      good.replace("listen 8443 ssl;", "listen 8443 ssl; listen 192.0.2.1:9;"),
      "bind() to 192.0.2.1:9 failed",
    ],
  ];
  for (const [config, sentence] of wrong) {
    const nginx = await start({ "a.conf": config }, "iam");
    expect(await nginx.ended()).toBe("1");
    expect(await nginx.log()).toContain(sentence);
  }
}, 60_000);
