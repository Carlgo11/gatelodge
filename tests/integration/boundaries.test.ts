import { describe, expect, test } from "bun:test";
import { chmod } from "node:fs/promises";
import { join } from "node:path";
import { readPolicies } from "../../apps/iam/src/policy-package.ts";
import { as, curl, json, stack } from "./probe.ts";
import { compose, run } from "./stack.ts";

const HYDRA = "https://hydra-admin.internal:8445";
const PDP = "https://pdp.internal:8443";
const LOGIN = "/admin/oauth2/auth/requests/login?login_challenge=unknown";
const newClient = (name: string) =>
  json("POST", { client_name: name, redirect_uris: ["https://demo.example.test/cb"] });
const { revision } = await readPolicies(join(import.meta.dir, "../../policies"));
const checkBody = {
  requestId: "probe",
  principal: { id: "person", roles: ["authenticated"], attr: { actionsHere: ["read"] } },
  resources: [
    {
      actions: ["read", "deploy"],
      resource: {
        kind: "project",
        id: "resource",
        policyVersion: revision,
        attr: { application: "demo", key: "staging" },
      },
    },
  ],
};

async function addresses(service: string): Promise<string[]> {
  const { stdout } = await compose(stack, "ps", "-q", service);
  const format = "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}";
  const found = (await run(["docker", "inspect", "-f", format, stdout.trim()])).stdout;
  const list = found.trim().split(/\s+/).filter(Boolean);
  if (list.length === 0) throw new Error(`no address for ${service}`);
  return list;
}

describe("B02 unrelated workload", () => {
  test("control: the probe reaches the public issuer", async () => {
    const url = "https://issuer.example.test/.well-known/openid-configuration";
    const answer = await curl("intruder", url, "--cacert", "/tls/public-ca.pem");
    expect(answer.status).toBe(200);
    expect(JSON.parse(answer.body).issuer).toBe("https://issuer.example.test");
  });

  const targets: [string, string, number[]][] = [
    ["postgres", "postgres", [5432]],
    ["hydra", "hydra-admin.internal", [4444, 4445, 8445]],
    ["cerbos", "pdp.internal", [3592, 3593, 8443]],
  ];
  test.each(targets)("cannot connect to %s by name or address", async (service, name, ports) => {
    const hosts = [name, ...(await addresses(service))];
    const attempts = hosts.flatMap((h) => ports.map((p) => `http://${h}:${p}/`));
    const reached = await Promise.all(
      attempts.map(async (url) => ((await curl("intruder", url)).connected ? url : null)),
    );
    expect(reached.filter(Boolean)).toEqual([]);
  });

  test("the public issuer exposes no admin or registration route", async () => {
    for (const path of ["/admin/clients", "/clients", "/oauth2/register", "/health/ready"]) {
      const url = `https://issuer.example.test${path}`;
      expect((await curl("intruder", url, "--cacert", "/tls/public-ca.pem")).status, path).toBe(
        404,
      );
    }
  });

  test("the issuer gets the path that was allowed, however it was written", async () => {
    const tls = ["--cacert", "/tls/public-ca.pem"];
    const at = (path: string) => curl("intruder", `https://issuer.example.test${path}`, ...tls);
    const plain = await at("/.well-known/jwks.json");
    const disguised = await at("/admin/clients/..%2f..%2f.well-known/jwks.json");
    expect([plain.status, disguised.status]).toEqual([200, 200]);
  });

  test("O07 the issuer's public description agrees with the issuer and with the open routes", async () => {
    const at = (path: string, method = "GET") =>
      curl("intruder", path, "--cacert", "/tls/public-ca.pem", "-X", method);
    const name = "/.well-known/openid-configuration";
    const answer = await at(`https://issuer.example.test${name}`);
    const described = JSON.parse(answer.body) as Record<string, unknown>;
    const internal = await curl(
      "insider",
      `https://hydra-admin.internal:8444${name}`,
      ...as("iam"),
    );
    const own = JSON.parse(internal.body) as Record<string, unknown>;
    expect(own.revocation_endpoint).toBeDefined();
    expect(described.id_token_signing_alg_values_supported).toEqual(
      own.id_token_signing_alg_values_supported,
    );
    const isAddress = (value: unknown) => String(value).startsWith("https://");
    for (const [field, value] of Object.entries(described)) {
      if (isAddress(value)) expect(own[field], field).toBe(value);
      // Hydra names only one claim, and does not know what the login service adds or refuses.
      else if (Array.isArray(value) && field !== "claims_supported")
        for (const entry of value) expect(own[field] as unknown[], field).toContain(entry);
    }
    const addresses = Object.entries(own).filter(
      ([field, value]) => isAddress(value) && field !== "issuer",
    );
    expect(addresses.length).toBeGreaterThan(5);
    // The issuer itself answers 404 to a token request that is not a POST.
    for (const [field, address] of addresses) {
      const { status } = await at(String(address), field === "token_endpoint" ? "POST" : "GET");
      expect(status !== 404, field).toBe(field in described);
    }
  });

  test("no service publishes a host port", async () => {
    const { stdout } = await compose(stack, "ps", "-q");
    const ids = stdout.trim().split("\n");
    expect(ids.length).toBeGreaterThan(5);
    const ports = await run([
      "docker",
      "inspect",
      "-f",
      "{{json .HostConfig.PortBindings}}",
      ...ids,
    ]);
    expect(new Set(ports.stdout.trim().split("\n"))).toEqual(new Set(["{}"]));
  });
});

describe("A04 edge logging", () => {
  test("query strings never reach the log", async () => {
    const url = "https://issuer.example.test/oauth2/auth?code=";
    const trust = ["--cacert", "/tls/public-ca.pem"];
    await curl("intruder", `${url}canary-normal`, ...trust);
    const mismatched = await curl(
      "intruder",
      `${url}canary-host`,
      ...trust,
      "-H",
      "Host: evil.test",
    );
    expect(mismatched.status).toBe(421);
    // Control: the request was logged, just without its query.
    await curl("intruder", "https://issuer.example.test/canary-control", ...trust);
    const logs = await compose(stack, "logs", "--no-color", "edge", "hydra-admin-proxy");
    expect(logs.stdout).toContain("canary-control");
    expect(logs.stdout).not.toMatch(/canary-(normal|host)/);
  });
});

describe("B02 workload on a private network", () => {
  test("cannot bypass the proxies", async () => {
    const direct = [
      ...["hydra-admin.internal:4444", "hydra-admin.internal:4445"],
      ...["pdp.internal:3592", "pdp.internal:3593"],
    ];
    for (const host of direct) {
      expect((await curl("insider", `http://${host}/`)).connected, host).toBe(false);
    }
  });

  test("needs a client certificate", async () => {
    for (const url of [`${HYDRA}${LOGIN}`, `${PDP}/api/check/resources`]) {
      expect((await curl("insider", url, "--cacert", "/tls/ca.pem")).status, url).toBe(400);
    }
  });

  test("a server certificate is not a client identity", async () => {
    expect((await curl("insider", `${HYDRA}${LOGIN}`, ...as("pdp"))).status).toBe(400);
  });

  test("a matching name from another CA is rejected", async () => {
    const at = (name: string) => join(stack.generated, "service", name);
    const made = await run([
      ...["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
      ...["-nodes", "-days", "1", "-subj", "/CN=iam", "-addext", "extendedKeyUsage=clientAuth"],
      ...["-keyout", at("rogue.key"), "-out", at("rogue.pem")],
    ]);
    expect(made.code).toBe(0);
    await chmod(at("rogue.key"), 0o644);
    for (const url of [`${HYDRA}${LOGIN}`, `${PDP}/api/check/resources`]) {
      expect((await curl("insider", url, ...as("rogue"))).status, url).toBe(400);
    }
  });

  test("the public issuer port gives the login service only what the portal's sign-in needs", async () => {
    const at = (path: string) => `https://hydra-admin.internal:8444${path}`;
    const ready = at("/health/ready");
    expect((await curl("insider", ready, "--cacert", "/tls/ca.pem")).status).toBe(400);
    const refused: [string, string][] = [
      ["GET", "/health/ready"],
      ["GET", "/oauth2/auth"],
      ["GET", "/oauth2/token"],
      ["POST", "/oauth2/revoke"],
      ["GET", "/userinfo"],
      ["GET", "/oauth2/sessions/logout"],
      ["POST", "/.well-known/jwks.json"],
    ];
    for (const [method, path] of refused) {
      const answer = await curl("insider", at(path), ...as("iam"), "-X", method);
      expect(answer.status, `${method} ${path}`).toBe(403);
    }
    // What is checked is what is forwarded, so another spelling of an allowed path is refused.
    for (const path of [
      "//oauth2/token",
      "/oauth2/%74oken",
      "/oauth2/token?x=1",
      "/x/../oauth2/token",
    ]) {
      const options = [...as("iam"), "-X", "POST", "--path-as-is"];
      expect((await curl("insider", at(path), ...options)).status, path).toBe(403);
    }
    for (const other of ["demo", "revocation-worker", "hydra-provisioner"])
      expect((await curl("insider", at("/oauth2/token"), ...as(other), "-X", "POST")).status).toBe(
        403,
      );
    const metadata = await curl("insider", at("/.well-known/openid-configuration"), ...as("iam"));
    expect(JSON.parse(metadata.body).issuer).toBe("https://issuer.example.test");
    // Reached, and refused by the issuer itself, because no client secret was sent.
    const token = await curl("insider", at("/oauth2/token"), ...as("iam"), "-X", "POST");
    expect(token.status).toBe(400);
  });

  test("another workload's certificate has no privileges", async () => {
    const check = json("POST", checkBody);
    expect((await curl("insider", `${HYDRA}${LOGIN}`, ...as("demo"))).status).toBe(403);
    const pdp = await curl("insider", `${PDP}/api/check/resources`, ...as("demo"), ...check);
    expect(pdp.status).toBe(403);
  });
});

describe("B02 login service", () => {
  test("reaches login requests", async () => {
    const answer = await curl("insider", `${HYDRA}${LOGIN}`, ...as("iam"));
    expect(answer.status).toBe(404);
    expect(answer.body).toContain('"error"');
  });

  test("cannot list, register or change clients", async () => {
    const url = `${HYDRA}/admin/clients`;
    const attempts = [
      curl("insider", url, ...as("iam")),
      curl("insider", url, ...as("iam"), ...newClient("rogue")),
      curl("insider", `${url}/demo`, ...as("iam"), ...json("PUT", {})),
      curl("insider", `${url}/demo`, ...as("iam"), "-X", "DELETE"),
      curl("insider", `${HYDRA}/admin/keys/x`, ...as("iam")),
    ];
    expect((await Promise.all(attempts)).map((a) => a.status)).toEqual([403, 403, 403, 403, 403]);
  });

  const login = "/admin/oauth2/auth/requests/login";
  const denied: [string, string, string][] = [
    ["iam", "DELETE", "/admin/oauth2/auth/sessions/login"],
    ["iam", "DELETE", "/admin/oauth2/auth/sessions/consent"],
    ["iam", "PUT", login],
    ["iam", "POST", `${login}/accept`],
    ["iam", "GET", "/admin/oauth2/introspect"],
    ["iam", "GET", "/admin/oauth2/auth/requests/logout"],
    ["iam", "PUT", "/admin/oauth2/auth/requests/logout/accept"],
    ["hydra-provisioner", "DELETE", "/admin/clients/demo"],
    ["hydra-provisioner", "PATCH", "/admin/clients/demo"],
    ["hydra-provisioner", "PUT", `${login}/accept`],
    ["hydra-provisioner", "DELETE", "/admin/oauth2/auth/sessions/login"],
    ["revocation-worker", "GET", login],
    ["revocation-worker", "POST", "/admin/clients"],
    ["revocation-worker", "GET", "/admin/oauth2/auth/sessions/consent"],
    ["demo", "GET", "/admin/clients"],
    ["demo", "DELETE", "/admin/oauth2/auth/sessions/login"],
  ];
  test.each(denied)("the provider refuses %s %s %s", async (identity, method, path) => {
    const answer = await curl("insider", `${HYDRA}${path}`, ...as(identity), "-X", method);
    expect(answer.status).toBe(403);
  });

  test("the provisioner reaches client IDs with a dot", async () => {
    const answer = await curl("insider", `${HYDRA}/admin/clients/a.b`, ...as("hydra-provisioner"));
    expect(answer.status).toBe(404);
  });

  test("the provider receives the path that was checked", async () => {
    const url = `${HYDRA}/admin/clients/../oauth2/auth/requests/login`;
    const answer = await curl("insider", url, ...as("iam"));
    expect(answer.status).toBe(400);
    expect(answer.body).toContain('"error"');
    expect((await curl("insider", url, ...as("hydra-provisioner"))).status).toBe(403);
  });

  test("cannot disguise the path", async () => {
    const prefix = `${HYDRA}${login}`;
    const put = await curl("insider", `${prefix}/accept%0a`, ...as("iam"), "-X", "PUT");
    expect(put.status).toBe(403);
    for (const path of ["/../../../../clients", "/..%2f..%2f..%2f..%2fclients", "%0a"]) {
      expect((await curl("insider", `${prefix}${path}`, ...as("iam"))).status, path).toBe(403);
    }
  });

  test("client provisioning is a separate identity without login privileges", async () => {
    const url = `${HYDRA}/admin/clients`;
    const created = await curl("insider", url, ...as("hydra-provisioner"), ...newClient("probe"));
    expect(created.status).toBe(201);
    expect((await curl("insider", `${HYDRA}${LOGIN}`, ...as("hydra-provisioner"))).status).toBe(
      403,
    );
  });

  test("only the revocation worker ends provider sessions", async () => {
    const url = `${HYDRA}/admin/oauth2/auth/sessions/login?subject=nobody`;
    const attempt = (identity: string) => curl("insider", url, ...as(identity), "-X", "DELETE");
    expect((await attempt("iam")).status).toBe(403);
    expect((await attempt("revocation-worker")).status).toBe(204);
    const clients = await curl("insider", `${HYDRA}/admin/clients`, ...as("revocation-worker"));
    expect(clients.status).toBe(403);
  });

  test("asks the policy service for an exact decision and nothing else", async () => {
    const url = `${PDP}/api/check/resources`;
    const answer = await curl("insider", url, ...as("iam"), ...json("POST", checkBody));
    expect(answer.status).toBe(200);
    expect(JSON.parse(answer.body).results[0].actions).toEqual({
      read: "EFFECT_ALLOW",
      deploy: "EFFECT_DENY",
    });
    const suffixed = await curl("insider", `${url}%0a`, ...as("iam"), ...json("POST", checkBody));
    expect(suffixed.status).toBe(403);
    expect((await curl("insider", `${PDP}/_cerbos/metrics`, ...as("iam"))).status).toBe(403);
  });
});
