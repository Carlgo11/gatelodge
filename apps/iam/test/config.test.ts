import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  isLoginOrigin,
  isRegisteredCallback,
  loadConfig,
  parseConfig,
  resolveSite,
} from "../src/config.ts";

const PROXY = "10.10.0.2";

function profile(zone: string) {
  return {
    issuer: `https://issuer.${zone}`,
    loginOrigin: `https://id.${zone}`,
    adminOrigin: `https://admin.${zone}`,
    rpId: `id.${zone}`,
    trustedProxies: [PROXY],
    trustRoots: ["/etc/sso/ca.pem"],
    policyVersion: "2026-01",
    issuerAdmin: {
      origin: "https://hydra-admin.internal:8445",
      certificateFile: "/etc/sso/iam.pem",
      keyFile: "/etc/sso/iam.key",
    },
    policyService: {
      origin: "https://pdp.internal:8443",
      certificateFile: "/etc/sso/iam.pem",
      keyFile: "/etc/sso/iam.key",
      policies: "/etc/sso/policies",
    },
    database: {
      host: "postgres",
      port: 5432,
      name: "iam",
      user: "iam_runtime",
      passwordFile: "/run/secrets/iam-db",
      tls: { mode: "verify", caFile: "/etc/sso/db-ca.pem" },
    },
    portal: {
      clientSecretFile: "/etc/sso/portal-secret",
      issuerOrigin: "https://hydra-admin.internal:8444",
    },
    clients: [
      {
        clientId: "demo",
        serviceIdentity: "demo-backend",
        callbacks: [`https://demo.${zone}/auth/callback`],
      },
    ],
  };
}

const ZONES = ["example.test", "login.example.org"] as const;

describe("B01 configuration", () => {
  for (const zone of ZONES) {
    test(`loads canonical origins for ${zone}`, () => {
      const config = parseConfig(profile(zone));
      expect(config.loginOrigin).toBe(`https://id.${zone}`);
      expect(config.rpId).toBe(`id.${zone}`);
      expect(isLoginOrigin(config, `https://id.${zone}`)).toBe(true);
      expect(isRegisteredCallback(config, "demo", `https://demo.${zone}/auth/callback`)).toBe(true);
    });
  }

  test("PV7 a policy version of any form loads, because it must not stop sign-in", () => {
    const long = `${"a".repeat(60)}_${"0".repeat(64)}`;
    for (const policyVersion of [
      "r1",
      "office_1",
      "2026-01",
      long,
      "office_1_54442b8a2cc4…",
      " x\n",
    ])
      expect(parseConfig({ ...profile("example.test"), policyVersion }).policyVersion).toBe(
        policyVersion,
      );
  });

  test("refuses a time zone that does not exist", () => {
    const zoned = (timeZone: string) => parseConfig({ ...profile("example.test"), timeZone });
    expect(zoned("Europe/Stockholm").timeZone).toBe("Europe/Stockholm");
    expect(() => zoned("Europe/Nowhere")).toThrow("timeZone");
  });

  test("rejects an untrusted login origin", () => {
    const config = parseConfig(profile("example.test"));
    for (const origin of [
      null,
      "null",
      "",
      "https://evil.test",
      "http://id.example.test",
      "https://id.example.test:8443",
      "https://id.example.test/",
      "https://id.example.test.evil.test",
      "https://admin.example.test",
    ]) {
      expect(isLoginOrigin(config, origin), String(origin)).toBe(false);
    }
  });

  test("one profile rejects the other's origin and callbacks", () => {
    const [a, b] = ZONES.map((z) => ({ zone: z, config: parseConfig(profile(z)) }));
    if (!a || !b) throw new Error("two profiles required");
    for (const [own, other] of [
      [a, b],
      [b, a],
    ] as const) {
      expect(isLoginOrigin(own.config, other.config.loginOrigin)).toBe(false);
      expect(
        isRegisteredCallback(own.config, "demo", `https://demo.${other.zone}/auth/callback`),
      ).toBe(false);
    }
  });

  test("callbacks match exactly and only for their own client", () => {
    const config = parseConfig(profile("example.test"));
    const own = "https://demo.example.test/auth/callback";
    expect(isRegisteredCallback(config, "admin", own)).toBe(false);
    const portal = "https://admin.example.test/auth/callback";
    expect(isRegisteredCallback(config, "admin", portal)).toBe(true);
    const { portal: _, ...without } = profile("example.test");
    expect(isRegisteredCallback(parseConfig(without), "admin", portal)).toBe(false);
    expect(isRegisteredCallback(config, "unknown", own)).toBe(false);
    expect(isRegisteredCallback(config, "demo", `${own}/`)).toBe(false);
    expect(isRegisteredCallback(config, "demo", `${own}?next=x`)).toBe(false);
  });

  const base = profile("example.test");
  const demo = {
    clientId: "demo",
    serviceIdentity: "demo-backend",
    callbacks: ["https://demo.example.test/cb"],
  };
  const elsewhere = {
    clientId: "other",
    serviceIdentity: "other-backend",
    callbacks: ["https://other.example.test/cb"],
  };
  const client = (change: object) => ({ clients: [{ ...demo, ...change }] });
  const callback = (url: string) => client({ callbacks: [url] });
  const database = (change: object) => ({ database: { ...base.database, ...change } });
  const invalid: [string, Record<string, unknown>][] = [
    ["RP ID set to the parent zone", { rpId: "example.test" }],
    ["RP ID of an unrelated host", { rpId: "evil.test" }],
    ["RP ID of a sibling host", { rpId: "admin.example.test" }],
    ["insecure issuer", { issuer: "http://issuer.example.test" }],
    ["issuer with a query", { issuer: "https://issuer.example.test?x=1" }],
    ["issuer with credentials", { issuer: "https://u:p@issuer.example.test" }],
    ["insecure login origin", { loginOrigin: "http://id.example.test" }],
    ["wildcard login origin", { loginOrigin: "https://*.example.test", rpId: "*.example.test" }],
    ["login origin with a path", { loginOrigin: "https://id.example.test/login" }],
    ["non-canonical login origin", { loginOrigin: "https://ID.example.test" }],
    ["IP address login origin", { loginOrigin: "https://192.0.2.1", rpId: "192.0.2.1" }],
    ["admin sharing the login host", { adminOrigin: "https://id.example.test" }],
    ["issuer sharing the login host", { issuer: "https://id.example.test" }],
    ["no trust roots", { trustRoots: [] }],
    ["missing trust roots", { trustRoots: undefined }],
    ["relative trust root path", { trustRoots: ["ca.pem"] }],
    ["wildcard proxy", { trustedProxies: ["*"] }],
    ["proxy range", { trustedProxies: ["0.0.0.0/0"] }],
    ["wildcard callback", callback("https://*.example.test/cb")],
    ["wildcard callback path", callback("https://a.test/*")],
    ["insecure callback", callback("http://a.test/cb")],
    ["callback with a fragment", callback("https://a.test/cb#x")],
    ["client without callbacks", client({ callbacks: [] })],
    ["duplicate client", { clients: [demo, { ...elsewhere, clientId: "demo" }] }],
    [
      "shared service identity",
      { clients: [demo, { ...elsewhere, serviceIdentity: "demo-backend" }] },
    ],
    [
      "RP ID covering issuer and admin",
      { loginOrigin: "https://example.test", rpId: "example.test" },
    ],
    ["admin host below the RP ID", { adminOrigin: "https://admin.id.example.test" }],
    ["callback host below the RP ID", callback("https://app.id.example.test/cb")],
    ["callback on the login host", callback(`${base.loginOrigin}/cb`)],
    ["callback on the issuer host", callback(`${base.issuer}/cb`)],
    ["ordinary client on the admin host", callback(`${base.adminOrigin}/cb`)],
    [
      "callback shared by two clients",
      { clients: [demo, { ...elsewhere, callbacks: demo.callbacks }] },
    ],
    ["the portal among the applications", client({ clientId: "admin" })],
    ["a return to another host", client({ confirmed: "https://evil.test/x" })],
    ["a link to another host", client({ launch: "https://evil.test/x" })],
    ["infrastructure identity", client({ serviceIdentity: "iam" })],
    ["mixed-case identity", client({ serviceIdentity: "Demo-backend" })],
    ["database host with extra parameters", database({ host: "db.test:1/x?sslmode=disable" })],
    ["unspecified database transport", database({ tls: undefined })],
    ["unverified database TLS", database({ tls: { mode: "require" } })],
    ["development mode", { developmentMode: true }],
    ["inline database password", database({ password: "x" })],
    ["missing policy version", { policyVersion: "" }],
  ];
  test.each(invalid)("rejects %s", (_name, change) => {
    expect(() => parseConfig({ ...base, ...change })).toThrow();
  });

  test("errors name the field without echoing its value", () => {
    let message = "";
    try {
      parseConfig({ ...base, issuer: "https://u:canary-secret@issuer.example.test" });
    } catch (error) {
      message = String(error);
    }
    expect(message).toContain("issuer");
    expect(message).not.toContain("canary-secret");
  });

  test("parsed configuration cannot be changed", () => {
    const config = parseConfig(profile("example.test"));
    expect(() => {
      (config as { loginOrigin: string }).loginOrigin = "https://evil.test";
    }).toThrow();
    expect(config.clients[0]?.callbacks).toHaveLength(1);
    expect(Object.isFrozen(config.clients[0]?.callbacks)).toBe(true);
  });
});

describe("B01 host resolution", () => {
  const config = parseConfig(profile("example.test"));
  const from = (host: string | null, forwardedHost: string | null = null) =>
    resolveSite(config, { peerAddress: "203.0.113.9", host, forwardedHost });

  test("maps only configured hosts", () => {
    expect(from("id.example.test")).toBe("login");
    expect(from("admin.example.test")).toBe("admin");
    for (const host of [null, "", "evil.test", "example.test", "id.example.test:8443"]) {
      expect(from(host), String(host)).toBeNull();
    }
  });

  test("a forwarded host from an untrusted peer is ignored", () => {
    expect(from("id.example.test", "admin.example.test")).toBe("login");
    expect(from("evil.test", "id.example.test")).toBeNull();
  });

  test("a trusted proxy may select a configured host only", () => {
    const via = (forwardedHost: string) =>
      resolveSite(config, { peerAddress: PROXY, host: "iam:3000", forwardedHost });
    expect(via("admin.example.test")).toBe("admin");
    expect(via("evil.test")).toBeNull();
    expect(via("evil.test, id.example.test")).toBeNull();
  });
});

/** A CA that was valid on one day of 2020. Older versions of openssl can't make one. Nobody has its key. */
const EXPIRED = `-----BEGIN CERTIFICATE-----
MIIBYTCCAQagAwIBAgIUTNMHkm3nj+gi+KW2fxJVEEF8tpcwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZXhwaXJlZC5wZW0wHhcNMjAwMTAxMDAwMDAwWhcNMjAwMTAy
MDAwMDAwWjAWMRQwEgYDVQQDDAtleHBpcmVkLnBlbTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABCGAXug7ndPRgve/jKUEPSqWw0Z4gzJB1sXQT1L96+NGPa3mZfUe
1q8i3l1yvT2SV0HwX/402D8yJQ4h7hU0T6SjMjAwMB0GA1UdDgQWBBTTebsr6EGL
PcbT/Uyl7iAnc5tr6zAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYC
IQDx7bEv/+Z8nNc4rJWtbV+26PBspS81QJiQLjJKbroXJQIhAKwbZ0gJPHFD8Qra
qda3X2vUM9YEb09DtYqArQxQV+xv
-----END CERTIFICATE-----
`;
describe("B01 trust roots on disk", () => {
  let dir = "";
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "sso-config-"));
  });
  afterAll(() => rm(dir, { recursive: true, force: true }));

  async function certificate(name: string, isCa: boolean) {
    const path = join(dir, name);
    const run = Bun.spawnSync([
      ..."openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes".split(" "),
      ...["-days", "1"],
      ...["-subj", `/CN=${name}`, "-addext", `basicConstraints=critical,CA:${isCa}`],
      ...["-keyout", join(dir, "discarded.key"), "-out", path],
    ]);
    if (!run.success) throw new Error(run.stderr.toString());
    return path;
  }
  async function load(trustRoot: string) {
    const path = join(dir, "config.json");
    await Bun.write(path, JSON.stringify({ ...profile("example.test"), trustRoots: [trustRoot] }));
    return loadConfig(path);
  }

  test("loads with a CA certificate", async () => {
    const root = await certificate("root.pem", true);
    expect((await load(root)).trustRoots).toEqual([root]);
  });

  test("rejects absent, malformed and non-CA roots", async () => {
    await Bun.write(join(dir, "junk.pem"), "not a certificate");
    const leaf = await certificate("leaf.pem", false);
    const ca = await certificate("ca.pem", true);
    const bundle = join(dir, "bundle.pem");
    await Bun.write(bundle, (await Bun.file(ca).text()) + (await Bun.file(leaf).text()));
    const expired = join(dir, "expired.pem");
    await Bun.write(expired, EXPIRED);
    const unusable = [join(dir, "absent.pem"), join(dir, "junk.pem"), leaf, bundle, expired];
    for (const root of unusable) {
      await expect(load(root), root).rejects.toThrow("trustRoots");
    }
  });
});
