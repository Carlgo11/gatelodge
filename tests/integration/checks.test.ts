import { beforeAll, expect, test } from "bun:test";
import { readPolicies } from "../../apps/iam/src/policy-package.ts";
import { as, curl, json, type Probe, psql, stack } from "./probe.ts";
import { DEPLOY_GRANT, PRODUCTION, REFERENCE, STAGING, seed } from "./seed.ts";
import { compose, ROOT } from "./stack.ts";

const CHECK = "https://iam.internal:8447/internal/v1/check";
beforeAll(seed);

const ask = async (identity: string, body: object, ...extra: string[]) => {
  const from: Probe = "insider";
  const { status, body: text } = await curl(
    from,
    CHECK,
    ...as(identity),
    ...json("POST", body),
    ...extra,
  );
  return { status, ...(text.startsWith("{") ? JSON.parse(text) : {}) };
};
const read = { session: REFERENCE, action: "read", resourceId: STAGING };

test("P01 a registered application gets exact decisions, and a revoked grant ends the next one", async () => {
  expect(await ask("demo", read)).toMatchObject({ status: 200, decision: "allow" });
  expect(await ask("demo", { ...read, resourceId: PRODUCTION })).toMatchObject({
    decision: "deny",
  });
  const deploy = { ...read, action: "deploy", change: { version: "1" } };
  const offered = await ask("demo", deploy);
  expect(offered).toMatchObject({ decision: "step_up", operation: expect.any(String) });
  expect(Object.keys(offered).sort()).toEqual([
    "decision",
    "expiresAt",
    "id",
    "operation",
    "status",
  ]);

  const revoke = `UPDATE iam.grants SET revoked_at = now() WHERE id = '${DEPLOY_GRANT}'`;
  expect((await psql("iam_runtime", "iam-runtime", "iam", revoke)).code).toBe(0);
  const next = await ask("demo", deploy);
  expect(next).toMatchObject({ status: 200, decision: "deny" });
  // No explanation leaves the service.
  expect(Object.keys(next).sort()).toEqual(["decision", "id", "status"]);
});

test("B02 only registered applications ask, and only with their own reference", async () => {
  expect(await ask("other", read)).toMatchObject({ status: 401, error: "session_ended" });
  for (const identity of ["iam", "edge", "revocation-worker", "hydra-provisioner"])
    expect((await ask(identity, read)).status, identity).toBe(403);
  const ca = ["--cacert", "/tls/ca.pem"];
  expect((await curl("insider", CHECK, ...ca, ...json("POST", read))).status).toBe(400);
  // The certificate decides, whatever the caller writes in the header.
  for (const header of ["x-sso-service: demo", "X-SSO-Service: demo", "x_sso_service: demo"])
    expect((await ask("other", read, "-H", header)).status, header).toBe(401);
  expect((await curl("insider", "http://iam.internal:3001/internal/v1/check")).connected).toBe(
    false,
  );
  expect((await curl("intruder", CHECK, "-k")).connected).toBe(false);
});

test("an operation nobody started is refused through the real proxy", async () => {
  const body = { ...read, action: "deploy", operation: crypto.randomUUID() };
  const url = CHECK.replace("check", "operations");
  const { status } = await curl("insider", url, ...as("demo"), ...json("POST", body));
  expect(status).toBe(409);
});

test("a browser cannot reach the check API or pose as an application", async () => {
  const forged = ["-H", "x-sso-service: demo", "-H", "origin: https://id.example.test"];
  const trust = ["--cacert", "/tls/public-ca.pem"];
  for (const path of ["/internal/v1/check", "/internal/v1/operations"]) {
    const url = `https://id.example.test${path}`;
    const answer = await curl("intruder", url, ...trust, ...forged, ...json("POST", read));
    expect([403, 404]).toContain(answer.status);
    expect(answer.body).not.toContain("decision");
  }
  const hopping = await curl(
    "insider",
    "https://iam.internal:8446/internal/v1/check",
    ...as("edge"),
    "-H",
    "host: id.example.test",
    "-H",
    "x-sso-service: demo",
    ...json("POST", read),
  );
  expect(hopping.body).not.toContain("decision");
});

test("malformed questions are refused before anything is decided", async () => {
  for (const body of [
    {},
    { ...read, principalId: crypto.randomUUID() },
    { ...read, groups: ["owners"] },
    { ...read, resourceId: "staging" },
    { ...read, session: "short" },
    { ...read, action: "read\n" },
  ])
    expect((await ask("demo", body)).status, JSON.stringify(body)).toBe(400);
  expect((await ask("demo", { ...read, change: { note: "x".repeat(20_000) } })).status).toBe(413);
});

test("P07 the service logs which policy files it expects", async () => {
  const { stdout } = await compose(stack, "logs", "--no-color", "iam");
  expect(stdout).toContain(
    `"expectedPolicyDigest":"${(await readPolicies(`${ROOT}/policies`)).digest}"`,
  );
});
