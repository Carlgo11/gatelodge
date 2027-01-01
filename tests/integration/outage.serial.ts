// Runs last and alone, because it takes the policy service away.
import { expect, test } from "bun:test";
import { join } from "node:path";
import { as, curl, json, psql, stack } from "./probe.ts";
import { DEPLOY_GRANT, REFERENCE, STAGING } from "./seed.ts";
import { compose, type IamConfig, restartIam } from "./stack.ts";

const ask = async (action: string) => {
  const body = { session: REFERENCE, action, resourceId: STAGING };
  const url = "https://iam.internal:8447/internal/v1/check";
  const answer = await curl("insider", url, ...as("demo"), ...json("POST", body));
  return { status: answer.status, ...JSON.parse(answer.body) };
};

test("sign-in stays quick while an application floods the check API", async () => {
  const body = JSON.stringify({ session: REFERENCE, action: "read", resourceId: STAGING });
  const flood = compose(
    ...([stack, "exec", "-T", "insider", "curl", "-sS", "-Z", "--parallel-max", "100"] as const),
    ...[...as("demo"), "-H", "content-type: application/json", "-d", body, "-o", "/dev/null"],
    ...["-w", "%{http_code}\n", "https://iam.internal:8447/internal/v1/check?n=[1-6000]"],
  );
  let flooding = true;
  let slowest = Number.POSITIVE_INFINITY;
  flood.finally(() => {
    flooding = false;
  });
  try {
    const trust = ["--cacert", "/tls/public-ca.pem"];
    const login = "https://id.example.test/login";
    const { body: page } = await curl("neighbor", login, ...trust, "-c", "/tmp/flood");
    const token = /name="csrf" content="([^"]+)"/.exec(page)?.[1] ?? "";
    const headers = [
      "origin: https://id.example.test",
      "content-type: application/json",
      `x-csrf-token: ${token}`,
    ];
    // Starting a sign-in writes to the database, which is what a flood could hold up.
    const started = await compose(
      ...([stack, "exec", "-T", "neighbor", "curl", "-sS", ...trust, "-b", "/tmp/flood"] as const),
      ...[...headers.flatMap((h) => ["-H", h]), "-d", '{"purpose":"login"}', "-o", "/dev/null"],
      ...[
        "-w",
        "%{http_code} %{time_total}\n",
        "https://id.example.test/passkeys/authentication/options?n=[1-20]",
      ],
    );
    expect(flooding, "the flood ended before the measurement").toBe(true);
    const answers = started.stdout
      .trim()
      .split("\n")
      .map((line) => line.split(" "));
    expect(answers.map(([status]) => status)).toEqual(Array(20).fill("200"));
    slowest = Math.max(...answers.map(([, seconds]) => Number(seconds)));
  } finally {
    // The next test must not start in the middle of it, whatever happened here.
    await flood;
  }
  const statuses = new Set((await flood).stdout.trim().split("\n"));
  console.log(
    `slowest sign-in start under load: ${Math.round(slowest * 1000)} ms, flood answers: ${[...statuses]}`,
  );
  expect([...statuses].every((status) => status === "200" || status === "429")).toBe(true);
  expect(slowest).toBeLessThan(1);
}, 60_000);

test("P04 no policy service means no access, and sign-in still works", async () => {
  expect(await ask("read")).toMatchObject({ status: 200, decision: "allow" });
  expect((await compose(stack, "pause", "cerbos")).code).toBe(0);
  expect(await ask("read")).toMatchObject({ status: 503, decision: "unavailable" });
  expect((await compose(stack, "unpause", "cerbos")).code).toBe(0);
  expect(await ask("read")).toMatchObject({ status: 200, decision: "allow" });
  expect((await compose(stack, "stop", "pdp-proxy", "cerbos")).code).toBe(0);
  expect(await ask("read")).toMatchObject({ status: 503, decision: "unavailable" });
  const login = await curl(
    "neighbor",
    "https://id.example.test/login",
    "--cacert",
    "/tls/public-ca.pem",
  );
  expect(login.status).toBe(200);
  const query = "SELECT count(*) FROM iam.audit_events WHERE reason_code = 'policy_unavailable'";
  expect((await psql("postgres", "postgres", "iam", query)).stdout.trim()).toBe("2");
});

const restart = (change?: (config: IamConfig) => unknown) => restartIam(stack, change);
/** The lines of the login service's log that have this. */
const logs = async (key: string) => {
  const { stdout } = await compose(stack, "logs", "--no-color", "--no-log-prefix", "iam");
  const lines = stdout.split("\n").filter((line) => line.includes(`"${key}":`));
  return lines.map((line) => JSON.parse(line));
};
const logged = async (key: string) => (await logs(key)).at(-1);
const askPolicies = () =>
  compose(stack, "exec", "-T", "iam", "bun", "/repo/apps/iam/src/policy-tool.ts", "ask");

test("PV8 the login service starts without the policy service, and asks it once it is there", async () => {
  // Stopped by the test above.
  expect((await compose(stack, "start", "cerbos", "pdp-proxy")).code).toBe(0);
  await restart();
  const answers = { portal: "allow", granted: "allow", refused: "deny" };
  for (let i = 0; !(await logged("policyAnswers")); i++) {
    if (i > 50) throw new Error("it never asked");
    await Bun.sleep(200);
  }
  expect(await logged("policyAnswers")).toEqual({ policyAnswers: answers });

  expect((await compose(stack, "stop", "pdp-proxy", "cerbos")).code).toBe(0);
  const before = (await logs("policyAnswers")).length;
  const away = await restart();
  console.log(`restart without the policy service: ${Math.round(away)} ms`);
  expect(await ask("read")).toMatchObject({ status: 503, decision: "unavailable" });
  expect(await logs("policyAnswers")).toHaveLength(before);
  expect((await compose(stack, "start", "cerbos", "pdp-proxy")).code).toBe(0);
  while ((await logs("policyAnswers")).length === before) await Bun.sleep(200);
  expect((await logs("policyAnswers")).at(-1)).toEqual({ policyAnswers: answers });
  expect(await askPolicies()).toMatchObject({
    code: 0,
    stdout: expect.stringMatching(/refused: yes\nPolicies r1_[0-9a-f]{64} answer as expected\n$/),
  });
}, 90_000);

test("PV7 with wrong policies the service starts, people can sign in, and nothing is allowed", async () => {
  const right: IamConfig = await Bun.file(join(stack.generated, "iam.json")).json();
  // Another test took this grant away. The guards would refuse to give it back.
  const again = `BEGIN; SET LOCAL session_replication_role = replica;
    UPDATE iam.grants SET revoked_at = NULL WHERE id = '${DEPLOY_GRANT}'; COMMIT`;
  expect((await psql("postgres", "postgres", "iam", again)).code).toBe(0);
  expect(await ask("read")).toMatchObject({ status: 200, decision: "allow" });
  expect(await ask("deploy")).toMatchObject({ status: 200, decision: "step_up" });
  const last = async (columns: string) => {
    const query = `SELECT ${columns} FROM iam.audit_events WHERE event_type = 'access.decided' ORDER BY sequence DESC LIMIT 1`;
    return (await psql("postgres", "postgres", "iam", query)).stdout.trim();
  };
  const operations = async () =>
    (await psql("postgres", "postgres", "iam", "SELECT count(*) FROM iam.operations")).stdout;
  const offered = await operations();
  const digest = "0".repeat(64);
  const wrong: [change: (config: IamConfig) => unknown, says: string][] = [
    [(config) => Object.assign(config, { policyVersion: "r1" }), "not the expected r1"],
    [(config) => Object.assign(config, { policyVersion: `r1_${digest}` }), "not the expected"],
    [(config) => Object.assign(config.policyService, { policies: "/run/sso/none" }), "ENOENT"],
    [(config) => Object.assign(config.policyService, { policies: "/run/sso" }), "Unexpected"],
  ];
  for (const [change, says] of wrong) {
    await restart((config) => {
      Object.assign(config, structuredClone(right));
      change(config);
    });
    expect(await logged("started")).toMatchObject({
      policies: "none",
      problem: expect.stringContaining(says),
    });
    for (const action of ["read", "deploy"]) {
      const answer = await ask(action);
      expect(answer, says).toMatchObject({ status: 503, decision: "unavailable" });
      expect(answer.operation).toBeUndefined();
      expect(
        await last(
          "outcome || ' ' || (details->>'expectedPolicy') || ' ' || (details->>'expectedPolicyDigest')",
        ),
      ).toBe("denied none none");
    }
  }
  expect(await operations()).toBe(offered);
  expect(await askPolicies()).toMatchObject({
    code: 1,
    stderr: expect.stringContaining("The login service has no policies"),
  });
  await restart((config) => Object.assign(config, right));
  expect(await ask("read")).toMatchObject({ status: 200, decision: "allow" });
}, 120_000);
