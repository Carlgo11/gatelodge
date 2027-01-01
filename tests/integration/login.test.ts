import { expect, test } from "bun:test";
import { as, curl, type Probe, psql, stack } from "./probe.ts";
import { compose } from "./stack.ts";

const LOGIN = "https://id.example.test";
const trust = ["--cacert", "/tls/public-ca.pem"];

test("one visitor cannot use up another's sign-in attempts", async () => {
  const visit = async (from: Probe) => {
    const { body } = await curl(from, `${LOGIN}/enroll`, ...trust, "-c", "/tmp/jar");
    const token = /name="csrf" content="([^"]+)"/.exec(body)?.[1] ?? "";
    const headers = [
      "origin: https://id.example.test",
      "content-type: application/json",
      `x-csrf-token: ${token}`,
    ];
    const post = [...trust, "-b", "/tmp/jar", ...headers.flatMap((h) => ["-H", h]), "-d", "{}"];
    return (range: string) => curl(from, `${LOGIN}/enrollment/redeem?n=[${range}]`, ...post);
  };
  const [intruder, neighbor] = [await visit("intruder"), await visit("neighbor")];
  // The last of these requests decides the reported status.
  expect((await intruder("1-60")).status).toBe(400);
  expect((await intruder("1-1")).status).toBe(429);
  expect((await neighbor("1-1")).status).toBe(400);
});

test("A04 database errors do not log row contents", async () => {
  const insert =
    "INSERT INTO iam.owners SELECT id, now() FROM iam.principals; INSERT INTO iam.installation (state, initialized_at) VALUES ('canary', now())";
  expect((await psql("iam_operator", "iam-operator", "iam", insert)).code).not.toBe(0);
  const { stdout } = await compose(stack, "logs", "--no-color", "postgres");
  expect(stdout).toContain("violates check constraint");
  expect(stdout).not.toContain("DETAIL");
});

test("only the edge reaches the login service and may name a visitor", async () => {
  const forged = ["-H", "host: id.example.test", "-H", "x-forwarded-for: 198.51.100.1"];
  const url = "https://iam.internal:8446/login";
  expect((await curl("insider", url, ...as("edge"), ...forged)).status).toBe(200);
  for (const identity of ["iam", "demo", "hydra-provisioner", "revocation-worker"])
    expect((await curl("insider", url, ...as(identity), ...forged)).status, identity).toBe(403);
  expect((await curl("insider", url, "--cacert", "/tls/ca.pem", ...forged)).status).toBe(400);
  expect((await curl("insider", "http://iam.internal:3000/login", ...forged)).connected).toBe(
    false,
  );
});
