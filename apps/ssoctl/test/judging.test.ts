import { expect, test } from "bun:test";
import { join } from "node:path";
import type { Resource } from "../src/chart.ts";
import { cannotTell, exitOf, fine, wrong } from "../src/findings.ts";
import { answerOf, judge } from "../src/operator-job.ts";
import { judgeCertificate, judgeDatabase, neededSecrets, openClients } from "../src/preflight.ts";
import { looksSecret } from "../src/secret-values.ts";
import { EXIT } from "../src/terminal.ts";
import { scratch } from "./helpers.ts";

test("U1-6 only the command's own exit code says how it ended", () => {
  const ended = (code: number | null, stderr = "") => judge(code, stderr, ["next"]).exit;
  const own = (code: number) => `command terminated with exit code ${code}`;
  expect(ended(0)).toBe(EXIT.done);
  expect(ended(10, own(10))).toBe(EXIT.wrong);
  expect(ended(130, own(130))).toBe(EXIT.interrupted);
  expect(ended(1, 'Error from server (Forbidden): pods "x" is forbidden: User')).toBe(EXIT.wrong);
  // Ended from outside, a lost connection, and a kubectl that was killed.
  for (const [code, stderr] of [
    [1, own(1)],
    [137, own(137)],
    [1, "error: unexpected EOF"],
    [1, ""],
    [137, ""],
    [null, own(1)],
  ] as const)
    expect(ended(code, stderr), `${code} ${stderr}`).toBe(EXIT.unknown);
  expect(judge(1, "", ["next"]).lines).toContain("next");
});

test("U2-1 only a complete answer about the same command counts", () => {
  const answer = (more: object) =>
    JSON.stringify({ version: 1, command: "status", result: "done", ...more });
  const read = (stdout: string, cut = false) =>
    answerOf({ code: 0, stdout, stderr: "", ...(cut ? { cut } : {}) }, "status")?.result;
  expect(read(`Words\n${answer({})}\n`)).toBe("done");
  expect(read(answer({ result: "refused", message: "no" }))).toBe("refused");
  for (const other of [
    "",
    answer({}).slice(0, -1),
    `${answer({})}\nmore`,
    answer({ command: "other" }),
    answer({ version: 2 }),
    answer({ result: "fine" }),
  ])
    expect(read(other), other).toBeUndefined();
  expect(read(answer({}), true)).toBeUndefined();
});

test("U1-7 what is wrong weighs more than what is unknown, and advice weighs nothing", () => {
  expect(exitOf([fine("a", "")])).toBe(EXIT.done);
  expect(exitOf([fine("a", ""), cannotTell("b", "")])).toBe(EXIT.cannotTell);
  expect(exitOf([wrong("a", ""), cannotTell("b", "")])).toBe(EXIT.wrong);
  expect(exitOf([wrong("a", "", { blocks: false })])).toBe(EXIT.done);
});

test("U1-7 a certificate must cover every host and be valid, and may not end soon", async () => {
  const folder = await scratch();
  const make = Bun.spawnSync([
    ...["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
    ...["-nodes", "-days", "90", "-subj", "/CN=issuer.example.test", "-keyout", "/dev/null"],
    ...["-addext", "subjectAltName=DNS:id.example.test,DNS:*.apps.example.test"],
    ...["-out", join(folder, "tls.crt")],
  ]);
  expect(make.exitCode).toBe(0);
  const pem = await Bun.file(join(folder, "tls.crt")).text();
  const at = (hosts: string[], days: number) => {
    const { result, blocks } = judgeCertificate("tls", pem, hosts, Date.now() + days * 86_400_000);
    return `${result}${blocks ? "" : ", advice"}`;
  };
  const hosts = ["id.example.test", "admin.apps.example.test"];
  expect(at(hosts, 0)).toBe("fine");
  expect(at(hosts, 70)).toBe("wrong, advice");
  expect(at(hosts, 91)).toBe("wrong");
  expect(at(hosts, -1)).toBe("wrong");
  // The common name does not count for browsers.
  expect(at([...hosts, "issuer.example.test"], 0)).toBe("wrong");
  expect(judgeCertificate("tls", "", hosts, Date.now()).result).toBe("wrong");
});

test("U1-7 rights on tables count only once every migration is applied", () => {
  const none = { wrong: [], unproven: [] };
  const of = (pending: number) =>
    judgeDatabase("Database", [
      ["iam_migrate", { ...none, pending }],
      ["iam_runtime", { ...none, excess: "too many: DELETE on grants" }],
    ]).map(({ result }) => result);
  expect(of(0)).toEqual(["fine", "wrong"]);
  expect(of(1)).toEqual(["fine", "fine"]);
});

test("U1-7 the Secrets to look for are those the pods read, without the ones made for them", () => {
  const pod = (spec: object) => ({ template: { spec } });
  const resource = (kind: string, spec: object): Resource => ({
    apiVersion: "v1",
    kind,
    metadata: { name: "x" },
    spec: spec as Record<string, unknown>,
  });
  const needed = neededSecrets(
    [
      resource(
        "Deployment",
        pod({
          imagePullSecrets: [{ name: "registry" }],
          volumes: [
            { secret: { secretName: "keys", items: [{ key: "a" }] } },
            { secret: { secretName: "made" } },
            { secret: { secretName: "clients" } },
            {
              projected: {
                sources: [
                  { secret: { name: "keys", items: [{ key: "c" }] } },
                  { secret: { name: "made", items: [{ key: "tls.crt" }] } },
                  { configMap: { name: "settings" } },
                ],
              },
            },
          ],
          containers: [{ env: [{ valueFrom: { secretKeyRef: { name: "keys", key: "b" } } }] }],
        }),
      ),
      resource("CronJob", {
        jobTemplate: { spec: pod({ volumes: [{ secret: { secretName: "own" } }] }) },
      }),
      resource("Certificate", { secretName: "made" }),
    ],
    { secret: "clients", ids: ["admin", "wiki"] },
  );
  expect(Object.fromEntries([...needed].map(([name, keys]) => [name, [...keys]]))).toEqual({
    registry: [".dockerconfigjson"],
    keys: ["a", "c", "b"],
    clients: ["admin", "wiki"],
    own: ["tls.crt", "tls.key", "ca.crt"],
  });
});

test("U2-4 an application that is closed needs no client secret yet", () => {
  const catalog = [
    { clientId: "admin" },
    { clientId: "wiki", state: "enabled" },
    { clientId: "git", state: "disabled" },
    { clientId: "old", state: "removed" },
  ];
  expect(openClients(JSON.stringify(catalog))).toEqual(["admin", "wiki"]);
});

test("U1-8 values that look like a secret are found, and ordinary ones are not", () => {
  const secret: [string[], unknown][] = [
    [["database", "password"], "hunter2"],
    [["secrets", "database"], `-----BEGIN ${"PRIVATE KEY"}-----`],
    [["database", "host"], "postgres://sso:hunter2@db.example.com"],
    [["branding", "name"], "a1".repeat(20)],
    // A value where only its name belongs.
    [["secrets", "database"], "a1".repeat(32)],
    [["edge", "tlsSecret"], "a1".repeat(32)],
    [["timeZone"], "Zm9v/YmFyYmF6cXV4+Zm9v/YmFy1="],
    [
      ["edge", "service", "annotations", "x"],
      ["ok", { apiKey: "short" }],
    ],
  ];
  for (const [path, value] of secret) expect(looksSecret(path, value), path.join()).toBeTrue();
  const ordinary: [string[], unknown][] = [
    [["secrets", "database"], "gatelodge-database"],
    [["edge", "tlsSecret"], "public-tls"],
    [["image", "repository"], "registry-56e2d1d5/some-team/gatelodge"],
    [["image", "digest"], `sha256:${"a1".repeat(32)}`],
    [["policies", "version"], `office_1_${"a1".repeat(32)}`],
    [["applications", "wiki", "callbacks"], ["https://wiki.example.com/auth/callback"]],
    [["applications", "wiki", "resources"], [{ id: "5a5a5a5a-0000-4000-8000-000000000001" }]],
    [["passwords", "enabled"], false],
  ];
  for (const [path, value] of ordinary) expect(looksSecret(path, value), path.join()).toBeFalse();
});
