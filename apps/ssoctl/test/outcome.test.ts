// What may be said about how something ended, whatever kubectl and the cluster answer.
import { expect, test } from "bun:test";
import { chmod, mkdir, rm } from "node:fs/promises";
import { join } from "node:path";
import type { ApplicationAnswer } from "../../iam/src/operator-answers.ts";
import { commands } from "../src/cluster.ts";
import { judge } from "../src/operator-job.ts";
import { judgeAnswers } from "../src/policy-ask.ts";
import { judgeApplications } from "../src/status.ts";
import { ctl, scratch, standIn } from "./helpers.ts";

const WIKI: ApplicationAnswer = {
  clientId: "wiki",
  settings: "enabled",
  database: "enabled",
  changes: [],
  openSessions: 3,
  grants: 2,
};
const RENAMED = { ...WIKI, changes: [{ what: "its name changes", refused: false }] };
const DISABLE = ["app", "disable", "wiki", "--yes"];
const EOF = "Unable to connect to the server: EOF\n";
const FORBIDDEN =
  'Error from server (Forbidden): pods "x" is forbidden: User "a" cannot create it\n';

/** Sends a signal once the condition holds, and says how long the end took. */
async function interrupted(
  cluster: Awaited<ReturnType<typeof standIn>>,
  args: string[],
  when: () => Promise<boolean>,
) {
  const child = Bun.spawn([process.execPath, join(import.meta.dir, "../src/main.ts"), ...args], {
    cwd: cluster.folder,
    env: { PATH: join(cluster.folder, "bin") },
    ...{ stdin: "ignore", stdout: "pipe", stderr: "pipe" },
  });
  const text = Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text()]);
  while (!(await when())) await Bun.sleep(20);
  const began = performance.now();
  child.kill("SIGINT");
  const code = await Promise.race([child.exited, Bun.sleep(8000).then(() => "still running")]);
  child.kill("SIGKILL");
  const [out, err] = await text;
  return { code, out, err, took: performance.now() - began };
}

test("U2-10 only a refusal and a Ctrl-C at a question mean that no code was made", () => {
  const ended = (code: number, stderr = `command terminated with exit code ${code}`) =>
    judge(code, stderr, ["next"]).exit;
  expect([ended(0, ""), ended(10), ended(2), ended(130)]).toEqual([0, 1, 1, 130]);
  // A crash, a Ctrl-C and a lost connection to the database can all come after the commit.
  for (const code of [1, 3, 129, 137, 143]) expect(ended(code), `${code}`).toBe(4);
  expect(ended(1, FORBIDDEN)).toBe(1);
  expect(ended(1, `${FORBIDDEN}error: unexpected EOF`)).toBe(4);
});

test("U2-7 a name that Kubernetes does not know never becomes an option", async () => {
  const evil = "--server=https://192.0.2.1";
  const labels = { "app.kubernetes.io/component": "edge" };
  const container = { name: "edge", volumeMounts: [{ name: "v" }] };
  const cluster = await standIn({
    objects: {
      "configmap gatelodge-config": {
        metadata: {},
        data: { "iam.json": "{}", "applications.json": "[]" },
      },
      deployments: {
        items: [
          {
            metadata: { name: "x", labels },
            spec: {
              template: {
                spec: {
                  containers: [container],
                  volumes: [{ name: "v", secret: { secretName: evil } }],
                },
              },
            },
          },
        ],
      },
      pods: {
        items: [
          {
            metadata: { name: evil, uid: "1", labels },
            status: { containerStatuses: [{ name: "edge", ready: false, state: { running: {} } }] },
          },
        ],
      },
    },
  });
  for (const command of ["status", "diagnose"]) {
    const { code, out } = await cluster.ctl(command);
    expect(code, out).toBe(1);
    expect(out).toContain("not a name");
  }
  const calls = await cluster.calls();
  expect(calls.length).toBeGreaterThan(5);
  expect(calls.filter((call) => call.includes(evil))).toEqual([]);
});

test("U2-1 applying what was not shown is refused", async () => {
  const cluster = await standIn({ applications: [RENAMED] });
  const more = { what: "sessions last a month", refused: false };
  const asked = async () => {
    if (!(await cluster.commands()).includes("plan-applications --json")) return false;
    await Bun.sleep(500);
    await cluster.change({ applications: [{ ...WIKI, changes: [...RENAMED.changes, more] }] });
    return true;
  };
  const ran = await cluster.type(
    ["app", "apply"],
    [
      [/y\/N/, ""],
      [asked, "y\n"],
    ],
  );
  expect(ran.code, ran.screen).toBe(1);
  expect((await cluster.state()).applications[0]?.changes).toHaveLength(2);
});

test("U2-1 a silent cluster can be left at once, and a change that is done stays done", async () => {
  const cluster = await standIn({
    applications: [WIKI],
    odd: [{ when: "get cronjob", silent: true }],
  });
  const called = (what: string) => async () =>
    (await cluster.calls()).some((call) => call.includes(what));
  const early = await interrupted(cluster, DISABLE, called("get cronjob"));
  expect([early.code, early.err.includes("Nothing was changed")], early.err).toEqual([130, true]);

  for (const [when, ...args] of [
    ["current-context", ...DISABLE],
    ["get pods", ...DISABLE],
    ["get pods", "app", "plan"],
    ["get pods", "status", "--database"],
  ] as const) {
    await cluster.change({ odd: [{ when, silent: true }], job: null });
    await rm(join(cluster.folder, "calls"), { force: true });
    const { code, err } = await interrupted(cluster, [...args], called(when));
    expect(code, `${when} ${args.join(" ")}: ${err}`).toBe(130);
    expect(err).toContain("Nothing was changed");
  }

  await cluster.change({ odd: [{ when: "delete --raw", silent: true }] });
  // A clean-up from before is not the one to wait for.
  await rm(join(cluster.folder, "calls"), { force: true });
  const late = await interrupted(cluster, DISABLE, called("delete --raw"));
  expect(late.code, late.err).toBe(0);
  expect(late.out).toContain("Done. wiki is closed");
  expect(late.err).toContain("ends by itself");

  await cluster.change({ odd: [{ when: "get pods", silent: true }], job: null });
  await rm(join(cluster.folder, "calls"), { force: true });
  const look = await interrupted(cluster, ["status"], called("get pods"));
  expect([look.code, look.out]).toEqual([130, ""]);
}, 30_000);

test("U2-1 a job whose creation got no answer is looked for, and named if that fails too", async () => {
  const lost = { when: "create -f", works: true, stderr: EOF, code: 1 };
  const cluster = await standIn({ applications: [WIKI], odd: [lost] });
  const found = await cluster.ctl(...DISABLE);
  expect([found.code, (await cluster.state()).job]).toEqual([1, null]);
  await cluster.change({ odd: [lost, { when: "get job ", stderr: EOF, code: 1 }] });
  const { code, err } = await cluster.ctl(...DISABLE);
  expect(code, err).toBe(4);
  expect(err).toMatch(/may exist[\s\S]*kubectl --context=test -n gatelodge get job sso-operator/);
});

test("U2-1 the cluster's own reason for not creating the job is shown", async () => {
  const stderr =
    'Error from server: error when creating "STDIN": admission webhook "rules.test" denied it\n';
  const cluster = await standIn({
    applications: [WIKI],
    odd: [{ when: "create -f", stderr, code: 1 }],
  });
  const { code, err } = await cluster.ctl(...DISABLE);
  expect(code, err).toBe(1);
  expect(err).toContain("rules.test");
  expect(err).not.toContain("no answer");
});

test("U2-1 broken JSON is not knowing, and silence is not done", async () => {
  const cluster = await standIn({ applications: [RENAMED], failed: 2 });
  for (const [when, stdout, ...args] of [
    ["get cronjob", '{"meta', "app", "plan"],
    ["get pods", '{"items":[', "app", "plan"],
  ] as const) {
    await cluster.change({ odd: [{ when, stdout }], job: null });
    const { code, out, err } = await cluster.ctl(...args);
    expect(out + err, `${when} ${stdout}`).not.toMatch(/JSON|undefined/);
    expect(code, `${when} ${stdout}: ${out}${err}`).toBe(3);
  }
  await cluster.change({ odd: [{ when: "retry-revocations" }] });
  expect((await cluster.ctl("retry-revocations", "--yes")).code).toBe(4);
  const bare = '{"version":1,"command":"apply-applications","result":"done"}\n';
  await cluster.change({ odd: [{ when: "apply-applications", stdout: bare }] });
  expect((await cluster.ctl("app", "apply", "--yes")).code).toBe(4);
  // What looks like a refusal of the cluster can also come from a connection that broke later.
  await cluster.change({
    odd: [
      { when: "disable-application", works: true, stderr: `${FORBIDDEN}error: EOF\n`, code: 1 },
    ],
  });
  expect((await cluster.ctl(...DISABLE)).code).toBe(4);
}, 20_000);

test("U2-9 a refusal after the first step does not say that nothing was changed", async () => {
  const busy = '{"version":1,"command":"plan-applications","result":"refused","message":"busy"}\n';
  const cluster = await standIn({
    applications: [{ ...WIKI, settings: "removed" }],
    clients: ["wiki"],
  });
  const typed = async () => {
    if (!(await cluster.commands()).some((one) => one.startsWith("hydra get"))) return false;
    await Bun.sleep(300);
    const own = "command terminated with exit code 1\n";
    // The plan was read before. From here on it is refused.
    await cluster.change({
      odd: [{ when: "plan-applications", stdout: busy, stderr: own, code: 1 }],
    });
    return true;
  };
  const { code, screen } = await cluster.type(["app", "remove", "wiki"], [[typed, "wiki\n"]]);
  expect(code, screen).toBe(4);
  expect(screen).toContain("wiki is closed in the database");
  expect(screen).not.toMatch(/nothing was changed/i);
});

test("U2-1 it never says that all is registered while something is not", async () => {
  const lost: ApplicationAnswer = { ...WIKI, clientId: "old", settings: null };
  const cluster = await standIn({ applications: [WIKI, lost] });
  const plan = await cluster.ctl("app", "plan");
  expect(plan.code, plan.out).toBe(1);
  const none = await cluster.ctl("app", "apply", "--yes");
  expect(none.code, none.out).toBe(1);
  await cluster.change({ applications: [RENAMED, lost] });
  const some = await cluster.ctl("app", "apply", "--yes");
  expect(some.code, some.out).toBe(1);
  for (const { out } of [none, some]) {
    expect(out).toContain("old");
    expect(out).not.toMatch(/(All|everything) is registered/);
  }
});

test("U2-1 what the operator calls a client ID is one before it is in a command", () => {
  const strange = '$(id)" x';
  const states = [
    { settings: "removed", database: "enabled" },
    { settings: "enabled", database: "disabled" },
  ] as const;
  for (const state of states) {
    const found = judgeApplications([{ ...WIKI, ...state, clientId: strange }]);
    expect(found.map(({ result }) => result)).toEqual(["wrong"]);
    expect(JSON.stringify(found)).not.toContain("$(id)");
  }
});

test("U2-1 an application that is only in the catalog is not called registered", async () => {
  const stray: ApplicationAnswer = {
    ...{ clientId: "stray", settings: null, database: null, openSessions: 0, grants: 0 },
    changes: [{ what: "is not in the configuration", refused: true }],
  };
  const [found] = judgeApplications([stray]);
  expect(found?.message).toContain("stray is in the catalog, but not in the configuration");
  const { code, out } = await (await standIn({ applications: [stray] })).ctl("app", "plan");
  expect(code).toBe(1);
  expect(out).not.toMatch(/is registered|Put it back/);
});

test("U2-1 the portal can be opened again, and nothing else is done to it", async () => {
  const portal: ApplicationAnswer = { ...WIKI, clientId: "admin", database: "disabled" };
  const cluster = await standIn({ applications: [portal] });
  expect((await cluster.ctl("app", "enable", "admin", "--yes")).code).toBe(0);
  expect((await cluster.ctl("app", "disable", "admin", "--yes")).code).toBe(1);
});

test("U2-1 a failure of the operator is shown short, and without addresses", async () => {
  const stderr = `PostgresError: Key (email)=(canary@example.test) exists \u001b[2J${"x".repeat(5000)}\ncommand terminated with exit code 1\n`;
  const cluster = await standIn({
    applications: [WIKI],
    odd: [{ when: "disable-application", stderr, code: 1 }],
  });
  const { err } = await cluster.ctl(...DISABLE);
  expect(err).toContain("PostgresError");
  expect(err).not.toContain("canary");
  expect(err).not.toContain("\u001b");
  expect(err.length).toBeLessThan(1500);
});

test("U2-1 printed commands name the cluster and can be pasted", async () => {
  const { kubectl, ssoctl } = commands({ namespace: "sso", release: "r2", context: "it's prod" });
  expect(kubectl("get", "job", "a b")).toBe(
    `kubectl '--context=it'\\''s prod' -n sso get job 'a b'`,
  );
  expect(ssoctl("app plan")).toBe(`ssoctl app plan '--context=it'\\''s prod' -n sso --release=r2`);
  const cluster = await standIn({
    applications: [WIKI],
    broken: { "disable-application": "after" },
  });
  const { err } = await cluster.ctl(...DISABLE, "-n", "sso", "--context", "prod");
  expect(err).toContain("ssoctl app plan --context=prod -n sso");
  const folder = join(await scratch(), "a b;$(id)");
  await mkdir(folder);
  await chmod(folder, 0o777);
  const made = await ctl(["app", "secret", "wiki", "-n", "sso", "--context", "prod"], {}, folder);
  expect(made.out).toContain(`--patch-file '${folder}/wiki-client-secret.yaml'`);
  expect(made.out).toContain("kubectl --context=prod -n sso patch");
  expect(made.out).toContain("others can write");
});

test("PV8 answers that are wrong are never as expected, whatever the exit code says", () => {
  const stdout = "May an owner open the portal: no\n";
  expect(judgeAnswers({ code: 0, stdout, stderr: "" }).exit).not.toBe(0);
});
