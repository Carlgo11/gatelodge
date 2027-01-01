import { expect, test } from "bun:test";
import { existsSync, statSync } from "node:fs";
import { join } from "node:path";
import type { ApplicationAnswer } from "../../iam/src/operator-answers.ts";
import { readIssuer } from "../src/app.ts";
import { judgeAnswers } from "../src/policy-ask.ts";
import { ctl, scratch, standIn } from "./helpers.ts";

const WIKI: ApplicationAnswer = {
  clientId: "wiki",
  settings: "enabled",
  database: "enabled",
  changes: [],
  openSessions: 3,
  grants: 2,
};
const ENDED: ApplicationAnswer = { ...WIKI, settings: "removed" };
const CTRL_C = "\x03";
const TYPE: [RegExp, string] = [/Type wiki/, "wiki\n"];

test("U2-10 the owner commands start nothing without a terminal", async () => {
  const cluster = await standIn();
  const tried = ["init", "rotate", "add", "recover"].map(async (name) => {
    const [plain, yes, json] = await Promise.all([
      cluster.ctl("owner", name),
      cluster.ctl("owner", name, "--yes"),
      cluster.ctl("owner", name, "--json"),
    ]);
    expect([plain.code, plain.out, yes.code, json.code], name).toEqual([2, "", 2, 2]);
    expect(plain.err).toContain("Nothing was started");
  });
  await Promise.all(tried);
  expect(await cluster.calls()).toEqual([]);
});

test("W2-3 how many passkeys an owner needs is read without the operator's name or a terminal", async () => {
  const job = { metadata: { name: "sso-operator", uid: "9" } };
  const cluster = await standIn({ job });
  const { code, out } = await cluster.ctl("owner", "passkeys");
  expect([code, out]).toEqual([
    0,
    "An owner needs 1 passkey\n0 of 2 active owners have fewer than that\n",
  ]);
  expect(await cluster.commands()).toContain("owner-passkeys --json");
  expect((await cluster.state()).job).toEqual(job);
});

test("W2-3 that number is changed only by a person who saw what it means", async () => {
  const cluster = await standIn();
  for (const args of [["2"], ["2", "--yes"], ["2", "--json"], ["--json"], ["1", "2"]])
    expect((await cluster.ctl("owner", "passkeys", ...args)).code, args.join(" ")).toBe(2);
  for (const wrong of ["0", "6", "-1", "1.5", "two", "", "02"]) {
    const { code, err } = await cluster.ctl("owner", "passkeys", "--", wrong);
    expect([code, /from 1 to 5/.test(err)], wrong).toEqual([2, true]);
  }
  expect(await cluster.calls()).toEqual([]);

  for (const [answer, code] of [
    ["\n", 1],
    ["\x04", 1],
    [CTRL_C, 130],
  ] as const) {
    const ran = await cluster.type(["owner", "passkeys", "2"], [[/y\/N/, answer]]);
    expect(ran.code, ran.screen).toBe(code);
    expect(ran.screen).toMatch(
      /needs 1 passkey now, and 2 after this[\s\S]*1 of 2 active owners has fewer than that[\s\S]*can still sign in[\s\S]*Nothing was changed/,
    );
  }
  expect((await cluster.state()).owners.needed).toBe(1);
  const yes = await cluster.type(["owner", "passkeys", "2"], [[/y\/N/, "y\n"]]);
  expect([yes.code, /Done. An owner needs 2 passkeys/.test(yes.screen)], yes.screen).toEqual([
    0,
    true,
  ]);
  const again = await cluster.type(["owner", "passkeys", "2"]);
  expect([again.code, /Nothing to do/.test(again.screen)], again.screen).toEqual([0, true]);
  expect((await cluster.state()).job).toBeNull();
}, 20_000);

test("W2-3 a change of that number that nobody saw is refused, and a lost one is unknown", async () => {
  const cluster = await standIn();
  const late = cluster.type(
    ["owner", "passkeys", "2"],
    [
      [/y\/N/, ""],
      [
        async () => {
          await cluster.change({ owners: { needed: 1, active: 2, fewer: [0, 2, 2, 2, 2] } });
          return true;
        },
        "y\n",
      ],
    ],
  );
  const { code, screen } = await late;
  expect([code, /not as it was shown/.test(screen)], screen).toEqual([1, true]);
  await cluster.change({ broken: { "owner-passkeys": "after" } });
  const lost = await cluster.ctl("owner", "passkeys");
  expect(lost.code).toBe(3);
}, 20_000);

test("U2-1 without a terminal and --yes a change calls nothing at all", async () => {
  const cluster = await standIn({ applications: [WIKI] });
  for (const args of [
    ["app", "apply"],
    ["app", "enable", "wiki"],
    ["app", "disable", "wiki"],
    ["app", "remove", "wiki"],
    ["retry-revocations"],
  ]) {
    const { code, err } = await cluster.ctl(...args);
    expect([code, /Nothing was started/.test(err)], args.join(" ")).toEqual([2, true]);
  }
  // Only a person may end an application.
  expect((await cluster.ctl("app", "remove", "wiki", "--yes")).code).toBe(2);
  expect((await cluster.ctl("app", "disable", "admin", "--yes")).code).toBe(1);
  expect((await cluster.ctl("app", "disable", "--yes", "--", "--all")).code).toBe(2);
  expect(await cluster.calls()).toEqual([]);
});

test("U2-1 a change shows its plan, asks, and changes nothing without a yes", async () => {
  const cluster = await standIn({ applications: [WIKI] });
  for (const [answer, code] of [
    ["\n", 1],
    ["no\n", 1],
    ["\x04", 1],
    [CTRL_C, 130],
  ] as const) {
    const ran = await cluster.type(["app", "disable", "wiki"], [[/y\/N/, answer]]);
    expect(ran.code, ran.screen).toBe(code);
    expect(ran.screen).toMatch(/3 open sessions, 2 grants[\s\S]*Nothing was changed/);
    expect((await cluster.state()).job).toBeNull();
  }
  expect(await cluster.commands()).not.toContain("disable-application wiki --json");
  const yes = await cluster.type(["app", "disable", "wiki"], [[/y\/N/, "y\n"]]);
  expect(yes.code, yes.screen).toBe(0);
  expect((await cluster.state()).applications[0]?.database).toBe("disabled");
}, 20_000);

test("U2-1 enabling says what comes back, and only that may come back", async () => {
  const cluster = await standIn({ applications: [{ ...WIKI, database: "disabled" }] });
  const ran = await cluster.ctl("app", "enable", "wiki", "--yes", "--json");
  expect(ran.code, ran.err).toBe(0);
  expect(ran.err).toContain("come back 3 open sessions and 2 grants");
  expect(JSON.parse(ran.out)).toMatchObject({ exit: 0, result: "done" });
  expect(await cluster.commands()).toContain("enable-application wiki --expect=3,2 --json");
  for (const closed of [{ database: "removed" }, { database: "disabled", settings: "disabled" }]) {
    await cluster.change({ applications: [{ ...WIKI, ...closed } as ApplicationAnswer] });
    expect((await cluster.ctl("app", "enable", "wiki", "--yes")).code).toBe(1);
  }
});

test("U2-1 after a broken connection the outcome of a change is unknown", async () => {
  for (const when of ["before", "after"] as const) {
    const cluster = await standIn({
      applications: [WIKI],
      broken: { "disable-application": when },
    });
    const { code, err } = await cluster.ctl("app", "disable", "wiki", "--yes");
    expect(code, err).toBe(4);
    expect(err).toMatch(/Outcome unknown[\s\S]*ssoctl app plan/);
    expect(err).not.toContain("failed");
    expect((await cluster.state()).job).toBeNull();
  }
  // Nothing can have happened if the cluster did not let it in, or if it only was to read.
  const cluster = await standIn({ applications: [WIKI], forbidden: ["disable-application"] });
  expect((await cluster.ctl("app", "disable", "wiki", "--yes")).code).toBe(1);
  await cluster.change({ broken: { "plan-applications": "before" } });
  expect((await cluster.ctl("app", "plan")).code).toBe(3);
});

test("U2-1 Ctrl-C during a change is an unknown outcome, and the job is removed", async () => {
  const cluster = await standIn({ applications: [WIKI], silent: ["disable-application"] });
  const sent = async () => (await cluster.commands()).includes("disable-application wiki --json");
  const { code, screen } = await cluster.type(
    ["app", "disable", "wiki"],
    [
      [/y\/N/, "y\n"],
      [sent, CTRL_C],
    ],
  );
  expect(code, screen).toBe(4);
  expect((await cluster.state()).job).toBeNull();
});

test("U2-1 every job has a deadline, and only changes take the operator's name", async () => {
  const cluster = await standIn({ applications: [WIKI], failed: 1 });
  await cluster.ctl("app", "plan");
  await cluster.ctl("retry-revocations", "--yes");
  const jobs = (await Bun.file(join(cluster.folder, "jobs")).text()).trim().split("\n");
  const shown = jobs.map((line) => {
    const { metadata, spec } = JSON.parse(line);
    return [metadata.name.replace(/-[0-9a-f]{8}$/, ""), spec.activeDeadlineSeconds];
  });
  expect(shown).toEqual([
    ["sso-status", 300],
    ["sso-operator", 900],
  ]);
});

test("U2-2 a second change is refused and ends nothing, and reading goes on", async () => {
  const job = {
    metadata: { name: "sso-operator", uid: "9", annotations: { "gatelodge/holder": "kim" } },
  };
  const cluster = await standIn({ applications: [WIKI], job });
  const second = await cluster.ctl("app", "disable", "wiki", "--yes");
  expect([second.code, second.err.includes("in use by kim")]).toEqual([1, true]);
  expect((await cluster.ctl("app", "plan")).code).toBe(0);
  expect((await cluster.state()).job).toEqual(job);
  expect((await cluster.state()).applications).toEqual([WIKI]);
});

test("U2-3 with another version nothing changes, and reading warns", async () => {
  for (const part of ["chart", "image"] as const) {
    const cluster = await standIn({ applications: [WIKI], failed: 1, [part]: "0.0.1" });
    for (const args of [
      ["app", "disable", "wiki", "--yes"],
      ["app", "apply", "--yes"],
      ["retry-revocations", "--yes"],
    ]) {
      const { code, err } = await cluster.ctl(...args);
      expect([code, err.includes(`installed ${part} is 0.0.1`)], err).toEqual([1, true]);
    }
    const plan = await cluster.ctl("app", "plan");
    expect([plan.code, plan.err.includes(`Warning: The installed ${part} is 0.0.1`)]).toEqual([
      0,
      true,
    ]);
    expect((await cluster.commands()).filter((one) => /disable|apply|retry/.test(one))).toEqual([]);
  }
}, 20_000);

test("U2-1 applying registers what it can and names the rest", async () => {
  const stuck = { ...WIKI, clientId: "blog", changes: [{ what: "drop an action", refused: true }] };
  const cluster = await standIn({
    applications: [{ ...WIKI, changes: [{ what: "rename it", refused: false }] }, stuck],
  });
  expect((await cluster.ctl("app", "plan")).code).toBe(1);
  const { code, out } = await cluster.ctl("app", "apply", "--yes");
  expect([code, /This is left[\s\S]*can't: drop an action/.test(out)]).toEqual([1, true]);
  await cluster.change({ applications: [WIKI] });
  const again = await cluster.ctl("app", "apply", "--yes", "--json");
  expect(JSON.parse(again.out)).toMatchObject({ exit: 0, result: "nothing" });
});

test("U2-9 a removal needs the client ID, and is done when both have forgotten it", async () => {
  const cluster = await standIn({ applications: [ENDED], clients: ["wiki", "admin"] });
  const other = await cluster.type(["app", "remove", "wiki"], [[/Type wiki/, "y\n"]]);
  expect(other.code, other.screen).toBe(1);
  expect((await cluster.state()).applications).toEqual([ENDED]);

  const ran = await cluster.type(["app", "remove", "wiki"], [TYPE]);
  expect(ran.code, ran.screen).toBe(0);
  expect(ran.screen).toMatch(/ends 2 grants and 3 open sessions[\s\S]*Type wiki[\s\S]*Done/);
  expect(ran.screen).toContain(
    `kubectl --context=test -n gatelodge patch secret gatelodge-clients -p '{"data":{"wiki":null}}'`,
  );
  const after = await cluster.state();
  expect([after.applications[0]?.database, after.clients]).toEqual(["removed", ["admin"]]);
  // The database first, because that closes it.
  const commands = (await cluster.commands()).join("\n");
  expect(commands).toMatch(/remove-application wiki --confirm=wiki --json\n[\s\S]*hydra delete/);

  const again = await cluster.type(["app", "remove", "wiki"]);
  expect([again.code, again.screen.includes("Nothing to do")]).toEqual([0, true]);
});

test("U2-9 a removal can be repeated after an interruption at any point", async () => {
  for (const [command, when] of [
    ["remove-application", "before"],
    ["remove-application", "after"],
    ["hydra delete", "before"],
  ] as const) {
    const cluster = await standIn({
      applications: [ENDED],
      clients: ["wiki"],
      broken: { [command]: when },
    });
    const cut = await cluster.type(["app", "remove", "wiki"], [TYPE]);
    expect(cut.code, `${command} ${when}: ${cut.screen}`).toBe(4);
    expect(cut.screen).toContain('"ssoctl app remove wiki --context=test -n gatelodge" again');
    expect(cut.screen).not.toContain("Done.");
    expect(cut.screen).not.toContain("Nothing was changed");
    await cluster.change({ broken: {} });
    const again = await cluster.type(["app", "remove", "wiki"], [TYPE]);
    expect(again.code, again.screen).toBe(0);
    const { applications, clients } = await cluster.state();
    expect([applications[0]?.database, clients]).toEqual(["removed", []]);
  }
}, 20_000);

test("U2-9 nothing is removed before its file says so, or while the issuer can't be seen", async () => {
  const cluster = await standIn({ applications: [WIKI], clients: ["wiki"] });
  const early = await cluster.type(["app", "remove", "wiki"]);
  expect([early.code, early.screen.includes("state: removed")]).toEqual([1, true]);
  await cluster.change({ applications: [ENDED], broken: { "hydra get": "before" } });
  const blind = await cluster.type(["app", "remove", "wiki"]);
  expect([blind.code, blind.screen.includes("Nothing was changed")]).toEqual([3, true]);
  expect(await cluster.commands()).not.toContain("remove-application wiki --confirm=wiki --json");
});

test("U2-9 only Hydra's own words mean that a client is gone", () => {
  const own = "command terminated with exit code 1";
  const missing = '{\n  "error": "Unable to locate the resource"\n}\n';
  const read = (code: number, stdout: string, stderr: string) =>
    readIssuer({ code, stdout, stderr }, "wiki");
  expect(read(0, '{"client_id":"wiki"}', "")).toBe("there");
  expect(read(1, "", missing + own)).toBe("gone");
  for (const ran of [
    read(0, "", ""),
    read(0, '{"client_id":"other"}', ""),
    read(1, "", own),
    read(1, "", missing),
    read(1, "", `Error: dial tcp 127.0.0.1:4445: connect: connection refused\n${own}`),
  ])
    expect(ran).toHaveProperty("unknown");
});

test("U2-1 a new client secret goes into a new private file and nowhere else", async () => {
  const folder = await scratch();
  const file = join(folder, "wiki-client-secret.yaml");
  const { code, out, err } = await ctl(["app", "secret", "wiki"], {}, folder);
  expect(code, err).toBe(0);
  const { stringData } = Bun.YAML.parse(await Bun.file(file).text()) as {
    stringData: Record<string, string>;
  };
  expect(Object.keys(stringData)).toEqual(["wiki"]);
  expect(stringData.wiki).toMatch(/^[0-9a-f]{64}$/);
  expect(statSync(file).mode & 0o777).toBe(0o600);
  expect(out + err).not.toContain(stringData.wiki ?? "");
  const before = await Bun.file(file).text();
  expect((await ctl(["app", "secret", "wiki"], {}, folder)).code).toBe(1);
  expect(await Bun.file(file).text()).toBe(before);
  const tree = join(folder, "tree");
  await Bun.write(join(tree, ".git/HEAD"), "");
  expect((await ctl(["app", "secret", "blog"], {}, tree)).code).toBe(1);
  expect(existsSync(join(tree, "blog-client-secret.yaml"))).toBeFalse();
  expect((await ctl(["app", "secret", "../x"], {}, folder)).code).toBe(2);
  // Nobody has looked whether it is registered.
  const fresh = await ctl(["app", "secret", "fresh"], {}, folder);
  expect(fresh.out).not.toContain("The old secret");
  expect(fresh.out).toMatch(/If fresh is registered already, what it has now works until step 2/);
  expect(fresh.out).toMatch(/2\. Upgrade .*its own file among them if fresh is new/);
});

test("U2-1 sign-outs that were given up are queued again, with their number", async () => {
  const cluster = await standIn({ failed: 4 });
  const ran = await cluster.ctl("retry-revocations", "--yes", "--json");
  expect(JSON.parse(ran.out)).toMatchObject({ exit: 0, result: "done", queued: 4 });
  const again = await cluster.ctl("retry-revocations", "--yes", "--json");
  expect(JSON.parse(again.out)).toMatchObject({ exit: 0, result: "nothing" });
});

test("PV8 the answers of the policy service decide, and no answer is not knowing", () => {
  const said = (portal: string, granted: string, refused: string) =>
    `May an owner open the portal: ${portal}\nMay someone with a grant open an application: ${granted}\nIs someone without a grant refused: ${refused}\n`;
  const own = "Policies r1: words\ncommand terminated with exit code 1";
  const exit = (code: number, stdout: string, stderr: string) =>
    judgeAnswers({ code, stdout, stderr }).exit;
  expect(exit(0, `${said("yes", "yes", "yes")}Policies r1 answer as expected\n`, "")).toBe(0);
  expect(exit(1, said("no", "yes", "yes"), own)).toBe(1);
  expect(exit(1, said("yes", "yes", "no"), own)).toBe(1);
  expect(exit(1, said("no answer", "no answer", "no answer"), own)).toBe(3);
  expect(exit(1, "", own)).toBe(1);
  expect(exit(1, "", "error: unexpected EOF")).toBe(3);
  expect(exit(0, "", "")).toBe(3);
  // As with the recovery policies. Helm's job, the login service and this say the same about it.
  const strict = judgeAnswers({
    ...{ code: 0, stdout: said("yes", "no", "yes") },
    stderr: "Warning: Someone with a grant can't open an application right now\n",
  });
  expect(strict.exit).toBe(0);
  expect(strict.lines.at(-1)).toBe(
    "The policies do what must hold, but refuse someone with a grant. That can be right",
  );
  // Whatever the code says.
  expect(exit(0, said("yes", "yes", "no"), "")).toBe(1);
  expect(exit(1, said("yes", "no", "yes"), own)).toBe(1);
});
