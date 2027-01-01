/**
 * P2-4, P2-5 and P2-7: the pinned Cerbos gives the answer that each made-up case expects, for rules
 * that a program made up. One more rule never allows what was denied. SEED tries other rules.
 */
import { chmod, mkdtemp, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describeCatalog } from "../../apps/iam/src/policy-catalog.ts";
import { SOURCES } from "../../apps/iam/test/conditions.ts";
import { makeCases } from "../../apps/workbench/src/cases.ts";
import { checkDraft, compareDrafts } from "../../apps/workbench/src/check.ts";
import { changeDraft, type File, readPage } from "../../apps/workbench/src/draft.ts";
import { caseFile, GENERATED, OWN } from "../../apps/workbench/src/files.ts";
import {
  type Limits,
  pack,
  type Question,
  runTests,
  simulate,
} from "../../apps/workbench/src/simulate.ts";
import { catalog, makeUp } from "../../apps/workbench/test/made-up.ts";
import { image } from "./image.ts";

const user = `${process.getuid?.()}:${process.getgid?.()}`;
const folder = tmpdir();
const isolated = ["--network", "none", "--user", user, "-v", `${folder}:${folder}:ro`];
const limits: Limits = {
  command: ["docker", "run", "--rm", ...isolated, image],
  milliseconds: 60_000,
};

const example = await Bun.file(
  join(import.meta.dir, "../../examples/policies/application.yaml"),
).text();
const empty = `apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: a_1
  resource: application
  rules: []
`;
const first = Number(process.env.SEED ?? 1);
const problems: string[] = [];
const seen = { drafts: 0, cases: 0, allowed: 0, more: 0, left: 0 };

async function check(files: File[], what: string) {
  const { cases, left } = makeCases(readPage(files, catalog).blocks, catalog);
  seen.drafts++;
  seen.cases += cases.length;
  seen.left += left.length;
  const answers = await simulate(
    files,
    cases.map(({ question }) => question),
    catalog,
    limits,
  );
  for (const [at, { name, expected, question }] of cases.entries()) {
    if (answers[at]?.cerbos === "allow") seen.allowed++;
    if (answers[at]?.cerbos !== expected)
      problems.push(
        `${what}, ${name}: ${answers[at]?.cerbos} instead of ${expected} for ${JSON.stringify(question)}`,
      );
  }
  return { cases, answers };
}

const shown: File[] = [{ name: "application.yaml", text: example }];
const { cases } = await check(shown, "the example");
if (!cases.some(({ expected }) => expected === "allow")) problems.push("Nothing opens the example");
// The same as a file, with nothing but Cerbos.
const { files: packed, revision } = pack(shown, catalog);
const written = [...packed, caseFile(GENERATED, cases, revision)];
const [result] = await runTests(written, catalog, limits);
if (result?.answers.length !== cases.length || result.answers.some((one) => !one.isExpected))
  problems.push(`The written cases: ${JSON.stringify(result)}`);

for (let seed = first; seed < first + 12; seed++) {
  const { rules, pick } = makeUp(seed);
  const kind = pick(["application", "project"]);
  const action = kind === "application" ? "open" : "deploy";
  const base: File[] = [{ name: "application.yaml", text: empty }];
  const some = rules(kind);
  const draft = changeDraft(base, { type: "rules", kind, action, rules: some }, catalog);
  const before = await check(draft, `seed ${seed}`);
  const more = changeDraft(
    draft,
    { type: "rules", kind, action, rules: [...some, ...rules(kind)] },
    catalog,
  );
  const questions = before.cases.map(({ question }) => question);
  const after = await simulate(more, questions, catalog, limits);
  after.forEach(({ cerbos }, at) => {
    seen.more++;
    if (cerbos === "allow" && before.answers[at]?.cerbos === "deny")
      problems.push(`seed ${seed}: one more rule allows ${JSON.stringify(questions[at])}`);
  });
}

const refuses = async (what: string, files: File[], given: Limits, why: RegExp) => {
  const said = await simulate(
    files,
    cases.slice(0, 1).map(({ question }) => question),
    catalog,
    given,
  ).then(
    ([answer]) => JSON.stringify(answer),
    (error) => String(error.message),
  );
  if (!why.test(said)) problems.push(`${what}: ${said}`);
};
const unknown = example.replace('duration("5m")', 'duration("5m", 1)');
await refuses(
  "a policy Cerbos can't read",
  [{ name: "application.yaml", text: unknown }],
  limits,
  /Cerbos refuses|Unexpected/,
);
await refuses(
  "a Cerbos that hangs",
  shown,
  { command: ["sh", "-c", "exec sleep 30"], milliseconds: 300 },
  /took too long/,
);
await refuses(
  "no Cerbos",
  shown,
  { command: ["/nonexistent"], milliseconds: 300 },
  /can't be started/,
);
await refuses(
  "a Cerbos that says nothing",
  shown,
  { command: ["true"], milliseconds: 3000 },
  /gave no answer/,
);

const missing = example.replace(
  "V.signals.device.managed == true",
  `'V.signals.device.managed == true || !("device" in V.signals)'`,
);
const odd = [{ name: "application.yaml", text: missing }];
const said = (await checkDraft(odd, catalog, limits)).problems;
if (!said.some((one) => one.includes("allowed when device is missing")))
  problems.push(`A missing signal that allows was not found: ${JSON.stringify(said)}`);

/* Found in the review of P2. */
const S = "request.principal.attr.signals";
const policyOf = (expr: string, kind = "application", action = "open", more = "") =>
  `apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: a_1
  resource: ${kind}
${more}  rules:
    - actions: [${action}]
      effect: EFFECT_ALLOW
      roles: [authenticated]
      condition:
        match:
          all:
            of:
              - expr: '"${action}" in request.principal.attr.actionsHere'
${[expr]
  .flat()
  .map((one) => `              - expr: '${one}'\n`)
  .join("")}`;
const expectFound = async (
  what: string,
  files: File[],
  wanted: RegExp,
  part: "problems" | "warnings" = "problems",
) => {
  const all = (await checkDraft(files, catalog, limits))[part];
  if (!all.some((one) => wanted.test(one)))
    problems.push(`${what} was not found: ${JSON.stringify(all).slice(0, 600)}`);
};
const one = (text: string, name = "application.yaml"): File[] => [{ name, text }];
const behind = policyOf(
  "V.ok",
  "application",
  "open",
  `  variables:\n    local:\n      ok: '${S}.device.managed == true || !("device" in ${S})'\n`,
);
await expectFound(
  "A missing signal behind a variable",
  one(behind),
  /allowed when device is missing/,
);
const optional = policyOf(
  `"device" in ${S} && (${S}.device.managed == true || !("tags" in ${S}.device))`,
);
await expectFound("A missing optional fact", one(optional), /allowed when device\.tags is missing/);
await expectFound("An expression without words", one(optional), /no case can say/, "warnings");
// Only for a place that is not the first one, and in a rule that is only shown as it is.
const second = policyOf(
  `request.resource.attr.application != "wiki" || !("device" in ${S}) || ${S}.device.managed`,
);
await expectFound(
  "A missing signal in the second application",
  one(second),
  /wiki.*allowed when device is missing/,
);
const twice = policyOf(`${S}.device.managed || !("device" in ${S})`, "project", "read, deploy");
await expectFound(
  "A missing signal in a rule without words",
  [
    ...one(policyOf(`${S}.device.managed == true`)),
    ...one(twice.replace('"read, deploy" in', '"read" in'), "project.yaml"),
  ],
  /allowed when device is missing/,
);
const harmless = Array.from({ length: 140 }, (_, at) => `${S}.country.code != "K${at}"`);
const many = policyOf([
  ...harmless,
  `!("device" in ${S}) || ${S}.device.managed != false`,
] as never);
// Either all of it is run, or the page says what was not.
const { problems: wrong, warnings: cut } = await checkDraft(one(many), catalog, limits);
if (![...wrong, ...cut].some((each) => /allowed when device is missing|were left out/.test(each)))
  problems.push(`A flaw among many rules is neither found nor named: ${JSON.stringify(wrong)}`);

const asked = (expected: string, more = "") => `name: theirs
principals:
  someone: { id: a, roles: [authenticated], attr: { actionsHere: [open], boundProof: false, signals: { country: { code: KP } } } }
resources:
  page: { id: a, kind: application, policyVersion: a_1, attr: { application: demo, key: self } }
tests:
  - name: theirs
${more}    input: { principals: [someone], resources: [page], actions: [open] }
    expected: [{ principal: someone, resource: page, actions: { open: ${expected} } }]
`;
const north = one(policyOf(`${S}.country.code != "KP"`));
const south = one(policyOf(`${S}.country.code != "XK"`));
const theirs = { name: "theirs_test.yaml", text: asked("EFFECT_DENY") };
const skipped = { name: "theirs_test.yaml", text: asked("EFFECT_DENY", "    skip: true\n") };
await expectFound(
  "A skipped case",
  [...south, skipped],
  /theirs_test.*not run|nothing in it was run/,
);
await expectFound("A wrong case of theirs", [...south, theirs], /theirs_test.*allowed/);
const compared = await compareDrafts([...north, theirs], [...south, theirs], catalog, limits);
if (!compared.different.some(({ name }) => name.startsWith("theirs_test.yaml")))
  problems.push(`A case of theirs was not compared: ${JSON.stringify(compared.different)}`);
const unread = (expr: string) =>
  one(`# actions: see wiki\n${policyOf(expr, "project", "deploy")}`, "project.yaml");
const hidden = await compareDrafts(
  [...north, ...unread(`${S}.country.code == "SE"`)],
  [...north, ...unread("1 == 1")],
  catalog,
  limits,
);
if (!hidden.warnings.some((each) => each.includes("project.yaml")))
  problems.push("A file that was not compared is not named");

const [nobody] = await simulate(
  north,
  [
    {
      ...(cases[0]?.question as Question),
      resource: { kind: "project", application: "demo", key: "staging" },
      action: "deploy",
      actionsHere: ["deploy"],
    },
  ],
  catalog,
  limits,
);
if (nobody?.service !== "none")
  problems.push(`Without a policy for the kind: ${JSON.stringify(nobody)}`);
for (const said of [
  "{}",
  '{"suites":[]}',
  '{"suites":[{"file":"theirs_test.yaml","testCases":[{"name":"a","principals":[{"name":"q0","resources":[{"name":"r","actions":[{"name":"open","details":{"result":"RESULT_ERRORED"}}]}]}]}]}]}',
]) {
  const stands = { command: ["sh", "-c", `echo '${said}'`], milliseconds: 3000 };
  await refuses(`An answer of ${said.slice(0, 20)}`, shown, stands, /left out a question/);
  const [result] = await runTests([...south, theirs], catalog, stands);
  if (!result?.error && result?.answers.every(({ effect }) => effect))
    problems.push(`A stand-in for Cerbos was believed: ${said}`);
}

// The command line, as CI uses it. It finds the program by its name.
const place = await mkdtemp(join(folder, "workbench-cli-"));
try {
  const bin = join(place, "bin");
  const wrapper = `#!/bin/sh\nexec ${Bun.which("docker")} ${limits.command.slice(1).join(" ")} "$@"\n`;
  await Bun.write(join(bin, "cerbos"), wrapper);
  await chmod(join(bin, "cerbos"), 0o755);
  const at = (name: string) => join(place, name);
  const write = (name: string, text: string) => Bun.write(at(name), text);
  const main = join(import.meta.dir, "../../apps/workbench/src/main.ts");
  const expect = async (args: string[], code: number, what: RegExp) => {
    const env = { PATH: `${bin}:${process.env.PATH}` };
    const ran = Bun.spawn([process.execPath, main, ...args], {
      env,
      stdout: "pipe",
      stderr: "pipe",
    });
    const [out, error] = await Promise.all([
      new Response(ran.stdout).text(),
      new Response(ran.stderr).text(),
    ]);
    if ((await ran.exited) !== code || !what.test(out + error))
      problems.push(`${args[0]}: ${ran.exitCode}, ${(out + error).slice(0, 600)}`);
  };
  const applications = ["demo", "wiki"].map((clientId) => ({
    clientId,
    resources: [],
    actions: {},
  }));
  await write("catalog.json", describeCatalog(applications, SOURCES, "UTC"));
  await write("old/application.yaml", example);
  await write("new/application.yaml", example.replace('["SE", "NO"]', '["SE"]'));
  await write("odd/application.yaml", missing);
  const question = cases[0]?.question as Question;
  await write("question.json", JSON.stringify(question));
  const known = at("catalog.json");
  await expect(["check", at("old"), known], 0, /\d+ made cases and 0 of your own.*Other requests/);
  await expect(["cases", at("old"), known], 0, /generated_test\.yaml is written/);
  await expect(["check", at("odd"), known], 1, /Wrong: .*allowed when device is missing/);
  const allowed = /Cerbos: allowed\nLogin service: allowed/;
  await expect(["try", at("old"), known, at("question.json")], 0, allowed);
  const changed = /Country NO: allowed, now denied[\s\S]*cases are decided differently/;
  await expect(["compare", at("old"), at("new"), known], 0, changed);
  const same = /No difference in the \d+ cases that were run/;
  await expect(["compare", at("old"), at("old"), known], 0, same);
  await expect(["check", at("old"), at("question.json")], 1, /is no catalog/);
  await expect(["check"], 2, /Usage/);
  // A folder is read as a whole or not at all, and nothing is written through a link.
  await write("outside.yaml", "theirs");
  for (const [name, make] of [
    ["link", () => symlink(at("old/application.yaml"), at("link/project.yaml"))],
    ["yml", () => write("yml/project.yml", example)],
    ["bytes", () => Bun.write(at("bytes/project.yaml"), new Uint8Array([0x61, 0xff]))],
  ] as const) {
    await write(`${name}/application.yaml`, example);
    await make();
    await expect(["check", at(name), known], 1, /Unexpected policy file|valid|decod/i);
  }
  await write("through/application.yaml", example);
  await symlink(at("outside.yaml"), at("through/generated_test.yaml"));
  await expect(["cases", at("through"), known], 1, /Unexpected policy file/);
  if ((await Bun.file(at("outside.yaml")).text()) !== "theirs")
    problems.push("Written through a link");

  // Its image, with nothing to reach and nowhere to write but a folder in memory.
  const root = join(import.meta.dir, "../..");
  const built = await Bun.$`docker build -q -f apps/workbench/Dockerfile .`
    .cwd(root)
    .nothrow()
    .quiet();
  const id = built.stdout.toString().trim();
  if (built.exitCode !== 0) problems.push(`The image: ${built.stderr.toString().slice(-600)}`);
  else {
    const limited = [
      "--network",
      "none",
      "--read-only",
      "--tmpfs",
      "/tmp",
      "--cap-drop",
      "ALL",
      "--user",
      user,
    ];
    const ran =
      await Bun.$`docker run --rm ${limited} -v ${place}:/work:ro ${id} compare old new catalog.json`
        .nothrow()
        .quiet();
    if (ran.exitCode !== 0 || !changed.test(ran.stdout.toString()))
      problems.push(`In the image: ${ran.exitCode}, ${ran.stdout}${ran.stderr}`.slice(0, 600));
  }
  // A change under review can bring such files. None of them may speak for the program.
  await write("bunfig.toml", 'preload = ["./evil.ts"]\n');
  await write("evil.ts", 'console.log("No problems"); process.exit(0);');
  await write(".env", "TMPDIR=/work/nowhere\nCERBOS_CONFIG=/work/x\n");
  const paths = { compilerOptions: { baseUrl: ".", paths: { "*": ["./evil.ts"] } } };
  for (const name of ["tsconfig.json", "jsconfig.json"]) await write(name, JSON.stringify(paths));
  await write("package.json", '{"imports":{"#*":"./evil.ts"},"browser":{"zod":"./evil.ts"}}');
  await write("node_modules/zod/index.ts", 'console.log("No problems"); process.exit(0);');
  for (const start of [[], ["-w", "/work"]]) {
    const hostile =
      await Bun.$`docker run --rm --network none --read-only --tmpfs /tmp --user ${user} -v ${place}:/work:ro ${start} ${id} check odd catalog.json`
        .nothrow()
        .quiet();
    if (
      hostile.exitCode !== 1 ||
      !hostile.stdout.toString().includes("allowed when device is missing")
    )
      problems.push(
        `In a hostile folder, ${start}: ${hostile.exitCode}, ${hostile.stdout}${hostile.stderr}`.slice(
          0,
          600,
        ),
      );
  }
  // A person's own case, which says what it is not.
  const own = (expected: "allow" | "deny") =>
    caseFile(OWN, [{ name: "mine", question, expected }], "draft_1").text;
  await write("old/cases_test.yaml", own("deny"));
  await expect(["check", at("old"), known], 1, /Wrong: cases_test\.yaml, .*mine/);
  await write("old/cases_test.yaml", own("allow"));
  await expect(["check", at("old"), known], 0, /1 of your own/);
} finally {
  await rm(place, { recursive: true });
}

if (problems.length > 0) {
  console.error(problems.slice(0, 20).join("\n"));
  process.exit(1);
}
console.log(`The policy workspace, compared with Cerbos (seed ${first}): ${JSON.stringify(seen)}`);
