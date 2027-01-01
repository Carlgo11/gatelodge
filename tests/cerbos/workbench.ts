/**
 * P2-4, P2-5 and P2-7: the pinned Cerbos gives the answer that each made-up case expects, for rules
 * that a program made up. One more rule never allows what was denied. SEED tries other rules.
 */
import { chmod, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describeCatalog } from "../../apps/iam/src/policy-catalog.ts";
import { SOURCES } from "../../apps/iam/test/conditions.ts";
import { makeCases } from "../../apps/workbench/src/cases.ts";
import { checkDraft } from "../../apps/workbench/src/check.ts";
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
if (result?.count !== cases.length || result.failed.length > 0)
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
  { command: ["sh", "-c", "sleep 30"], milliseconds: 300 },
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
      await Bun.$`docker run --rm ${limited} -v ${place}:/work:ro -w /work ${id} compare old new catalog.json`
        .nothrow()
        .quiet();
    if (ran.exitCode !== 0 || !changed.test(ran.stdout.toString()))
      problems.push(`In the image: ${ran.exitCode}, ${ran.stdout}${ran.stderr}`.slice(0, 600));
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
