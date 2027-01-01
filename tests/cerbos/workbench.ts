/**
 * P2-4, P2-5 and P2-7: the pinned Cerbos gives the answer that each made-up case expects, for rules
 * that a program made up. One more rule never allows what was denied. SEED tries other rules.
 */
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeCases } from "../../apps/workbench/src/cases.ts";
import { changeDraft, type File, readPage } from "../../apps/workbench/src/draft.ts";
import { caseFile, GENERATED } from "../../apps/workbench/src/files.ts";
import { type Limits, pack, runTests, simulate } from "../../apps/workbench/src/simulate.ts";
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

if (problems.length > 0) {
  console.error(problems.slice(0, 20).join("\n"));
  process.exit(1);
}
console.log(`The policy workspace, compared with Cerbos (seed ${first}): ${JSON.stringify(seen)}`);
