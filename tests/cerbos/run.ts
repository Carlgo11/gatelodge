/**
 * Keeps a fault of Cerbos on record, apart from what the service does about it: two policies whose
 * conditions list the same expressions in the same order get one condition for both, however these
 * are grouped. Conditions of derived roles and constants are mixed up as well. It fails when the
 * pinned version stops doing so. Then look again at requireOneMeaning in apps/iam/src/policy.ts.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { image } from "./image.ts";

const groups = join(import.meta.dir, "groups");
const [strict, lax, tests] = await Promise.all(
  ["strict.yaml", "lax.yaml", "groups_test.yaml"].map((name) =>
    Bun.file(join(groups, name)).text(),
  ),
);
if (!strict || !lax || !tests) throw new Error("The reproduction is incomplete");
const condition = (text: string, match: string) =>
  text.replace(/(?<=match:\n)[\s\S]*/, `          ${match}\n`);
// "first" is true and "second" is not.
const [first, second] = ["first", "second"].map((name) => `{ expr: P.attr.${name} == true }`);
const all = (...of: unknown[]) => `{ all: { of: [${of.join(", ")}] } }`;
const any = (...of: unknown[]) => `{ any: { of: [${of.join(", ")}] } }`;
const inside = (group: string) => group.slice(2, -2);
const pair = (strictly: string, laxly: string) => ({
  strict: condition(strict, inside(strictly)),
  lax: condition(lax, inside(laxly)),
});

/** The rule's condition comes first and that of the derived role second. Both have to be true. */
const throughRole = (text: string, name: string, rule: string, role: string) => ({
  [name]: condition(text, inside(rule))
    .replace("  rules:", `  importDerivedRoles: [${name}_roles]\n  rules:`)
    .replace('roles: ["user"]', `derivedRoles: [${name}_role]`),
  [`${name}_roles`]: `apiVersion: api.cerbos.dev/v1
derivedRoles:
  name: ${name}_roles
  definitions:
    - { name: ${name}_role, parentRoles: ["user"], condition: { match: ${role} } }
`,
});
const withConstant = (text: string, value: string) =>
  condition(text, "expr: P.attr.second == C.value").replace(
    "  rules:",
    `  constants: { local: { value: ${value} } }\n  rules:`,
  );
const withVariable = (text: string, name: string) =>
  condition(text, "expr: V.value == true").replace(
    "  rules:",
    `  variables: { local: { value: P.attr.${name} } }\n  rules:`,
  );

/** Whether each pair gets two conditions, as it should. */
const cases: Record<string, { mixed: boolean; files: Record<string, string> }> = {
  "the same conditions in the same order": { mixed: true, files: { strict, lax } },
  "the same, one level down": {
    mixed: true,
    files: pair(all(first, all(first, second)), all(first, any(first, second))),
  },
  "the same expressions, grouped in another way": {
    mixed: true,
    files: pair(all(second, any(second, first)), any(all(second, second), first)),
  },
  "a rule and a derived role together": {
    mixed: true,
    files: {
      // Strict: second, and second or first. Lax: second or first, and first.
      ...throughRole(strict, "strict", second ?? "", any(first, first)),
      ...throughRole(lax, "lax", any(second, first), first ?? ""),
    },
  },
  "the same expression with another constant": {
    mixed: true,
    files: { strict: withConstant(strict, "null"), lax: withConstant(lax, "false") },
  },
  // The service relies on this: it compares only the text of expressions.
  "the same expression with another variable": {
    mixed: false,
    files: { strict: withVariable(strict, "second"), lax: withVariable(lax, "first") },
  },
  "the strict policy alone": { mixed: false, files: { strict } },
  "another order": { mixed: false, files: pair(all(first, second), any(second, first)) },
  "one expression with && and ||": {
    mixed: false,
    files: pair(
      "{ expr: P.attr.first == true && P.attr.second == true }",
      "{ expr: P.attr.first == true || P.attr.second == true }",
    ),
  },
};

async function answersRight(files: Record<string, string>): Promise<boolean> {
  const folder = await mkdtemp(join(tmpdir(), "cerbos-"));
  try {
    for (const [name, text] of Object.entries(files))
      await Bun.write(join(folder, `${name}.yaml`), text);
    // Without the lax policy, nothing is asked about it.
    const asked = files.lax
      ? tests
      : tests
          ?.replace(/^ {2}lax: .*\n/m, "")
          .replace("strict, lax", "strict")
          .replace(/^.*resource: lax.*\n/m, "");
    await Bun.write(join(folder, "groups_test.yaml"), asked ?? "");
    await Bun.$`chmod -R a+rX ${folder}`;
    const { exitCode, stdout, stderr } =
      await Bun.$`docker run --rm --network none -v ${folder}:/policies:ro ${image} compile /policies`
        .nothrow()
        .quiet();
    if (exitCode === 0) return true;
    // Any other failure proves nothing.
    const said = `${stdout}${stderr}`;
    if (!said.includes("OUTCOME: expected:")) throw new Error(said);
    return false;
  } finally {
    await rm(folder, { recursive: true });
  }
}

const unexpected = await Promise.all(
  Object.entries(cases).map(async ([name, { mixed, files }]) => {
    // Which of the two conditions wins can differ between starts. One of the answers is always wrong.
    const right = await Promise.all([1, 2, 3].map(() => answersRight(files)));
    const mixes = right.filter((ok) => !ok).length;
    console.log(`${mixes} of 3 mixed up: ${name}`);
    return mixes !== (mixed ? 3 : 0);
  }),
);
if (unexpected.includes(true)) {
  console.error(`${image} behaves differently from what is on record`);
  process.exit(1);
}
