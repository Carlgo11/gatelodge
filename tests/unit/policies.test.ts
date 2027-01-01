import { expect, test } from "bun:test";
import { mkdtemp, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { packPolicies, readPolicies } from "../../apps/iam/src/policy-package.ts";

const API = { apiVersion: "api.cerbos.dev/v1" };
const RULE = { actions: ["open"], effect: "EFFECT_ALLOW", roles: ["authenticated"] };
/** A policy with one rule. What is given is added or replaced. */
const policyWith = (rule: object = {}, inner: object = {}, outer: object = {}) =>
  JSON.stringify({
    ...API,
    resourcePolicy: {
      version: "a_1",
      resource: "project",
      rules: [{ ...RULE, ...rule }],
      ...inner,
    },
    ...outer,
  });

/** Packs the files, which checks them all. A policy for applications is always needed. */
async function policyDigest(folder: string) {
  const admission = Bun.file(join(folder, "admission.yaml"));
  if (!(await admission.exists()))
    await Bun.write(admission, policyWith({}, { resource: "application" }));
  return (await packPolicies(folder, "own")).slice(-64);
}

test("a policy can only say what is allowed", async () => {
  const copy = await mkdtemp(join(tmpdir(), "policies-"));
  const rule = (effect: string) =>
    Bun.write(join(copy, "project.yaml"), policyWith({ effect: "HERE" }).replace('"HERE"', effect));
  try {
    await rule("EFFECT_ALLOW");
    await policyDigest(copy);
    // An evaluation error skips a rule. For one that denies, a missing signal would open the door.
    for (const effect of ["EFFECT_DENY", "2", '"EFFECT_DENY"']) {
      await rule(effect);
      await expect(policyDigest(copy), effect).rejects.toThrow("only EFFECT_ALLOW");
    }
  } finally {
    await rm(copy, { recursive: true });
  }
});

test("P06 a policy cannot let people in because something is unknown", async () => {
  const country = "request.principal.attr.signals.country";
  const from = (code: string) => ({ expr: `${country}.code in ["${code}"]` });
  const conditions = [
    { match: from("SE"), accepted: true },
    { match: { none: { of: [from("RU")] } }, accepted: false },
    { match: { any: { of: [{ none: { of: [from("RU")] } }] } }, accepted: false },
    { match: { expr: `!has(${country})` }, accepted: false },
    { match: { expr: `has (${country}) == false` }, accepted: false },
  ];
  for (const { match, accepted } of conditions) {
    const policy = policyWith({ condition: { match } });
    await using made = await withPolicies({ "project.yaml": policy });
    const digest = policyDigest(made.folder);
    if (accepted) await digest;
    else await expect(digest, policy).rejects.toThrow("what is unknown");
  }
});

test("P06 the same expressions grouped in another way are refused, because Cerbos mixes them up", async () => {
  const [a, b, c] = ["P.attr.signals.a == 1", "P.attr.signals.b == 1", "P.attr.signals.c == 1"].map(
    (expr) => ({ expr }),
  );
  const all = (...of: unknown[]) => ({ all: { of } });
  const any = (...of: unknown[]) => ({ any: { of } });
  const spaced = { expr: " P.attr.signals.a  == 1" };
  const pairs = [
    { first: all(a, b), second: any(a, b), accepted: false },
    { first: all(a, b), second: any(spaced, b), accepted: false },
    { first: all(a, all(b, c)), second: all(a, any(b, c)), accepted: false },
    { first: all(a, any(b, c)), second: any(all(a, b), c), accepted: false },
    { first: all(a, b), second: any(a, all(b)), accepted: false },
    // The same meaning, so taking one for the other changes nothing.
    { first: all(a, b), second: all(spaced, b), accepted: true },
    { first: all(a, b, c), second: all(all(a, b), any(c)), accepted: true },
    { first: a, second: any(a), accepted: true },
    { first: all(a, b), second: any(b, a), accepted: true },
    { first: all(a, b), second: any(a, b, c), accepted: true },
    { first: all(a, b), second: any(c, any(a, b)), accepted: true },
  ];
  for (const { first, second, accepted } of pairs) {
    await using made = await withPolicies({
      "one.yaml": policyWith({ condition: { match: first } }),
      "two.yaml": policyWith({ condition: { match: second } }),
    });
    const digest = policyDigest(made.folder);
    const label = JSON.stringify([first, second]);
    if (accepted) expect(await digest, label).toHaveLength(64);
    else await expect(digest, label).rejects.toThrow("two.yaml: the same expressions as one.yaml");
  }
});

test("P06 a policy file may hold only what is known to be safe, however it is spelled", async () => {
  const definitions = [{ name: "a", parentRoles: ["authenticated"] }];
  const staff = { name: "staff", definitions };
  const refused = [
    // Cerbos mixes up conditions that use derived roles or constants.
    JSON.stringify({ ...API, derivedRoles: staff }),
    JSON.stringify({ ...API, derived_roles: staff }),
    policyWith({}, { importDerivedRoles: ["staff"] }),
    policyWith({}, { import_derived_roles: ["staff"] }),
    policyWith({ derivedRoles: ["staff"] }),
    policyWith({ derived_roles: ["staff"] }),
    JSON.stringify({ ...API, exportConstants: { name: "shared", definitions: { x: null } } }),
    policyWith({}, { constants: { local: { x: false } } }),
    // Other kinds of policy, and what nobody has looked at.
    policyWith({}, { scope: "a" }),
    JSON.stringify({ ...API, principalPolicy: { principal: "x", version: "a_1", rules: [] } }),
    JSON.stringify({ ...API, principal_policy: { principal: "x", version: "a_1", rules: [] } }),
    JSON.stringify({ ...API, rolePolicy: { role: "x", rules: [] } }),
    JSON.stringify({ ...API, resource_policy: { version: "a_1", resource: "x", rules: [] } }),
    policyWith({ output: { expr: "1" } }),
    policyWith({ actions: ["*"] }),
    policyWith({ roles: ["*"] }),
    policyWith({ condition: { match: { any: { of: [] } } } }),
    policyWith({ condition: { match: { all: { of: [{ expr: "a", any: { of: [] } }] } } } }),
    policyWith({}, {}, { variables: { x: "1" } }),
    // Without quotes, Cerbos reads these as numbers: 1_0 would be 10.
    policyWith({}, { resource: "0b11" }),
    policyWith({ actions: ["0x1f"] }),
    policyWith({ condition: { match: { expr: "1_0" } } }),
    policyWith({}, { variables: { local: { x: " -0o17 " } } }),
    "x: 1",
    "",
  ];
  for (const text of refused) {
    await using made = await withPolicies({ "one.yaml": text });
    await expect(policyDigest(made.folder), text).rejects.toThrow("not supported");
  }
  const variables = { import: ["shared"], local: { x: "P.attr.signals.x" } };
  await using plain = await withPolicies({
    "one.yaml": policyWith({}, { variables }),
    "two.yaml": JSON.stringify({ ...API, exportVariables: { name: "shared", definitions: {} } }),
  });
  await policyDigest(plain.folder);
  // The example has to stay one that can be used.
  await readPolicies(join(import.meta.dir, "../../examples/policies"));
});

test("PV1 a policy file whose text could mislead its reader is refused", async () => {
  const wrong = { mark: "\ufeffx: 1\n", reversed: "x: 1 # \u202e1\n", hidden: "x: a\u200bb\n" };
  for (const [name, text] of Object.entries(wrong)) {
    await using made = await withPolicies({ "one.yaml": text });
    await expect(policyDigest(made.folder), name).rejects.toThrow("hidden characters");
  }
  await using fine = await withPolicies({
    "one.yaml": `${policyWith()} # på svenska
`,
  });
  await policyDigest(fine.folder);
});

test("a policy file in an unexpected place is an error", async () => {
  for (const stray of [
    "nested/extra.yaml",
    "extra.yml",
    "extra.json",
    ".extra.yaml",
    "link.yaml",
  ]) {
    const copy = await mkdtemp(join(tmpdir(), "policies-"));
    try {
      await Bun.write(join(copy, "project.yaml"), policyWith());
      await policyDigest(copy);
      if (stray === "link.yaml") await symlink("/etc/hostname", join(copy, stray));
      else await Bun.write(join(copy, stray), "x");
      await expect(policyDigest(copy), stray).rejects.toThrow("Unexpected policy file");
    } finally {
      await rm(copy, { recursive: true });
    }
  }
});

async function withPolicies(files: Record<string, string | Uint8Array>) {
  const folder = await mkdtemp(join(tmpdir(), "policies-"));
  for (const [name, content] of Object.entries(files)) await Bun.write(join(folder, name), content);
  return { folder, [Symbol.asyncDispose]: () => rm(folder, { recursive: true }) };
}

test("P07 the digest covers every byte that can change a decision, and no tests", async () => {
  const names = (definitions: object) =>
    JSON.stringify({ ...API, exportVariables: { name: "shared", definitions } });
  const base = { "application.yaml": `${policyWith()}\n`, "names.yaml": names({}) };
  const digests = new Set<string>();
  const variants: Record<string, string>[] = [
    base,
    { ...base, "names.yaml": names({ x: "P.attr.signals.x" }) },
    { ...base, "shared.yaml": names({}) },
    { "application.yaml": base["application.yaml"] },
    { ...base, "application.yaml": `${policyWith()}\r\n` },
  ];
  for (const files of variants) {
    await using made = await withPolicies(files);
    digests.add(await policyDigest(made.folder));
  }
  expect(digests.size).toBe(variants.length);
  await using tested = await withPolicies({ ...base, "application_test.yaml": "name: x\n" });
  expect(digests).toContain(await policyDigest(tested.folder));
  await using broken = await withPolicies({ "a.yaml": new Uint8Array([0x61, 0x3a, 0x20, 0xff]) });
  await expect(policyDigest(broken.folder)).rejects.toThrow();
});
