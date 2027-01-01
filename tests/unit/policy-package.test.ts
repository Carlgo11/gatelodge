import { expect, test } from "bun:test";
import { mkdtemp, readdir, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  copyPolicies,
  expectedPolicies,
  packPolicies,
  readPolicies,
} from "../../apps/iam/src/policy-package.ts";

const ROOT = join(import.meta.dir, "../..");
const EXPR = '"open" in request.principal.attr.actionsHere';
const policy = (
  resource: string,
  expr = EXPR,
  version = "draft",
  role = "authenticated",
) => `# A comment stays.
apiVersion: api.cerbos.dev/v1
resourcePolicy:
  version: ${version} # and this one
  resource: ${resource}
  rules:
    - actions: ["open"]
      effect: EFFECT_ALLOW
      roles: ["${role}"]
      condition:
        match:
          expr: '${expr}'
`;
async function folder(files: Record<string, string>) {
  const path = await mkdtemp(join(tmpdir(), "package-"));
  for (const [name, text] of Object.entries(files)) await Bun.write(join(path, name), text);
  return { path, [Symbol.asyncDispose]: () => rm(path, { recursive: true }) };
}
const text = (path: string, name: string) => Bun.file(join(path, name)).text();
const base = { "application.yaml": policy("application"), "project.yaml": policy("project") };

test("PV3 packing writes one version with the whole digest into every file, and only that", async () => {
  const cases = "resources:\n  demo: { id: demo, kind: application, policyVersion: draft }\n";
  await using made = await folder({ ...base, "application_test.yaml": cases });
  const revision = await packPolicies(made.path, "office_1");
  expect(revision).toMatch(/^office_1_[0-9a-f]{64}$/);
  expect(await text(made.path, "application.yaml")).toBe(policy("application", EXPR, revision));
  expect(await text(made.path, "application_test.yaml")).toBe(cases.replace("draft", revision));
  const read = await expectedPolicies(made.path, revision);
  expect(revision).toEndWith(read.digest);
  // Again changes nothing, and another name changes nothing but the name.
  expect(await packPolicies(made.path, "office_1")).toBe(revision);
  expect(await packPolicies(made.path, "office_2")).toBe(revision.replace("office_1", "office_2"));
});

test("PV3 a version that does not fit its content is refused", async () => {
  await using made = await folder(base);
  const revision = await packPolicies(made.path, "office_1");
  const packed = await text(made.path, "application.yaml");
  const other = `office_1_${"0".repeat(64)}`;
  const wrong = {
    "changed after packing": packed.replace('"open" in', '"read" in'),
    "another version": packed.replace(revision, other),
    "named twice": packed.replace("A comment", revision),
    "no digest": policy("application", EXPR, "office_1"),
  };
  for (const [name, content] of Object.entries(wrong)) {
    await Bun.write(join(made.path, "application.yaml"), content);
    await expect(readPolicies(made.path), name).rejects.toThrow();
  }
  await Bun.write(join(made.path, "application.yaml"), packed);
  await readPolicies(made.path);
  await expect(expectedPolicies(made.path, other)).rejects.toThrow("not the expected");
  await expect(expectedPolicies(made.path, "office_1")).rejects.toThrow("not the expected");
});

test("PV3 a strict and a lax file cannot trade places under one version", async () => {
  await using one = await folder({
    "application.yaml": policy("application", EXPR, "strict"),
    "project.yaml": policy("project", "true", "lax"),
  });
  await using two = await folder({
    "application.yaml": policy("application", "true", "strict"),
    "project.yaml": policy("project", EXPR, "lax"),
  });
  expect(await packPolicies(one.path, "a_1")).not.toBe(await packPolicies(two.path, "a_1"));
});

test("PV3 names of the project stand only for what it released", async () => {
  await using made = await folder(base);
  for (const name of ["r1", "R1", "r1_office", "r99", "recovery", "Recovery_1"])
    await expect(packPolicies(made.path, name), name).rejects.toThrow("name of the project");
  for (const name of ["1", "a-b", "a.b", "", "a".repeat(61)])
    await expect(packPolicies(made.path, name), name).rejects.toThrow("Give the policies a name");
  // Refused before anything was written.
  expect(await text(made.path, "project.yaml")).toBe(base["project.yaml"]);
  await packPolicies(made.path, "release1");
  for (const released of ["policies", "recovery-policies"])
    await readPolicies(join(ROOT, released));
});

test("PV3 a file that cannot be read is named", async () => {
  await using made = await folder({ ...base, "project.yaml": "a: [" });
  await expect(readPolicies(made.path)).rejects.toThrow("project.yaml is not valid YAML");
});

test("PV3 other roles, and files without a policy for applications, are refused", async () => {
  await using role = await folder({
    "application.yaml": policy("application", EXPR, "a", "owner"),
  });
  await expect(packPolicies(role.path, "a_1")).rejects.toThrow("not supported");
  await using none = await folder({ "project.yaml": policy("project") });
  await expect(packPolicies(none.path, "a_1")).rejects.toThrow("nobody could open anything");
});

test("PV4 only checked content is copied, and nothing else is left beside it", async () => {
  await using made = await folder({ ...base, "project_test.yaml": "name: x\n" });
  const revision = await packPolicies(made.path, "office_1");
  await using target = await folder({ "old.yaml": "left over" });
  await expect(copyPolicies(made.path, target.path, "office_1_x")).rejects.toThrow(
    "not the expected",
  );
  expect(await readdir(target.path)).toEqual(["old.yaml"]);
  await copyPolicies(made.path, target.path, revision);
  expect((await readdir(target.path)).sort()).toEqual(["application.yaml", "project.yaml"]);
  expect(await text(target.path, "project.yaml")).toBe(await text(made.path, "project.yaml"));
  expect((await stat(join(target.path, "project.yaml"))).mode & 0o777).toBe(0o444);
});

test("PV4 a kind without a policy is a warning, because its actions are denied anyway", async () => {
  await using made = await folder(base);
  const revision = await packPolicies(made.path, "office_1");
  const kinds = { project: ["read"], report: ["read"] };
  const catalog = [{ clientId: "demo", resources: [], actions: kinds }];
  expect((await expectedPolicies(made.path, revision, catalog)).uncovered).toEqual(["report"]);
});

test("PV4 a copy that breaks off leaves the old files whole, and never a part of a new one", async () => {
  const long = `${base["project.yaml"]}# ${"x".repeat(5000)}\n`;
  await using made = await folder({ ...base, "project.yaml": long });
  const revision = await packPolicies(made.path, "office_1");
  await using target = await folder({ "application.yaml": "old", "project.yaml": "old" });
  await using other = await folder({ "applications.json": "[]" });
  // No file may grow beyond 2 KiB, which stands for a full disk.
  const command = `trap "" XFSZ; ulimit -f 2; exec bun "$0" copy "$1" "$2" "$3" "$4"`;
  const tool = join(ROOT, "apps/iam/src/policy-tool.ts");
  const catalog = join(other.path, "applications.json");
  const args = [tool, made.path, target.path, revision, catalog];
  const child = Bun.spawn(["bash", "-c", command, ...args], { stderr: "ignore" });
  expect(await child.exited).not.toBe(0);
  for (const name of ["application.yaml", "project.yaml"])
    expect(await text(target.path, name), name).toBe("old");
  await copyPolicies(made.path, target.path, revision);
  expect((await readdir(target.path)).sort()).toEqual(["application.yaml", "project.yaml"]);
});

test("PV3 packing touches no other version, and what a file says cannot forge a message", async () => {
  const shared = `# See version: 3 of our handbook.
apiVersion: api.cerbos.dev/v1
exportVariables: { name: shared, definitions: { version: "P.attr.signals.a" } }
`;
  const noted = policy("project").replace("A comment stays", "As in version: 7");
  await using made = await folder({ ...base, "project.yaml": noted, "shared.yaml": shared });
  const revision = await packPolicies(made.path, "office_1");
  expect(await text(made.path, "shared.yaml")).toBe(shared);
  expect(await text(made.path, "project.yaml")).toBe(noted.replace("draft", revision));

  const forged = `${base["project.yaml"]}"\\e[2J\\u202eChecked and copied\\n": 1\n`;
  await Bun.write(join(made.path, "project.yaml"), forged);
  const { message } = await readPolicies(made.path).then(
    () => new Error("accepted"),
    (error: Error) => error,
  );
  expect(message).toContain("Checked and copied");
  expect(message.split("\n")).toHaveLength(2);
  expect(message.replace("\n", "")).not.toMatch(/[\p{Cc}\u202e]/u);
});

test("PV3 white space that the policy service reads in another way is refused", async () => {
  for (const wrong of ['V.a == "a\tb"', 'V.a == "a\\ b"']) {
    await using made = await folder({ ...base, "project.yaml": policy("project", wrong) });
    await expect(packPolicies(made.path, "a_1"), wrong).rejects.toThrow("tab");
  }
});

test("PV3 an expression or a file name cannot forge a message either", async () => {
  const lines = policy("project").replace(
    /expr: .*/,
    'expr: |\n            P.id ==\n            "Checked and copied"',
  );
  await using expression = await folder({ ...base, "project.yaml": lines });
  await using named = await folder({ ...base, "x\u001b[2J\nChecked and copied": "" });
  for (const { path } of [expression, named]) {
    const { message } = await packPolicies(path, "a_1").then(
      () => new Error("accepted"),
      (error: Error) => error,
    );
    expect(message).toContain("Checked and copied");
    expect(message).not.toMatch(/\p{Cc}/u);
  }
});
