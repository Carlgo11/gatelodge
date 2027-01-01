import { expect, test } from "bun:test";
import { mkdir, readdir, stat, symlink } from "node:fs/promises";
import { join } from "node:path";
import { create } from "../src/secrets.ts";
import { ctl, scratch } from "./helpers.ts";

const base = await scratch();
const read = (...path: string[]) => Bun.file(join(base, ...path)).text();
/** The same letters for every value, so that only the form is left. */
const form = (text: string) =>
  text.replace(/[0-9a-f]{64}/g, "HEX").replace(/[A-Za-z0-9+/]{43}=/g, "BASE64");

const PLACE = { namespace: "gatelodge", release: "gatelodge" };

test("D01 makes the same files as the script, privately and without showing a value", async () => {
  const script = join(import.meta.dir, "../../../deploy/helm/create-secrets.sh");
  const made = Bun.spawnSync([script, "script", "wiki", "git.example"], { cwd: base });
  expect(made.exitCode).toBe(0);
  const { code, out, err } = await ctl(
    ["secrets", "create", "own", "wiki", "git.example"],
    {},
    base,
  );
  expect([code, err]).toEqual([0, ""]);
  for (const name of ["secrets.yaml", "roles.sql"]) {
    expect(form(await read("own", name)), name).toBe(form(await read("script", name)));
    expect((await stat(join(base, "own", name))).mode & 0o777).toBe(0o600);
  }
  expect((await stat(join(base, "own"))).mode & 0o777).toBe(0o700);
  const text = (await read("own/secrets.yaml")) + (await read("script/secrets.yaml"));
  const values = text.match(/[0-9a-f]{64}|[A-Za-z0-9+/]{43}=/g) ?? [];
  expect(values).toHaveLength(22);
  expect(new Set(values).size).toBe(22);
  for (const value of values) expect(out).not.toContain(value);
  const passwords = (await read("own/roles.sql")).match(/[0-9a-f]{64}/g) ?? [];
  expect(passwords).toHaveLength(5);
  for (const password of passwords) expect(await read("own/secrets.yaml")).toContain(password);
});

test("U1-8 secrets never go where they would be kept in Git or lost", async () => {
  await Bun.write(join(base, "installation/installation.yaml"), "");
  await mkdir(join(base, "installation/deep"));
  await mkdir(join(base, "clone/.git"), { recursive: true });
  // A work tree beside the clone has a file there instead of a folder.
  await Bun.write(join(base, "worktree/.git"), "gitdir: elsewhere");
  await symlink(join(base, "clone"), join(base, "harmless"));
  await mkdir(join(base, "empty"));
  for (const name of [
    "installation/s",
    "installation/deep/s",
    "clone/s",
    "worktree/s",
    "harmless/s",
    "empty",
    "missing/s",
  ])
    expect(() => create(PLACE, join(base, name), []), name).toThrow();
  for (const names of [["admin"], ["a", "a"], ['x"y'], ["-x"]])
    expect(() => create(PLACE, join(base, "bad"), names), names.join()).toThrow();
  const all = await readdir(base, { recursive: true });
  expect(all.filter((name) => /(^|\/)(s|bad)$|\.part$/.test(name))).toEqual([]);
});
