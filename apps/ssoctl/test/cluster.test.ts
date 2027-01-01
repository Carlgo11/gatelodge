import { expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { helmSaid } from "../src/chart.ts";
import { describe, pin, removeJob } from "../src/cluster.ts";
import { writeInto } from "../src/files.ts";
import { fake, scratch } from "./helpers.ts";

const target = { namespace: "sso", release: "gatelodge" };
const job = { metadata: { name: "sso-operator", uid: "1" } };

test("U1-6 the cluster is chosen once, whatever another terminal switches to later", async () => {
  const folder = await scratch();
  const path = process.env.PATH;
  Object.assign(process.env, await fake(folder, "kubectl", "echo a"));
  try {
    const pinned = await pin(target);
    expect(pinned.context).toBe("a");
    expect(describe(pinned)).toContain("Cluster a,");
    await removeJob(pinned, job);
    expect(await Bun.file(join(folder, "calls")).text()).toContain("kubectl --context=a ");
  } finally {
    process.env.PATH = path;
  }
});

test("U1-6 only the cluster itself can say that a job is gone", async () => {
  const path = process.env.PATH;
  const says = async (words: string) => {
    Object.assign(
      process.env,
      await fake(await scratch(), "kubectl", `echo '${words}' >&2; exit 1`),
    );
    return (await removeJob({ ...target, context: "a" }, job)).code;
  };
  try {
    expect(await says('Error from server (NotFound): jobs.batch "sso-operator" not found')).toBe(0);
    expect(await says("Error from server (Conflict): Precondition failed: UID")).toBe(0);
    expect(await says("getting credentials: exec: executable aws not found")).toBe(1);
  } finally {
    process.env.PATH = path;
  }
});

test("U1-5 a chart cannot name a file outside the folder it is written to", async () => {
  const folder = await scratch();
  for (const name of ["../outside", "a/../../outside", "/outside", ".hidden", "", ".."])
    expect(writeInto(join(folder, "in"), { "good.yaml": "a", [name]: "b" })).rejects.toThrow();
  expect(existsSync(join(folder, "outside"))).toBeFalse();
  expect(existsSync(join(folder, "in"))).toBeFalse();
  await writeInto(join(folder, "in"), { "application.yaml": "a" });
  expect(await Bun.file(join(folder, "in/application.yaml")).text()).toBe("a");
});

test("U1-8 a value that the chart refuses is not repeated, because it may be a secret", () => {
  const said = [
    "- at '/hosts/issuer': 'hunter2 'and' more' does not match pattern '^[a-z]+$'",
    "- at '/hosts/login': \"hunter2\" does not match pattern '^[a-z]+$'",
    "- at '/applications/it\\'s/serviceIdentity': 'hunter2' does not match pattern '^[a-z]+$'",
    "- at '/portal/idleMinutes': got string, want integer",
    "- at '': additional properties 'hunterr' not allowed",
  ].join("\n");
  const shown = helmSaid(said).join("\n");
  expect(shown).not.toContain("hunter2");
  for (const kept of ["/hosts/issuer", "does not match pattern", "got string", "'hunterr'"])
    expect(shown).toContain(kept);
});
