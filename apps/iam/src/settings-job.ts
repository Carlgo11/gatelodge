// Runs in the chart's job before an upgrade replaces anything. It gets the new settings and the
// installed ones as files, and has no network, no secret and no rights in the cluster.
import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import { checkSettings, decodeLogo, isOwnVersion, type Settings } from "./check-settings.ts";

const [next = "", before = ""] = process.argv.slice(2);
const textAt = async (folder: string, name: string) => {
  const file = Bun.file(join(folder, name));
  return (await file.exists()) ? file.text() : undefined;
};
async function settingsIn(folder: string): Promise<Settings> {
  const read = async (name: string): Promise<unknown> => {
    try {
      return JSON.parse((await textAt(folder, name)) ?? "");
    } catch {
      return undefined;
    }
  };
  const [iam, applications] = await Promise.all([read("iam.json"), read("applications.json")]);
  const { data } = z.object({ policyVersion: z.string() }).safeParse(iam);
  const version = data?.policyVersion;
  return {
    iam,
    applications,
    ...(version === undefined ? {} : { policies: { version, own: isOwnVersion(version) } }),
  };
}

const { dropOwn, ...options } = z
  .strictObject({
    emergency: z.boolean(),
    confirmChange: z.array(z.string()),
    confirmReturn: z.array(z.string()).default([]),
    confirmForget: z.array(z.string()).default([]),
    dropOwn: z.boolean(),
  })
  .parse(JSON.parse((await textAt(next, "options.json")) ?? ""));
const wanted = await settingsIn(next);
if (dropOwn) delete wanted.policies;
const logo = await textAt(next, "logo");
if (logo !== undefined) wanted.logo = decodeLogo(logo);
const logoDark = await textAt(next, "logo-dark");
if (logoDark !== undefined) wanted.logoDark = decodeLogo(logoDark);
// Kubernetes keeps files of its own beside them, also when there is nothing to show.
const installed = (await readdir(before)).some((name) => !name.startsWith("."))
  ? { ...(await settingsIn(before)), map: (await textAt(before, "applications-format")) === "map" }
  : null;

const problems = checkSettings(wanted, installed, options);
for (const { level, where, message } of problems)
  console.log(`${level === "wrong" ? "WRONG" : "WARNING"} ${where}: ${message}.`);
if (problems.some(({ level }) => level === "wrong")) {
  console.log("Nothing has changed. Correct the values and try again.");
  process.exitCode = 1;
} else console.log("The settings can be used.");
