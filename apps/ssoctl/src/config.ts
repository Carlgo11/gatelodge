import { join } from "node:path";
import { mergedValues, type Release } from "./chart.ts";
import { describe, pin, readInstalled, type Target } from "./cluster.ts";
import { type Outcome, report } from "./findings.ts";
import { dotted, leaves, originOf, readInstallation } from "./folder.ts";
import { looksSecret } from "./secret-values.ts";
import { checkInstallation, sameVersion } from "./settings.ts";
import { EXIT, Stop } from "./terminal.ts";

interface Row {
  setting: string;
  value: unknown;
  from: string;
  looksSecret: boolean;
}
const LONGEST = 160;
function row(path: string[], value: unknown, from: string): Row {
  const secret = looksSecret(path, value);
  // Hidden, and said so: this is often pasted into a chat or an issue.
  return { setting: dotted(path), value: secret ? null : value, from, looksSecret: secret };
}
function print({ setting, value, from, looksSecret: secret }: Row): string {
  const text = JSON.stringify(value);
  const short =
    text.length > LONGEST
      ? `${text.slice(0, LONGEST)}... (${text.length} characters, all of them with --json)`
      : text;
  return `${setting} = ${secret ? "HIDDEN, because it looks like a secret" : short}  [${from}]`;
}
function shown(rows: Row[], title: string[], end: string[], data: object): Outcome {
  const secrets = rows.filter((one) => one.looksSecret).length;
  return {
    exit: EXIT.done,
    lines: [
      ...title,
      ...rows.map(print),
      ...end,
      ...(secrets > 0
        ? [
            `${secrets} hidden. Everyone who can read the settings can read those. If they are secrets, replace them, and remove them from Git's history too`,
          ]
        : []),
      "Whether a value is a secret is a guess. This can miss one",
    ],
    data: { ...data, settings: rows },
  };
}

/** What the files give, before anything is deployed. */
export async function show(
  release: Release,
  folder: string,
  profile: string | undefined,
  all: boolean,
): Promise<Outcome> {
  const installation = await readInstallation(folder, profile);
  const broken = installation.findings.filter(({ blocks }) => blocks);
  if (broken.length > 0)
    throw new Stop(EXIT.wrong, ["The files are not clear:", ...broken.map((f) => f.message)]);
  const values = await mergedValues(release, installation);
  const rows = [...leaves(values)].map(([path, value]) =>
    row(path, value, originOf(installation.files, path) ?? "chart"),
  );
  const given = rows.filter(({ from }) => from !== "chart");
  const defaults = rows.length - given.length;
  return shown(
    all ? rows : given,
    [`Files, the later one wins: ${installation.files.map(({ name }) => name).join(", ")}`],
    all || defaults === 0 ? [] : [`${defaults} more are the chart's own. Show them with --all`],
    { files: installation.files.map(({ name }) => name), defaultsLeftOut: all ? 0 : defaults },
  );
}

/** What the services were given with the last deployment. */
export async function showInstalled(asked: Target): Promise<Outcome> {
  const target = await pin(asked);
  const installed = await readInstalled(target);
  if ("missing" in installed)
    throw new Stop(EXIT.wrong, [describe(target), "Nothing is installed there"]);
  if ("denied" in installed) throw new Stop(EXIT.cannotTell, [describe(target), installed.denied]);
  const { iam, applications, chart } = installed.found;
  const from = `${target.release}-config`;
  const rows = [
    ...[...leaves(iam)].map(([path, value]) => row(["iam", ...path], value, from)),
    ...applications.map((entry) => {
      const { clientId, ...rest } = entry as { clientId: string };
      return row(["applications", clientId], rest, from);
    }),
  ];
  const { blocks: _, ...version } = sameVersion("installed chart", chart);
  return shown(
    rows,
    [describe(target), `Chart ${chart}`],
    [
      ...(version.result === "fine" ? [] : [`Warning: ${version.message}`]),
      "A service reads this when it starts. One that has not restarted since could have older settings",
    ],
    { chart },
  );
}

export async function validate(
  release: Release,
  folder: string,
  profile: string | undefined,
): Promise<Outcome> {
  const { findings } = await checkInstallation(release, folder, profile, null);
  const outcome = report(findings);
  if (outcome.exit !== EXIT.done) return outcome;
  const { files } = await readInstallation(folder, profile);
  const paths = files.map(({ name }) => join(folder, name));
  // Quoted for a shell where a name needs it.
  const word = (path: string) =>
    /^[\w./-]+$/.test(path) ? path : `'${path.replaceAll("'", `'\\''`)}'`;
  return report(
    findings,
    ["Give Helm these files, in this order:", ...paths.map((path) => `  -f ${word(path)}`)],
    { files: paths },
  );
}
