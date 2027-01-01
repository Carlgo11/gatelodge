// What Helm on this machine makes of the files. Nothing here merges values a second time.
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { Installation } from "./folder.ts";
import { must, run } from "./programs.ts";
import { EXIT, quoted, Stop } from "./terminal.ts";
import { RELEASED_CHART, VERSION } from "./version.ts";

export interface Release {
  /** A folder, an archive or an address that Helm understands. */
  chart: string;
  chartVersion?: string;
  namespace: string;
  name: string;
}
export interface Resource {
  apiVersion: string;
  kind: string;
  metadata: { name: string; labels?: Record<string, string> };
  data?: Record<string, string>;
  spec?: Record<string, unknown>;
  type?: string;
}

/** A private folder that is gone afterwards, whatever happens. */
export async function withFolder<T>(use: (folder: string) => Promise<T>): Promise<T> {
  const folder = await mkdtemp(join(tmpdir(), "ssoctl-"));
  try {
    return await use(folder);
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}

/** The chart of this very version, unless the caller names another. */
export function chartOf(chart?: string, chartVersion?: string) {
  if (chart?.startsWith("-") || chartVersion?.startsWith("-"))
    throw new Stop(EXIT.usage, ["A chart or its version cannot start with -"]);
  if (chart) return { chart, ...(chartVersion ? { chartVersion } : {}) };
  if (!RELEASED_CHART)
    throw new Stop(EXIT.usage, ["This program was not released, so name the chart with --chart"]);
  return { chart: RELEASED_CHART, chartVersion: chartVersion ?? VERSION };
}
const source = ({ chart, chartVersion }: Pick<Release, "chart" | "chartVersion">) => [
  chart,
  ...(chartVersion ? ["--version", chartVersion] : []),
];
const fileArguments = ({ folder, files }: Installation, without: string[] = []) =>
  files
    .filter(({ name }) => !without.includes(name))
    .flatMap(({ name }) => ["-f", join(resolve(folder), name)]);

export async function chartFacts(release: Release) {
  const facts = Bun.YAML.parse(await must("helm", ["show", "chart", ...source(release)])) as {
    version?: unknown;
    kubeVersion?: unknown;
  };
  return { version: String(facts.version), kubeVersion: String(facts.kubeVersion ?? "*") };
}

const split = (text: string) =>
  text
    .split(/^---$/m)
    .map((part) => Bun.YAML.parse(part) as Resource | null)
    .filter((resource) => resource !== null);

/** Helm merges, in a chart without rules, so that unfinished settings can be shown too. */
export async function mergedValues(
  release: Release,
  installation: Installation,
): Promise<Record<string, unknown>> {
  const defaults = await must("helm", ["show", "values", ...source(release)]);
  return withFolder(async (folder) => {
    await Bun.write(join(folder, "Chart.yaml"), "apiVersion: v2\nname: values\nversion: 0.0.0\n");
    await Bun.write(join(folder, "values.yaml"), defaults);
    await Bun.write(
      join(folder, "templates/values.yaml"),
      "apiVersion: v1\nkind: ConfigMap\nmetadata: { name: values }\ndata:\n  values: {{ .Values | toJson | quote }}\n",
    );
    const merged = await run("helm", [
      ...["template", "values", folder, ...fileArguments(installation)],
    ]);
    if (merged.code !== 0)
      throw new Stop(EXIT.wrong, ["Helm cannot read the files:", ...quoted(merged.stderr)]);
    const values = JSON.parse(split(merged.stdout)[0]?.data?.values ?? "{}") as Record<
      string,
      unknown
    >;
    // Helm adds it.
    if (Bun.deepEquals(values.global, {})) delete values.global;
    return values;
  });
}

/** Helm repeats each value that breaks a rule, and that may be a secret in the wrong place. */
export const helmSaid = (stderr: string): string[] =>
  quoted(
    stderr
      .replace(/^level=INFO.*\n/gm, "")
      .replace(/(at '(?:\\'|[^'])*': )(?!''|"")\S.*(?= does not match pattern )/g, "$1this value"),
  );

/** Everything the chart would send to the cluster, or what the chart says is wrong. */
export async function render(
  release: Release,
  installation: Installation,
  without: string[] = [],
): Promise<{ resources: Resource[] } | { refused: string[] }> {
  const { code, stdout, stderr } = await run("helm", [
    ...["template", release.name, ...source(release), "-n", release.namespace],
    ...fileArguments(installation, without),
  ]);
  if (code !== 0) return { refused: helmSaid(stderr) };
  return { resources: split(stdout) };
}
export async function mustRender(...of: Parameters<typeof render>): Promise<Resource[]> {
  const made = await render(...of);
  if ("refused" in made)
    throw new Stop(EXIT.wrong, ["The chart refuses these settings:", ...made.refused]);
  return made.resources;
}
export function configMap(resources: Resource[], name: string): Record<string, string> {
  const found = resources.find((r) => r.kind === "ConfigMap" && r.metadata.name === name)?.data;
  if (!found)
    throw new Stop(EXIT.wrong, [`This chart has no ConfigMap ${name}. Is it the right one?`]);
  return found;
}
