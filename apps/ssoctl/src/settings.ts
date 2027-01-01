import { join } from "node:path";
import {
  checkSettings,
  decodeLogo,
  isOwnVersion,
  type Settings,
} from "../../iam/src/check-settings.ts";
import { readCatalog } from "../../iam/src/policy-catalog.ts";
import { readPolicies } from "../../iam/src/policy-package.ts";
import { brandingIsCurrent } from "./branding.ts";
import {
  chartFacts,
  configMap,
  mergedValues,
  type Release,
  type Resource,
  render,
  withFolder,
} from "./chart.ts";
import { writeInto } from "./files.ts";
import { cannotTell, type Finding, fine, wrong } from "./findings.ts";
import { dotted, type Installation, leaves, readInstallation } from "./folder.ts";
import { policiesAreCurrent } from "./policy.ts";
import { find } from "./programs.ts";
import { looksSecret } from "./secret-values.ts";
import { VERSION } from "./version.ts";

export type { Settings };

interface Values {
  stopped?: boolean;
  hosts?: { confirmChange?: string[] };
  confirmForget?: string[];
  applications?: Record<string, { confirmReturn?: boolean }>;
  policies?: { recovery?: boolean; dropOwn?: boolean };
  branding?: { logo?: { data?: string }; logoDark?: { data?: string } };
}
export interface Checked {
  findings: Finding[];
  /** What the chart makes of it. Missing if it refuses, or without Helm. */
  resources?: Resource[];
  values?: Record<string, unknown>;
  /** The version of the chart. */
  chart?: string;
}

/** Everything about the settings that can be known, with or without what is installed. */
export async function checkInstallation(
  release: Release,
  folder: string,
  profile: string | undefined,
  installed: Settings | null,
): Promise<Checked> {
  const installation = await readInstallation(folder, profile);
  const findings = [...installation.findings];
  // A broken file would only make Helm say the same again, less clearly.
  if (findings.some(({ blocks }) => blocks)) return { findings };
  findings.push(fine("Files", `${installation.files.length} read, and nothing is given twice`));
  if (!find("helm")) {
    findings.push(cannotTell("Settings", "helm was not found, so nothing is known about them"));
    return { findings };
  }
  const values = await mergedValues(release, installation);
  const { policies, hosts, stopped, branding, applications = {} } = values as Values;
  const emergency = Boolean(policies?.recovery || stopped);
  findings.push(...(await generated(release, installation, emergency)), ...secretLooking(values));
  const { version: chart } = await chartFacts(release);
  findings.push(sameVersion("chart", chart));
  const made = await render(release, installation);
  if ("refused" in made) {
    findings.push(wrong("Settings", "the chart refuses them", { details: made.refused }));
    return { findings, values, chart };
  }
  const { resources } = made;
  const config = configMap(resources, `${release.name}-config`);
  const iam = JSON.parse(config["iam.json"] ?? "null");
  const version = String(iam?.policyVersion);
  const logo = branding?.logo?.data;
  const logoDark = branding?.logoDark?.data;
  const problems = checkSettings(
    {
      iam,
      applications: JSON.parse(config["applications.json"] ?? "null"),
      ...(policies?.dropOwn ? {} : { policies: { version, own: isOwnVersion(version) } }),
      ...(logo === undefined ? {} : { logo: decodeLogo(logo) }),
      ...(logoDark === undefined ? {} : { logoDark: decodeLogo(logoDark) }),
    },
    installed,
    {
      emergency,
      confirmForget: (values as Values).confirmForget ?? [],
      confirmReturn: Object.keys(applications).filter((id) => applications[id]?.confirmReturn),
      ...(hosts?.confirmChange ? { confirmChange: hosts.confirmChange } : {}),
    },
  );
  for (const { level, where, message } of problems)
    findings.push(wrong("Settings", `${where}: ${message}`, { blocks: level === "wrong" }));
  if (!problems.some(({ level }) => level === "wrong"))
    findings.push(
      fine("Settings", "the services would start with them", {
        unproven: installed
          ? "that the addresses of your applications are the right ones"
          : "how they differ from what is installed. ssoctl preflight compares that",
      }),
    );
  findings.push(await checkPolicies(release, resources, config["applications.json"] ?? "[]"));
  return { findings, resources, values, chart };
}

/** Reading goes on with another version. Changing something does not. */
export const sameVersion = (what: string, version: string): Finding =>
  version === VERSION
    ? fine("Version", `the ${what} has the version of this program, ${VERSION}`)
    : wrong("Version", `the ${what} is ${version}, and this program is ${VERSION}. Use the same`, {
        blocks: false,
      });

/** The database goes only forward. */
export const goingBack = (installed: string, wanted: string | undefined): Finding | null =>
  wanted !== undefined &&
  /^\d+\.\d+\.\d+/.test(installed) &&
  /^\d+\.\d+\.\d+/.test(wanted) &&
  Bun.semver.order(wanted, installed) < 0
    ? wrong(
        "Version",
        `${installed} is installed, and ${wanted} is earlier. Going back is not supported, because the earlier one doesn't know the newer tables. Correct what is wrong in a later version, or read docs/deployment/upgrade.md#roll-back`,
      )
    : null;

async function generated(
  release: Release,
  installation: Installation,
  emergency: boolean,
): Promise<Finding[]> {
  const found = await Promise.all([
    policiesAreCurrent(release, installation),
    brandingIsCurrent(installation),
  ]);
  // Neither may stand between an owner and a recovery.
  return found.flat().map((one) => ({ ...one, blocks: one.blocks && !emergency }));
}

async function checkPolicies(
  release: Release,
  resources: Resource[],
  applications: string,
): Promise<Finding> {
  const files = configMap(resources, `${release.name}-policies`);
  return withFolder(async (folder) => {
    const catalog = join(folder, "applications.json");
    await Bun.write(catalog, applications);
    const policies = join(folder, "policies");
    try {
      await writeInto(policies, files);
      const { revision, uncovered } = await readPolicies(policies, await readCatalog(catalog));
      const nobody = uncovered.length > 0 ? `. No policy covers ${uncovered.join(", ")}` : "";
      return fine("Policies", `${revision}${nobody}`, {
        unproven: "that they allow the right people. ssoctl policy test runs your own tests",
      });
    } catch (error) {
      return wrong("Policies", (error as Error).message);
    }
  });
}

const secretLooking = (values: object): Finding[] =>
  [...leaves(values)]
    .filter(([path, value]) => looksSecret(path, value))
    .map(([path]) =>
      wrong("Secrets", `${dotted(path)} looks like a secret. Everything here can be read by many`, {
        blocks: false,
      }),
    );
