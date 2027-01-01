import { join } from "node:path";

/** Written in by scripts/build-ssoctl.ts. Program, chart and image are released together. */
declare const SSOCTL_VERSION: string | undefined;
declare const SSOCTL_CHART: string | undefined;

const DEVELOPMENT = "0.0.0";
/** The image has a file with its version. */
async function versionOfImage(): Promise<string> {
  const file = Bun.file(join(import.meta.dir, "../../../version"));
  return (await file.exists()) ? (await file.text()).trim() : DEVELOPMENT;
}
export const VERSION: string =
  typeof SSOCTL_VERSION === "string" ? SSOCTL_VERSION : await versionOfImage();
/** Where the chart of this release is. Unknown to a program that was not released. */
export const RELEASED_CHART: string | undefined =
  typeof SSOCTL_CHART === "string" && SSOCTL_CHART !== "" ? SSOCTL_CHART : undefined;
