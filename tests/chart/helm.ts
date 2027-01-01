import { join } from "node:path";
import { ROOT, run } from "../integration/stack.ts";

export const HELM =
  "alpine/helm:4.3.3@sha256:7a67b35df96f2ebc295072d4748a82853224c8ea70eed5aaddc107482d0589ba";
export const CHART = "/repo/deploy/helm/gatelodge";
export const VALUES = "/repo/tests/chart/values.yaml";

/** Helm in a container. The chart's policies are links, so it needs their folders too. */
export const helmCommand = (docker: string[], args: string[]) => [
  ...["docker", "run", "--rm", ...docker],
  ...["deploy/helm", "policies", "recovery-policies", "tests/chart"].flatMap((path) => [
    "-v",
    `${join(ROOT, path)}:/repo/${path}:ro`,
  ]),
  HELM,
  ...args,
];
export const helm = (...args: string[]) => run(helmCommand(["--network", "none"], args));
