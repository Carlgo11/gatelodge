import type { PolicyReport } from "../src/policies.ts";
import type { Signed } from "../src/portal/layout.ts";
import { SELECTORS } from "../src/selectors.ts";

/** What the tests of the portal's pages have in common. */
export const shell = {
  brand: { name: "Example" },
  csrf: "",
  person: { id: "", name: "Ada Example", email: "ada@example.test" },
  portal: "https://admin.example.test",
  login: "https://login.example.test",
  profile: true,
} as Signed;
export const DIGEST = "54442b8a2cc4d0992606497b745ab73407103b80fa911bd0825760df6af6df6a";
export const REVISION = `office_1_${DIGEST}`;
export const report = (change: Partial<PolicyReport> = {}): PolicyReport => ({
  revision: REVISION,
  digest: DIGEST,
  uncovered: [],
  files: [],
  startedAt: new Date("2026-01-02T03:04:00Z"),
  answeredAt: new Date("2026-01-02T05:06:00Z"),
  timeZone: "Europe/Stockholm",
  selectors: [...SELECTORS, { id: "country.code", kind: "text", name: "country.code" }],
  ...change,
});

export type Match = string | { all: Match[] } | { any: Match[] };
const matchOf = (match: Match): object =>
  typeof match === "string"
    ? { expr: match }
    : Object.fromEntries(
        Object.entries(match).map(([type, of]) => [type, { of: of.map(matchOf) }]),
      );
/** One policy file. Each rule is an action or several, and what it asks for. */
export const file = (
  kind: string,
  rules: [actions: string | string[], match?: Match][],
  { name = `${kind}.yaml`, version = REVISION } = {},
) => ({
  name,
  text: JSON.stringify({
    apiVersion: "api.cerbos.dev/v1",
    resourcePolicy: {
      version,
      resource: kind,
      rules: rules.map(([actions, match]) => ({
        actions: [actions].flat(),
        effect: "EFFECT_ALLOW",
        roles: ["authenticated"],
        ...(match ? { condition: { match: matchOf(match) } } : {}),
      })),
    },
  }),
});
export const UNREAD = { name: "odd.yaml", text: "# nothing" };
export const has = (action: string) => `"${action}" in request.principal.attr.actionsHere`;
export const at = (application: string, key?: string) =>
  `R.attr.application == "${application}"${key ? ` && R.attr.key == "${key}"` : ""}`;
export const PROOF = "request.principal.attr.boundProof == true";
export const COUNTRY = 'P.attr.signals.country.code == "SE"';
export const RISK = "P.attr.signals.risk.score == 3";
export const ODD = 'P.attr.signals.country.code != "SE"';

/** Without the header, which has the account menu. */
export const mainOf = (page: unknown) => /<main.*<\/main>/s.exec(String(page))?.[0] ?? "";
export const textOf = (markup: string) =>
  markup
    .replace(/<[^>]*>/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ")
    .trim();
