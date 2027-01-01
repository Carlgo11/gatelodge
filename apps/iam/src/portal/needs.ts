import { html } from "hono/html";
import type { PolicyRight } from "../directory.ts";
import type { NoPolicies, PolicyReport } from "../policies.ts";
import { type Need, needsOf, type Target } from "../requirements.ts";
import type { Content } from "../web/shell.ts";

/** The list of policies, with only what can apply to this. */
export const policiesAt = (target: Target) => `/policies?${new URLSearchParams({ ...target })}`;
export const sourceAt = (file: string, text = file) =>
  html`<a href="/policies/source?${new URLSearchParams({ file })}">${text}</a>`;
const eachOf = (parts: Content[], between: string) =>
  parts.map((part, i) => html`${i > 0 ? between : ""}${part}`);

type Check = Extract<Need, { type: "check" }>;
const caveat = ({ never, notAtSignIn }: Check) =>
  never
    ? html` <span class="never">(never true here: ${never})</span>`
    : notAtSignIn
      ? html` <span class="never">(signing in does not meet this)</span>`
      : "";
const say = (check: Check) =>
  html`${check.words ?? html`<code>${check.expression}</code> ${sourceAt(check.file, "As written")}`}${caveat(check)}`;

const isImpossible = (need: Need): boolean =>
  need.type === "check"
    ? need.never !== undefined
    : need.type === "all"
      ? need.of.some(isImpossible)
      : need.of.every(isImpossible);
const hasWords = (need: Need): boolean =>
  need.type === "check" ? need.words !== null : need.of.every(hasWords);
const partsOf = (need: Need) => (need.type === "all" ? need.of : [need]);
const linked = (text: string, details?: string) =>
  details ? html`<a href="${details}">${text}</a>` : text;
const wordless = (of: Need[]) => (of.every(hasWords) ? "" : ", not all of them in words");
/** Alternatives are only counted. So this says what a reader would find out too late. */
const counted = (of: Need[], details?: string) => {
  const out = of.filter(isImpossible).length;
  return html`${linked(`one of ${of.length} alternatives`, details)}${wordless(of)}${out > 0 ? html` <span class="never">(${out === of.length ? "none" : `${out}`} of them ${out === of.length ? "ever" : "never"} possible here)</span>` : ""}`;
};
/** So that a page with many rights stays short, however long a policy is. */
const SHOWN = 3;
const LONG = 160;
const isLong = ({ words, expression }: Check) => (words ?? expression).length > LONG;
/** In a line. `details` is where all of it is. Without it, that is right below. */
export function gist(
  need: Need,
  { details, zone, brief }: { details?: string; zone?: string; brief?: boolean } = {},
) {
  const parts = partsOf(need);
  const shown = parts.slice(0, SHOWN);
  const more = parts.slice(SHOWN);
  const lastTime = shown.findLastIndex(
    (part) => part.type === "check" && part.clock && !isLong(part),
  );
  const said = shown.map((part, i) =>
    part.type !== "check"
      ? counted(part.of, details)
      : part.words === null && (brief || isLong(part))
        ? html`a condition without words, ${sourceAt(part.file, "as written")}${caveat(part)}`
        : isLong(part)
          ? html`${linked("a long condition", details)}${caveat(part)}`
          : html`${say(part)}${zone && i === lastTime ? ` (${zone})` : ""}`,
  );
  const out = more.filter(isImpossible).length;
  if (more.length > 0)
    said.push(
      html`${linked(`and ${more.length} more`, details)}${wordless(more)}${out > 0 ? html` <span class="never">(${out} of them never true here)</span>` : ""}`,
    );
  return html`${eachOf(said, " · ")}`;
}
/** Whether a line says less than there is. */
export const isCut = (of: Need[]) =>
  of.length > SHOWN || of.some((need) => need.type !== "check" || isLong(need));

const GROUPS = { all: ["all of", "and"], any: ["any of", "or"] } as const;
/** Groups are told apart by their words. Lists have no bullets, which makes some browsers forget them. */
const listed = (type: "all" | "any", of: Need[]): Content =>
  html`<ul class="logic" role="list" data-group="${type}">${of.map(
    (part, i) =>
      html`<li>${i > 0 ? html`<b>${GROUPS[type][1]}</b> ` : ""}${part.type === "check" ? say(part) : html`<b>${GROUPS[part.type][0]}</b>${listed(part.type, part.of)}`}</li>`,
  )}</ul>`;
export const tree = (need: Need) => listed("all", partsOf(need));
const checksIn = (need: Need): Check[] =>
  need.type === "check" ? [need] : need.of.flatMap(checksIn);
/** Below a tree, because its lines do not name the zone. */
export const timesIn = (need: Need, zone: string) =>
  checksIn(need).some(({ clock }) => clock) ? `Times are in ${zone}. ` : "";
/** More than this is only on the page of the policies. */
const MANY = 12;
const isMany = (need: Need) => {
  const checks = checksIn(need);
  return checks.length > MANY || checks.some(isLong);
};

/** Null on the login site, and while the policy files are wrong. */
export const reportOf = ({ policies }: { policies?: PolicyReport | NoPolicies }) =>
  policies && !("problem" in policies) ? policies : null;
const cannotSay = (files: string[]) =>
  html`${
    files.length > SHOWN
      ? html`<a href="/policies">${files.length} files</a>`
      : eachOf(
          files.map((file) => sourceAt(file)),
          ", ",
        )
  } can't be shown in words`;
/**
 * What the policies ask for besides the grant. It never says that someone gets in, because other
 * things count too. Empty if only the grant is needed, or if there is nothing to go by.
 */
export function alsoNeeds(
  shell: Parameters<typeof reportOf>[0],
  target: Required<Target>,
  { whole = false, id }: { whole?: boolean; id?: string } = {},
): Content | "" {
  const report = reportOf(shell);
  if (!report) return "";
  const { needs, unread } = needsOf(report, target);
  if (needs === "nothing") return "";
  const more = unread.length > 0 ? html`${cannotSay(unread)} and may give another way.` : "";
  const said = () => {
    if (needs === "refused")
      return unread.length > 0
        ? html`<b>Not known.</b> No other policy gives this. ${more}`
        : html`<b class="never">Always refused by the policies</b>`;
    const zone = report.timeZone;
    if (!whole || isMany(needs) || partsOf(needs).every(({ type }) => type === "check"))
      return html`<b>Also needs</b> ${gist(needs, { details: policiesAt(target), zone, brief: !whole })}${more ? html`. ${more}` : ""}`;
    return html`<b>Also needs</b>${tree(needs)}${timesIn(needs, zone)}${more}`;
  };
  return html`<div class="also" ${id ? html`id="${id}"` : ""}>${said()}</div>`;
}

export const LIMITS = "policies limit some of it";
/** Whether the grant is not enough for one of these. For many groups with the same rights. */
export function limiting(shell: Parameters<typeof reportOf>[0]) {
  const report = reportOf(shell);
  const known = new Map<string, boolean>();
  return (rights: PolicyRight[]): boolean =>
    report !== null &&
    rights.some(({ clientId: application, kind, key, action }) => {
      const about = JSON.stringify([application, kind, key, action]);
      const isLimited =
        known.get(about) ?? needsOf(report, { application, kind, key, action }).needs !== "nothing";
      known.set(about, isLimited);
      return isLimited;
    });
}
