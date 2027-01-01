import { html } from "hono/html";
import type { ConditionView, RuleView } from "../explain.ts";
import { defused } from "../plain.ts";
import type { NoPolicies, PolicyReport } from "../policies.ts";
import type { PastStart } from "../policy-history.ts";
import { explained, type Line, linesOf, noted, ruleFor, type Target } from "../requirements.ts";
import { Refused } from "../runtime.ts";
import type { Selector } from "../selectors.ts";
import { type Content, fact, when } from "../web/shell.ts";
import { highlighted } from "./highlight.ts";
import { icon, portalPage, type Signed } from "./layout.ts";
import { gist, isCut, sourceAt, timesIn, tree } from "./needs.ts";
import { none, tools } from "./pages.ts";
import { shortVersion } from "./words.ts";

/** Without a tab, because nothing can be done here. */
const PLACE = { section: "applications", inside: true } as const;
/** For owners who had the portal open already. Nobody can newly open it now. */
const noPoliciesPage = (
  { policies: _, ...shell }: Signed,
  { problem, startedAt }: NoPolicies,
  history: readonly PastStart[] = [],
) =>
  portalPage(
    shell,
    { ...PLACE, title: "Policies" },
    html`<section class="card" aria-labelledby="wrong">
      <h2 id="wrong">Nobody can open an application</h2>
      <p class="none never">The policy files of this service are wrong, so it gives no new access, also not to this portal. Signing in still works.</p>
      <dl class="facts pad">
        ${fact("What is wrong", problem)}
        ${fact("Service started with them", when(startedAt))}
        ${fact("What to do", "Deploy files that work, with their version, and restart the service and the policy service.")}
      </dl>
    </section>${versions(history)}`,
  );
/** What the service was started with. Nothing here was verified, and a version is only ever "answered". */
const versions = (history: readonly PastStart[]) =>
  history.length === 0
    ? ""
    : html`<details class="card versions"><summary>Versions so far</summary><ul role="list">
        ${history.map(
          ({ revision, problem, startedAt, answeredAt }) => html`<li>
            <strong>${revision === null ? "Wrong files" : shortVersion(revision)}</strong>
            <span>From ${when(startedAt)}</span>
            <span>${revision === null ? problem : answeredAt ? html`First answered ${when(answeredAt)}` : "Never answered"}</span></li>`,
        )}</ul></details>`;

const NAME = /^[a-z][a-z0-9_]{0,62}$/;
/** What the catalog accepts. A key can be any text. */
const POSSIBLE = {
  action: NAME,
  key: /^[\s\S]{1,200}$/,
  application: /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/,
  kind: NAME,
};
const CALLED = { action: "action", key: "resource", application: "application", kind: "kind" };
type TargetName = keyof typeof CALLED;
const TARGET_NAMES = Object.keys(CALLED) as TargetName[];
/** What someone looks for, and which parts of it can't be a name. */
export function targetOf(query: (name: TargetName) => string | undefined) {
  const target: Target = {};
  const unusable: TargetName[] = [];
  for (const name of TARGET_NAMES) {
    const value = query(name);
    if (value === undefined) continue;
    if (POSSIBLE[name].test(value)) target[name] = value;
    else unusable.push(name);
  }
  return { target, unusable };
}

/** The applications and resources a line is about. */
function placeOf(names: Line["names"], kind: string): string {
  const said = (wanted: "application" | "key") => {
    const found = names.find(({ name }) => name === wanted);
    if (!found) return "";
    const quoted = found.values.map((value) => `"${value}"`);
    return found.not ? `all but ${quoted.join(" and ")}` : quoted.join(" or ");
  };
  const [application, key] = [said("application"), said("key")];
  const text = key
    ? `${key} in ${application || "every application"}`
    : application
      ? kind === "application"
        ? application
        : `everything in ${application}`
      : `every ${kind === "application" ? "application" : "resource"}`;
  return text.replace(/^./, (first) => first.toUpperCase());
}
const textsIn = (view: ConditionView): string[] =>
  view.type === "check" ? [view.words ?? "", view.expression] : view.of.flatMap(textsIn);

/** One rule, or some of its actions, in a line: what, where, and what it asks for besides the grant. */
function show(
  { actions, never, names, needs }: Line,
  { condition }: RuleView,
  about: { file: string; kind: string; selectors: readonly Selector[]; zone: string },
) {
  const place = never ? "" : placeOf(names, about.kind);
  const of = needs.map((part) => noted(part, about));
  const short = never
    ? html`<span class="never">Never applies</span>`
    : of.length > 0
      ? gist({ type: "all", of }, { zone: about.zone })
      : html`<span class="place">Nothing more</span>`;
  const times = never ? "" : timesIn({ type: "all", of }, about.zone);
  const heads = html`<span>${actions.map((action) => html`<code>${action}</code> `)}</span><span class="place">${place}</span><span class="gist">${short}</span>`;
  const searched = [about.kind, titleOf(about.kind), about.file, place, ...actions];
  if (condition) searched.push(...textsIn(condition));
  return {
    searched: searched.join("\n").toLowerCase(),
    markup: isCut(of)
      ? html`<li><details><summary>${heads}${icon("next")}</summary><div class="spelled">${tree({ type: "all", of })}${times}</div></details></li>`
      : html`<li><div class="flat">${heads}</div></li>`,
  };
}
const titleOf = (kind: string) => (kind === "application" ? "Opening applications" : kind);
const block = (title: string, source: Content, body: Content) =>
  html`<div class="kind"><h2>${title}</h2>${source}</div>${body}`;

/** A longer list than this can be searched. */
const FEW = 12;
/** Only shows. Policies are changed by whoever deploys them, and never from here. */
export function policiesPage(
  shell: Signed & { policies: PolicyReport | NoPolicies },
  target: Target = {},
  search = "",
  unusable: TargetName[] = [],
  history: readonly PastStart[] = [],
) {
  if ("problem" in shell.policies) return noPoliciesPage(shell, shell.policies, history);
  const { revision, uncovered, selectors, answeredAt, timeZone: zone } = shell.policies;
  const files = explained(shell.policies);
  const isTarget = Object.keys(target).length > 0;
  const isPart = search.trim() !== "" || isTarget;
  let shown = 0;
  const blocks = files.map(({ name, view }) => {
    // Always there, because nobody can tell whether it is about what someone looks for.
    if (!view)
      return block(
        name,
        sourceAt(name, "Source"),
        none(html`This file can't be shown in words. It may allow more than the lines here.`),
      );
    if (view.type === "shared")
      return isPart
        ? ""
        : block(`Shared: ${view.name}`, sourceAt(name), none("Definitions that other files use."));
    const { kind, version, rules } = view;
    if (target.kind !== undefined && target.kind !== kind) return "";
    const isOther = version !== revision;
    const found = rules
      .flatMap((rule) => {
        if (isOther && isPart) return [];
        const about = { file: name, kind, selectors, zone };
        const canApply = ({ actions: [first] }: Line, action = target.action ?? first) =>
          !isTarget || ruleFor(kind, rule, action ? { ...target, action } : target) !== false;
        return linesOf(kind, rule)
          .filter((line) => !target.action || line.actions.includes(target.action))
          .filter((line) => canApply(line))
          .map((line) => show(line, rule, about));
      })
      .filter(({ searched }) => searched.includes(search.trim().toLowerCase()));
    shown += found.length;
    if (isPart && found.length === 0 && !isOther) return "";
    return block(
      titleOf(kind),
      sourceAt(name),
      html`${isOther ? html`<p class="none never">These rules are for version ${version}. This service asks for ${revision}, so they never apply.</p>` : ""}
        ${found.length > 0 ? html`<ul role="list">${found.map(({ markup }) => markup)}</ul>` : isPart ? "" : none("No rules.")}`,
    );
  });
  const missing = uncovered.filter((kind) => target.kind === undefined || target.kind === kind);
  const wanted = Object.entries(target).map(
    ([name, value]) => `${CALLED[name as TargetName]} "${defused(value)}"`,
  );
  const isLong =
    files.reduce((n, { view }) => n + (view && "rules" in view ? view.rules.length : 0), 0) > FEW;
  const isUnread = files.some(({ view }) => !view);
  return portalPage(
    shell,
    {
      ...PLACE,
      title: "Policies",
      actions: html`<a class="button quiet" href="/policies/source">${icon("code")}Source</a>`,
    },
    html`${stateOf(
      shell.policies,
      html`<span>${answeredAt ? html`Last answered ${when(answeredAt)}` : "Not answered since the start"}</span>
        ${details(shell.policies)}`,
    )}
      ${missing.length > 0 ? html`<p class="warning">No policy is about ${missing.join(" or ")}. Everything in ${missing.length > 1 ? "them" : "it"} is refused.</p>` : ""}
      ${unusable.length > 0 ? html`<p class="warning">The ${unusable.map((name) => CALLED[name]).join(" and ")} asked for can't be ${unusable.length > 1 ? "names" : "a name"} here, so this shows more than that.</p>` : ""}
      ${wanted.length > 0 ? html`<p class="part">Only what can apply to ${wanted.join(", ")}. <a href="/policies">Show all</a></p>` : isLong || search ? tools("/policies", { search, placeholder: "Search policies" }) : ""}
      <section class="card policies" aria-label="Policies">${blocks}
        ${isPart && shown === 0 ? none(search ? "Nothing matches that." : `No ${isUnread ? "other " : ""}line can apply to this${isUnread ? "." : ", so it is refused."}`) : ""}
      </section>
      <p>Every line also needs a grant, or for this portal an owner. Lines for the same action are alternatives. What no policy allows is refused.</p>${isPart ? "" : versions(history)}`,
  );
}
const stateOf = ({ revision }: PolicyReport, more: Content | string = "") =>
  html`<div class="state"><span class="tag">Read-only</span><span>Expected version <strong>${shortVersion(revision)}</strong></span>${more}</div>`;
const details = ({ digest, startedAt, answeredAt, timeZone }: PolicyReport) =>
  html`<details><summary>Details</summary><dl class="facts">
    ${fact("Digest of the expected files", html`<code class="digest">${digest}</code>`)}
    ${fact("Service started with them", when(startedAt))}
    ${fact("Policy service last answered with this version", answeredAt ? when(answeredAt) : "Not since the start")}
    ${fact("What the policy service loaded", "Not verified")}
    ${fact("Time zone", timeZone)}
  </dl></details>`;

/** One of the files this service has. Nothing else can be asked for. */
export function sourceOf(policies: PolicyReport | NoPolicies, name?: string) {
  const files = "problem" in policies ? [] : policies.files;
  const file = name === undefined ? files[0] : files.find((one) => one.name === name);
  if (!file) throw new Refused("not_found");
  return file;
}
export function sourcePage(shell: Signed & { policies: PolicyReport | NoPolicies }, name?: string) {
  if ("problem" in shell.policies) return noPoliciesPage(shell, shell.policies);
  const chosen = sourceOf(shell.policies, name);
  return portalPage(
    shell,
    {
      ...PLACE,
      title: "Policy source",
      actions: html`<a class="button quiet" href="/policies">In words</a>`,
    },
    html`${stateOf(shell.policies)}
      <div class="sources">
        <ul class="card files" role="list" aria-label="Files">
          ${shell.policies.files.map((file) => html`<li><a href="/policies/source?${new URLSearchParams({ file: file.name })}" ${file === chosen ? html`aria-current="page"` : ""}>${file.name}</a></li>`)}
        </ul>
        <section class="card" aria-labelledby="file">
          <div class="bar"><h2 id="file">${chosen.name}</h2>
            <button type="button" class="button quiet" data-copies="source" hidden>Copy</button>
            <a class="button quiet" href="/policies/source/download?${new URLSearchParams({ file: chosen.name })}">Download</a></div>
          <pre tabindex="0" role="region" aria-label="Source of ${chosen.name}"><code id="source">${highlighted(chosen.text)}</code></pre>
        </section>
      </div>`,
  );
}
/** Quotes and line breaks in a name could add to the header. */
export const attachment = (name: string) =>
  /^\w[\w-]*\.yaml$/.test(name) ? `attachment; filename="${name}"` : "attachment";
