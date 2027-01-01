import { type ConditionView, explainMatch, type Reading } from "../../iam/src/explain.ts";
import type { Match } from "../../iam/src/policy-format.ts";
import { type Condition, type Selector, writeCondition } from "../../iam/src/selectors.ts";

// What the page shows of a policy, and how it is written. One Cerbos rule holds everything about one
// action: the grant, and then one part for each rule of the page. So all of them have to hold, and
// one more never allows more. In Cerbos alone any rule that allows would be enough.

/** Which requests a rule is about. Without applications, all of them. */
export interface Place {
  applications?: { not: boolean; values: string[] };
  /** Keys of resources. Only with one application, because they are unique only there. */
  keys?: string[];
}
export type Node =
  | { type: "all" | "any"; of: Node[] }
  | { type: "condition"; condition: Condition }
  /** Nothing here understands it. It stays as it is written. */
  | { type: "source"; expression: string };
export interface Rule {
  place: Place;
  /** All of them have to hold. */
  when: Node[];
}

const R = "request.resource.attr";
const text = (value: string) => `"${value}"`;
export const grantFor = (action: string): Match => ({
  expr: `${text(action)} in request.principal.attr.actionsHere`,
});
const all = (of: Match[]): Match => (of.length === 1 ? (of[0] as Match) : { all: { of } });

export function matchOf(node: Node, selectors: readonly Selector[]): Match {
  if (node.type === "source") return { expr: node.expression };
  if (node.type !== "condition") {
    const of = node.of.map((one) => matchOf(one, selectors));
    if (of.length === 0) throw new Error("A group needs a condition");
    return node.type === "all" ? all(of) : of.length === 1 ? (of[0] as Match) : { any: { of } };
  }
  const selector = selectors.find(({ id }) => id === node.condition.selector);
  if (!selector) throw new Error(`Nothing supplies ${node.condition.selector} any more`);
  return { expr: writeCondition(selector, node.condition) };
}
/** True wherever the rule is not about a request. */
function elsewhere({ applications, keys }: Place): Match[] {
  if (!applications) return [];
  const { not, values } = applications;
  if (values.length === 0) throw new Error("Choose an application");
  if (not) return [{ expr: `${R}.application in [${values.map(text).join(", ")}]` }];
  const others = all(values.map((value) => ({ expr: `${R}.application != ${text(value)}` })));
  if (!keys) return [others];
  const [application = ""] = values;
  if (values.length !== 1 || keys.length === 0)
    throw new Error("Choose one application before its resources");
  const here = { expr: `${R}.application == ${text(application)}` };
  return [
    others,
    { all: { of: [here, ...keys.map((key) => ({ expr: `${R}.key != ${text(key)}` }))] } },
  ];
}
/** The parts of the Cerbos rule, without the grant. */
export const partsOf = (rules: readonly Rule[], selectors: readonly Selector[]): Match[] =>
  rules.flatMap(({ place, when }) => {
    const conditions = when.map((node) => matchOf(node, selectors));
    if (conditions.length === 0) throw new Error("A rule needs a condition");
    const others = elsewhere(place);
    return others.length === 0 ? conditions : [{ any: { of: [...others, all(conditions)] } }];
  });

/** Equal groups inside each other are one, and a group of one is that one. */
const flat = (type: "all" | "any", view: ConditionView): ConditionView[] =>
  view.type !== "check" && (view.type === type || view.of.length === 1)
    ? view.of.flatMap((part) => flat(type, part))
    : [view];
const nodeOf = (view: ConditionView): Node => {
  if (view.type === "check")
    return view.condition
      ? { type: "condition", condition: view.condition }
      : { type: "source", expression: view.expression };
  const of = flat(view.type, view).map(nodeOf);
  return of.length === 1 ? (of[0] as Node) : { type: view.type, of };
};
/** The values that all of these leave out, or null if one is about something else. */
function leftOut(views: ConditionView[], name: "application" | "key"): string[] | null {
  const values = views.map((view) =>
    view.type === "check" && view.target?.name === name && view.target.not
      ? view.target.values
      : null,
  );
  return values.length > 0 && values.every((one) => one !== null) ? values.flat() : null;
}
function placeOf(view: ConditionView): Rule | null {
  if (view.type !== "any" || view.of.length < 2) return null;
  const [first, ...rest] = view.of as [ConditionView, ...ConditionView[]];
  const last = rest.pop() as ConditionView;
  const when = flat("all", last).map(nodeOf);
  if (first.type === "check" && first.target?.name === "application" && !first.target.not)
    return rest.length === 0
      ? { place: { applications: { not: true, values: first.target.values } }, when }
      : null;
  const values = leftOut(flat("all", first), "application");
  if (!values) return null;
  const applications = { not: false, values };
  const [second, more] = rest;
  if (!second) return { place: { applications }, when };
  const [here, ...others] = flat("all", second);
  const keys = leftOut(others, "key");
  const isHere =
    here?.type === "check" &&
    here.target?.name === "application" &&
    !here.target.not &&
    Bun.deepEquals(here.target.values, values);
  return isHere && keys && values.length === 1 && !more
    ? { place: { applications, keys }, when }
    : null;
}

/** The rules of the page, or why it can't show them. */
export function rulesOf(view: ConditionView | null, action: string): Rule[] | { locked: string } {
  if (!view) return { locked: "It does not ask for the grant" };
  const parts = flat("all", view);
  const isGrant = (part: ConditionView) => part.type === "check" && part.grant === action;
  if (parts.filter(isGrant).length !== 1) return { locked: "It does not ask for the grant once" };
  const everywhere: Node[] = [];
  const rules: Rule[] = [];
  for (const part of parts) {
    if (isGrant(part)) continue;
    const rule = placeOf(part);
    if (rule) rules.push(rule);
    else everywhere.push(nodeOf(part));
  }
  return [...(everywhere.length > 0 ? [{ place: {}, when: everywhere }] : []), ...rules];
}

/** Equal for conditions that are read the same, however they are written. */
export function meaningOf(match: Match, about: Reading): string {
  const plain = (view: ConditionView): unknown => {
    if (view.type !== "check") {
      const of = flat(view.type, view).map(plain);
      return of.length === 1 ? of[0] : [view.type, ...of];
    }
    return view.condition ?? view.target ?? view.grant ?? { expression: view.expression };
  };
  return JSON.stringify(plain(explainMatch(match, about)));
}
