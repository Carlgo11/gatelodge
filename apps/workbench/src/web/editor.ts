/// <reference lib="dom" />
import type { Condition, Operator, Selector, Value } from "../../../iam/src/selectors.ts";
import type { Node as Part, Rule } from "../rules.ts";
import { button, el, field, select } from "./dom.ts";

// One rule in a dialog. It changes its own copy, and only the whole rule goes to the server.

const OPERATIONS: Record<Selector["kind"], Partial<Record<Operator, string>>> = {
  text: { is: "is", oneOf: "is one of", isNot: "is not", noneOf: "is not one of" },
  number: {
    is: "is",
    less: "is less than",
    atMost: "is at most",
    more: "is more than",
    atLeast: "is at least",
    between: "is between",
  },
  boolean: { is: "is" },
  texts: {
    containsAny: "contains any of",
    containsAll: "contains all of",
    containsNone: "contains none of",
  },
  weekday: { oneOf: "is one of" },
  time: { between: "is between" },
  age: { within: "is within" },
  proof: { is: "is required" },
};
export const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
export const clock = (minutes: number) =>
  [Math.floor(minutes / 60) % 24, minutes % 60]
    .map((one) => String(one).padStart(2, "0"))
    .join(":");
export const minutes = (time: string) => {
  const [hour = 0, minute = 0] = time.split(":").map(Number);
  return hour * 60 + minute;
};
const DEEPEST = 3;
const DAY = 24 * 60;

const usual = ({ kind, values }: Selector): Value[] => {
  const [known] = Object.keys(values ?? {});
  const first: Record<Selector["kind"], Value[]> = {
    text: known ? [known] : [],
    texts: [],
    number: [0],
    boolean: [true],
    weekday: [1, 2, 3, 4, 5],
    time: [7 * 60, 18 * 60],
    age: ["5m"],
    proof: [true],
  };
  return first[kind];
};
const conditionFor = (selector: Selector): Part => ({
  type: "condition",
  condition: {
    selector: selector.id,
    operator: Object.keys(OPERATIONS[selector.kind])[0] as Operator,
    values: usual(selector),
  },
});

/** Several texts, each of which can be taken away again. */
export function chips(
  values: string[],
  known: Record<string, string>,
  change: (values: string[]) => void,
  label: string,
): HTMLElement {
  const list = el("ul", { class: "chips" });
  const options = el("datalist", { id: `known-${crypto.randomUUID()}` });
  for (const [value, text] of Object.entries(known)) options.append(new Option(text, value));
  const input = el("input", {
    "aria-label": `${label}, add a value`,
    placeholder: "Add a value",
    list: options.id,
    autocomplete: "off",
    keydown: (event) => {
      if ((event as KeyboardEvent).key !== "Enter") return;
      event.preventDefault();
      add();
    },
  });
  const show = () => {
    list.replaceChildren(
      ...values.map((value) =>
        el(
          "li",
          {},
          Object.hasOwn(known, value) ? known[value] : value,
          button(
            "×",
            "quiet",
            () => set(values.filter((one) => one !== value)),
            `Remove ${Object.hasOwn(known, value) ? known[value] : value}`,
          ),
        ),
      ),
    );
  };
  const set = (next: string[]) => {
    values = next;
    change(values);
    show();
    input.focus();
  };
  const add = () => {
    const value = input.value.trim();
    input.value = "";
    if (value && !values.includes(value)) set([...values, value]);
  };
  show();
  // What was typed and not added would otherwise be lost without a word.
  input.addEventListener("change", add);
  return el("div", { class: "values" }, list, input, options);
}

function valueInput(
  condition: Condition,
  { kind, name, values: known = {} }: Selector,
): HTMLElement {
  const label = `${name}, value`;
  const number = (at: number) => {
    const input = el("input", {
      type: "number",
      step: "1",
      value: String(condition.values[at] ?? ""),
      "aria-label": at === 0 ? label : `${name}, highest value`,
      input: () => {
        condition.values[at] = input.valueAsNumber;
      },
    });
    return input;
  };
  const time = (at: number) => {
    const input = el("input", {
      type: "time",
      value: clock(Number(condition.values[at])),
      "aria-label": at === 0 ? `${name}, from` : `${name}, to`,
      input: () => {
        // An empty field is no time. Saving asks for one then.
        const entered = input.value === "" ? Number.NaN : minutes(input.value);
        // Midnight is the end of the day where something ends.
        condition.values[at] = at === 1 && entered === 0 ? DAY : entered;
      },
    });
    return input;
  };
  switch (kind) {
    case "proof":
      return el("span", {});
    case "boolean":
      return select(
        [
          ["true", "yes"],
          ["false", "no"],
        ],
        String(condition.values[0]),
        (value) => {
          condition.values = [value === "true"];
        },
        label,
      );
    case "number":
      return condition.operator === "between"
        ? el("span", { class: "values" }, number(0), " and ", number(1))
        : number(0);
    case "time":
      return el("span", { class: "values" }, time(0), " and ", time(1));
    case "weekday":
      return el(
        "span",
        { class: "values" },
        ...DAYS.map((day, at) => {
          const box = el("input", {
            type: "checkbox",
            checked: condition.values.includes(at + 1),
            change: () => {
              const rest = condition.values.filter((one) => one !== at + 1);
              condition.values = (box.checked ? [...rest, at + 1] : rest).sort();
            },
          });
          return el("label", { class: "day" }, box, day.slice(0, 3));
        }),
      );
    case "age": {
      const [, count = "5", unit = "m"] = /^(\d+)([smh])$/.exec(String(condition.values[0])) ?? [];
      const input = el("input", {
        type: "number",
        min: "1",
        max: "9999",
        value: count,
        "aria-label": label,
        input: () => set(),
      });
      const units = select(
        [
          ["s", "seconds"],
          ["m", "minutes"],
          ["h", "hours"],
        ],
        unit,
        () => set(),
        `${name}, unit`,
      );
      const set = () => {
        condition.values = [`${input.value}${units.value}`];
      };
      return el("span", { class: "values" }, input, units);
    }
  }
  if (condition.operator !== "is" && condition.operator !== "isNot")
    return chips(
      condition.values.map(String),
      known,
      (values) => {
        condition.values = values;
      },
      name,
    );
  const options = el("datalist", { id: `known-${crypto.randomUUID()}` });
  for (const [value, text] of Object.entries(known)) options.append(new Option(text, value));
  const input = el("input", {
    value: String(condition.values[0] ?? ""),
    "aria-label": label,
    list: options.id,
    autocomplete: "off",
    input: () => {
      condition.values = [input.value.trim()];
    },
  });
  return el("span", { class: "values" }, input, options);
}

interface Choices {
  selectors: readonly Selector[];
  applications: string[];
  /** Keys of an application, for the kind that the rule is about. */
  keys: (application: string) => string[];
}
export function ruleEditor(rule: Rule, { selectors, applications, keys }: Choices): HTMLElement {
  const root = el("div", { class: "editor" });
  /** Shows everything again, and puts the focus where the work goes on. */
  const show = (focus?: string) => {
    root.replaceChildren(
      placeEditor(),
      el("h3", {}, "All of these have to hold"),
      partsEditor(rule.when, 0, "c"),
    );
    if (focus)
      (
        root.querySelector<HTMLElement>(`[data-at="${focus}"]`) ??
        root.querySelector<HTMLElement>("select")
      )?.focus();
  };
  const placeEditor = () => {
    const { applications: chosen, keys: some } = rule.place;
    const how = chosen ? (chosen.not ? "except" : "some") : "every";
    const place = select(
      [
        ["every", "Every application"],
        ["some", "Some applications"],
        ["except", "All except some"],
      ],
      how,
      (value) => {
        rule.place =
          value === "every"
            ? {}
            : { applications: { not: value === "except", values: chosen?.values ?? [] } };
        show("place");
      },
    );
    place.dataset.at = "place";
    const boxes = (all: string[], now: string[], change: (values: string[]) => void) =>
      el(
        "span",
        { class: "values" },
        ...[...new Set([...all, ...now])].map((value) => {
          const box = el("input", {
            type: "checkbox",
            checked: now.includes(value),
            change: () =>
              change(box.checked ? [...now, value] : now.filter((one) => one !== value)),
          });
          box.dataset.at = `box-${value}`;
          return el("label", { class: "day" }, box, value);
        }),
      );
    const [only = ""] = chosen?.values ?? [];
    const canHaveKeys =
      chosen && !chosen.not && chosen.values.length === 1 && keys(only).length > 0;
    return el(
      "div",
      { class: "place" },
      field("Where it applies", place),
      chosen &&
        boxes(applications, chosen.values, (values) => {
          const added = values.find((one) => !chosen.values.includes(one));
          const gone = chosen.values.find((one) => !values.includes(one));
          rule.place = { applications: { ...chosen, values } };
          show(`box-${added ?? gone}`);
        }),
      canHaveKeys &&
        el(
          "div",
          {},
          el("p", {}, "Only these resources. Without a choice, all of them."),
          boxes(keys(only), some ?? [], (values) => {
            const last = values.at(-1) ?? some?.[0];
            rule.place = { applications: chosen, ...(values.length > 0 ? { keys: values } : {}) };
            show(`box-${last}`);
          }),
        ),
    );
  };
  const partsEditor = (parts: Part[], depth: number, at: string): HTMLElement => {
    const [first] = selectors;
    return el(
      "div",
      { class: "parts" },
      el("ul", {}, ...parts.map((part, i) => partEditor(part, parts, i, depth, `${at}-${i}`))),
      button("Add condition", "link", () => {
        if (!first) return;
        parts.push(conditionFor(first));
        show(`${at}-${parts.length - 1}`);
      }),
      depth < DEEPEST &&
        button(depth % 2 === 0 ? "Add alternatives" : "Add a group", "link", () => {
          if (!first) return;
          parts.push({
            type: depth % 2 === 0 ? "any" : "all",
            of: [conditionFor(first), conditionFor(first)],
          });
          show(`${at}-${parts.length - 1}-0`);
        }),
    );
  };
  const partEditor = (
    part: Part,
    parts: Part[],
    i: number,
    depth: number,
    at: string,
  ): HTMLElement => {
    const remove = (what: string) =>
      button(
        "Remove",
        "quiet",
        () => {
          parts.splice(i, 1);
          show(at.replace(/-\d+$/, `-${Math.max(0, i - 1)}`));
        },
        `Remove ${what}`,
      );
    if (part.type === "source")
      return el(
        "li",
        { class: "condition" },
        el("code", {}, part.expression),
        el("small", {}, "Can only be kept or removed here"),
        remove("the expression"),
      );
    if (part.type !== "condition")
      return el(
        "li",
        { class: "group" },
        el(
          "div",
          { class: "head" },
          el("strong", {}, part.type === "any" ? "Any of these" : "All of these"),
          remove("the group"),
        ),
        partsEditor(part.of, depth + 1, at),
      );
    const { condition } = part;
    const selector = selectors.find(({ id }) => id === condition.selector);
    const choices = selectors.map(({ id, name }) => [id, name] as const);
    const about = select(
      selector
        ? choices
        : [[condition.selector, `${condition.selector} (not in the catalog)`], ...choices],
      condition.selector,
      (id) => {
        const next = selectors.find((one) => one.id === id);
        if (next) parts[i] = conditionFor(next);
        show(at);
      },
      "What it is about",
    );
    about.dataset.at = at;
    if (!selector)
      return el(
        "li",
        { class: "condition" },
        about,
        el("small", {}, "Nothing supplies this any more"),
        remove(condition.selector),
      );
    const names = Object.entries(OPERATIONS[selector.kind]);
    const operator = select(
      names,
      condition.operator,
      (value) => {
        const was = condition.values;
        condition.operator = value as Operator;
        if (selector.kind === "number")
          condition.values =
            value === "between" ? [was[0] ?? 0, was[1] ?? was[0] ?? 0] : was.slice(0, 1);
        if (selector.kind === "text" && (value === "is" || value === "isNot"))
          condition.values = was.slice(0, 1);
        show(`${at}-operator`);
      },
      `${selector.name}, comparison`,
    );
    operator.dataset.at = `${at}-operator`;
    const hints = [
      selector.hint,
      ["isNot", "noneOf"].includes(condition.operator) && "If it is unknown: refused",
      condition.operator === "containsNone" && "If it is unknown: refused. An empty list passes",
    ].filter(Boolean);
    return el(
      "li",
      { class: "condition" },
      about,
      names.length > 1 ? operator : el("span", {}, names[0]?.[1]),
      valueInput(condition, selector),
      remove(selector.name),
      hints.length > 0 && el("small", {}, hints.join(". ")),
    );
  };
  show();
  return root;
}
/** A rule to start from. */
export const newRule = (selectors: readonly Selector[]): Rule => ({
  place: {},
  when: selectors[0] ? [conditionFor(selectors[0])] : [],
});
