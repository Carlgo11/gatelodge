import { expect, test } from "bun:test";
import { join } from "node:path";
import { type Change, changeDraft, type File, NotChanged, readPage } from "../src/draft.ts";
import type { Node, Rule } from "../src/rules.ts";
import { catalog, makeUp } from "./made-up.ts";

const root = join(import.meta.dir, "../../..");
const example = await Bun.file(join(root, "examples/policies/application.yaml")).text();
const files = (text = example, name = "application.yaml"): File[] => [{ name, text }];
const rulesIn = (given: File[], at = 0) => {
  const block = readPage(given, catalog).blocks[at];
  if (!block || !("rules" in block)) throw new Error(JSON.stringify(block));
  return structuredClone(block.rules);
};
const set = (rules: Rule[], kind = "application", action = "open"): Change => ({
  type: "rules",
  kind,
  action,
  rules,
});
const managed: Node = {
  type: "condition",
  condition: { selector: "device.managed", operator: "is", values: [true] },
};
const password: Node = {
  type: "condition",
  condition: { selector: "signIn.method", operator: "is", values: ["password"] },
};
const demo = { applications: { not: false, values: ["demo"] } };
/** The lines that are gone, and how many are new. */
function difference(before: string, after: string) {
  const [old, now] = [before.split("\n"), after.split("\n")];
  const gone = old.filter((line) => !now.includes(line));
  return { gone, added: now.length - (old.length - gone.length) };
}

test("P2-3 the example is shown completely, and writing what is there changes no character", () => {
  const rules = rulesIn(files());
  expect(JSON.stringify(rules)).not.toContain('"source"');
  expect(changeDraft(files(), set(rules), catalog)).toEqual(files());
});

test("P2-3 a change touches only its place, and comments stay", () => {
  const rules = rulesIn(files());
  const [rule] = rules;
  ((rule as Rule).when[0] as { condition: { values: string[] } }).condition.values = ["SE", "DK"];
  const [next] = changeDraft(files(), set(rules), catalog);
  const { gone, added } = difference(example, next?.text ?? "");
  expect(gone.map((line) => line.trim())).toEqual([
    '- expr: V.signals.country.code in ["SE", "NO"]',
  ]);
  expect(added).toBe(1);

  // One more rule is one more part at the end, and taking it away again leaves the file as it was.
  const more = changeDraft(
    files(),
    set([...rulesIn(files()), { place: demo, when: [managed] }]),
    catalog,
  );
  expect(difference(example, more[0]?.text ?? "").gone).toEqual([]);
  expect(more[0]?.text).toContain("# Outside office hours only right after a passkey check");
  expect(rulesIn(more)).toHaveLength(2);
  expect(changeDraft(more, set(rulesIn(files())), catalog)).toEqual(files());
});

test("P2-3 what nobody here understands stays as it is, in its place", () => {
  const odd = `request.principal.attr.signals.local.minute < 30`;
  const text = example.replace("V.signals.device.managed == true", odd);
  const rules = rulesIn(files(text));
  expect(rules[0]?.when[1]).toEqual({ type: "source", expression: odd });
  rules[0]?.when.push(password);
  const [next] = changeDraft(files(text), set(rules), catalog);
  expect(difference(text, next?.text ?? "")).toEqual({ gone: [], added: 1 });
});

const policy = (rules: string, kind = "application") =>
  `apiVersion: api.cerbos.dev/v1\nresourcePolicy:\n  version: a_1\n  resource: ${kind}\n  rules:\n${rules}`;
const ruleText = (match: string, actions = "[open]") =>
  `    - actions: ${actions}\n      effect: EFFECT_ALLOW\n      roles: [authenticated]\n${match}`;
const GRANT = `'"open" in request.principal.attr.actionsHere'`;
const MANAGED = "request.principal.attr.signals.device.managed == true";

test("P2-3 rules that the page can't show are locked with a reason, and refuse a change", () => {
  const grant = `      condition: { match: { expr: ${GRANT} } }\n`;
  for (const [text, why] of [
    [policy(ruleText("")), "does not ask for the grant"],
    [policy(ruleText(`      condition: { match: { expr: '${MANAGED}' } }\n`)), "once"],
    [policy(ruleText(grant) + ruleText(grant)), "Either is enough"],
    [policy(ruleText(grant, "[open, read]")), "several actions"],
  ] as const) {
    const [block] = readPage(files(text), catalog).blocks;
    expect(block && "locked" in block ? block.locked : "", text).toContain(why);
    expect(() => changeDraft(files(text), set([]), catalog)).toThrow(NotChanged);
  }
  const twice = [...files(policy(ruleText(grant))), ...files(policy(ruleText(grant)), "b.yaml")];
  expect(readPage(twice, catalog).blocks.every((block) => "locked" in block)).toBeTrue();
  const none = policy(
    ruleText(`      condition: { match: { none: { of: [{ expr: 'true' }] } } }\n`),
  );
  expect(readPage(files(none), catalog)).toEqual({ blocks: [], unread: ["application.yaml"] });
});

test("P2-3 each way to lay out a file is kept, and removing a rule takes nothing else", () => {
  const list = `      condition:
        match:
          all:
            of:
              # The grant.
              - expr: ${GRANT}

              # Company devices.
              - expr: ${MANAGED} # since May
`;
  const other = ruleText(
    `      condition: { match: { expr: '"read" in P.attr.actionsHere' } }\n`,
    "[read]",
  );
  const layouts = {
    block: policy(ruleText(list) + other),
    "no line break at the end": policy(other + ruleText(list)).trimEnd(),
    "line breaks of Windows": policy(ruleText(list) + other).replaceAll("\n", "\r\n"),
    flow: policy(
      ruleText(
        `      condition: { match: { all: { of: [{ expr: ${GRANT} }, { expr: '${MANAGED}' }] } } }\n`,
      ) + other,
    ),
    "one expression": policy(
      ruleText(
        `      condition:\n        match:\n          expr: ${GRANT.slice(0, -1)} && ${MANAGED}'\n`,
      ) + other,
    ),
    "a text over lines": policy(
      ruleText(
        `      condition:\n        match:\n          expr: >-\n            ${GRANT.slice(1, -1)} &&\n            ${MANAGED}\n`,
      ) + other,
    ),
    "a group of one": policy(
      ruleText(
        `      condition:\n        match:\n          any:\n            of:\n              - all:\n                  of:\n                    - expr: ${GRANT}\n                    - expr: ${MANAGED}\n`,
      ) + other,
    ),
  };
  for (const [name, text] of Object.entries(layouts)) {
    const given = files(text);
    const at = readPage(given, catalog).blocks.findIndex(({ actions }) => actions[0] === "open");
    expect(rulesIn(given, at), name).toEqual([{ place: {}, when: [managed] }]);
    expect(changeDraft(given, set(rulesIn(given, at)), catalog), name).toEqual(given);
    const [next] = changeDraft(given, set([{ place: {}, when: [managed, password] }]), catalog);
    expect(rulesIn([next as File], at), name).toEqual([{ place: {}, when: [managed, password] }]);
    if (text.includes("\r")) expect(next?.text.replaceAll("\r\n", ""), name).not.toContain("\n");
    if (text.includes("since May")) {
      expect(next?.text).toContain("# since May");
      expect(difference(text.trimEnd(), next?.text.trimEnd() ?? "").gone).toEqual([]);
    }
    const [without] = changeDraft(
      given,
      { type: "remove", file: "application.yaml", index: at },
      catalog,
    );
    expect(without?.text, name).toContain('"read" in P.attr.actionsHere');
    expect(readPage([without as File], catalog).blocks, name).toHaveLength(1);
  }
});

test("P2-3 a new kind gets a file of its own, and its last rule can go", () => {
  const rules = [{ place: { ...demo, keys: ["staging"] }, when: [managed] }];
  const more = changeDraft(files(), set(rules, "project", "deploy"), catalog);
  expect(more[0]).toEqual(files()[0] as File);
  expect(more[1]?.name).toBe("project.yaml");
  expect(more[1]?.text).toMatch(/^ {2}rules:\n {4}- actions: \["deploy"\]\n/m);
  expect(rulesIn(more, 1)).toEqual(rules);
  const two = changeDraft(more, set([], "project", "read"), catalog);
  expect(rulesIn(two, 2)).toEqual([]);
  let left = two;
  for (const _ of [1, 2])
    left = changeDraft(left, { type: "remove", file: "project.yaml", index: 0 }, catalog);
  expect(readPage(left, catalog).blocks).toHaveLength(1);
  expect(rulesIn(changeDraft(left, set(rules, "project", "deploy"), catalog), 1)).toEqual(rules);
});

test("P2-3 what can't be written is refused with a reason, and nothing changes", () => {
  const no = (rules: Rule[], why: string) =>
    expect(() => changeDraft(files(), set(rules), catalog)).toThrow(why);
  no([{ place: {}, when: [] }], "needs a condition");
  no([{ place: {}, when: [{ type: "any", of: [] }] }], "needs a condition");
  no(
    [{ place: { applications: { not: false, values: [] } }, when: [managed] }],
    "Choose an application",
  );
  no(
    [{ place: { applications: { not: false, values: ["a", "b"] }, keys: ["x"] }, when: [managed] }],
    "one application",
  );
  const condition = { selector: "gone.fact", operator: "is" as const, values: ["a"] };
  no([{ place: {}, when: [{ type: "condition", condition }] }], "Nothing supplies gone.fact");
  no([{ place: {}, when: [{ type: "source", expression: MANAGED }] }], "only be kept");
  no(
    [{ place: { applications: { not: false, values: ['a" || "'] } }, when: [managed] }],
    "can't be written",
  );
});

test("P2-3 and P2-9 a thousand made-up drafts are written and read back, and Cerbos can't mix them up", () => {
  for (let seed = 1; seed <= 200; seed++) {
    const { rules, pick, below } = makeUp(seed);
    let draft = files();
    for (let step = 0; step < 5; step++) {
      const [kind, action] = pick([
        ["application", "open"],
        ["project", "read"],
        ["project", "deploy"],
      ] as const);
      const wanted = below(8) === 0 ? [] : rules(kind);
      // Throws if it is not read back the same, or if two conditions could be mixed up.
      const next = changeDraft(draft, set(wanted, kind, action), catalog);
      expect(changeDraft(next, set(wanted, kind, action), catalog), `seed ${seed}`).toEqual(next);
      draft = next;
    }
    for (const { text } of draft) expect(Bun.YAML.parse(text)).toBeObject();
  }
}, 60_000);

test("P2-9 the same conditions in two groupings are written in another order", () => {
  const two: Node[] = [managed, password];
  const first = changeDraft(
    files(policy("    []\n").replace(":\n    []", ": []")),
    set([{ place: {}, when: two }], "project", "open"),
    catalog,
  );
  const second = changeDraft(
    first,
    set([{ place: {}, when: [{ type: "any", of: two }] }]),
    catalog,
  );
  expect(rulesIn(second, 0)).toEqual([{ place: {}, when: [{ type: "any", of: two }] }]);
  const grantFirst = second.map(
    ({ text }) => text.indexOf("actionsHere") < text.indexOf("managed"),
  );
  expect(grantFirst.toSorted()).toEqual([false, true]);
});

/* Found in the review of P2. */
const shownAs = (text: string) => changeDraft(files(text), set(rulesIn(files(text))), catalog);
const change = (text: string, edit: (rules: Rule[]) => void) => {
  const rules = rulesIn(files(text));
  edit(rules);
  return changeDraft(files(text), set(rules), catalog)[0]?.text ?? "";
};
const S = "request.principal.attr.signals";

test("P2-3 the last rule goes without what stands above it, and the file stays readable", () => {
  const text = policy(
    `    # Agreed in May.\n${ruleText(`      condition: { match: { expr: ${GRANT} } }\n`)}`,
  );
  const [next] = changeDraft(
    files(text),
    { type: "remove", file: "application.yaml", index: 0 },
    catalog,
  );
  expect(next?.text).toContain("  rules: []\n    # Agreed in May.");
  expect(readPage([next as File], catalog)).toEqual({ blocks: [], unread: [] });
  // And it can be filled again.
  expect(rulesIn(changeDraft([next as File], set([]), catalog))).toEqual([]);
});

test("P2-3 a file that can't be read is not changed, and gets no second one beside it", () => {
  const anchored = policy(
    ruleText(`      condition: { match: { expr: ${GRANT} } }\n`).replace(
      "- actions",
      "- &a\n      actions",
    ) + "    - *a\n",
  );
  expect(readPage(files(anchored), catalog).unread).toHaveLength(1);
  expect(() =>
    changeDraft(files(anchored), { type: "remove", file: "application.yaml", index: 0 }, catalog),
  ).toThrow(NotChanged);
  expect(() => changeDraft(files(anchored), set([], "project", "read"), catalog)).toThrow(
    "application.yaml",
  );
});

test("P2-3 a changed value keeps the comments at its condition", () => {
  const text = policy(
    ruleText(
      `      condition:\n        match:\n          all:\n            of:\n              - expr: ${GRANT}\n              # Agreed with the others.\n              - expr: '${S}.country.code == "SE"' # since May\n`,
    ),
  );
  const next = change(text, ([rule]) => {
    ((rule as Rule).when[0] as Extract<Node, { type: "condition" }>).condition.values = ["NO"];
  });
  expect(next).toContain(
    `# Agreed with the others.\n              - expr: '${S}.country.code == "NO"' # since May`,
  );
});

test("P2-3 what would lose a comment elsewhere is refused", () => {
  const grant = `{ actions: [open], effect: EFFECT_ALLOW, roles: [authenticated], condition: { match: { expr: ${GRANT} } } }`;
  const flow = policy("").replace("rules:\n", `rules: [\n    # Everyone.\n    ${grant}\n  ]\n`);
  expect(shownAs(flow)[0]?.text).toBe(flow);
  expect(() => change(flow, (rules) => rules.push({ place: {}, when: [managed] }))).not.toThrow();
  expect(() => changeDraft(files(flow), set([], "application", "close"), catalog)).toThrow(
    "comment",
  );
  const inner = policy(
    ruleText(
      `      condition:\n        match: {\n          # Only these.\n          expr: ${GRANT} }\n`,
    ),
  );
  expect(() => change(inner, (rules) => rules.push({ place: {}, when: [managed] }))).toThrow(
    "comment",
  );
});

test("P2-2 every condition that can be written is read back", () => {
  const write = (operator: string, values: string[], selector = "device.tags") =>
    change(example, ([rule]) =>
      rule?.when.push({
        type: "condition",
        condition: { selector, operator: operator as never, values },
      }),
    );
  for (const [operator, values] of [
    ["containsAny", ["a || b"]],
    ["containsNone", ["a && b", "c"]],
    ["containsAll", ["a && b", "c || d"]],
  ] as const)
    expect(write(operator, [...values])).toContain(values[0]);
  expect(() => write("noneOf", ["XX", "SE"], "country.code")).toThrow("XX");
});

test("P2-3 comments go with the rule or the condition they are about, or the change is refused", () => {
  const rule = (action: string, note: string) =>
    `    # ${note}\n${ruleText(`      condition:\n        match:\n          expr: '"${action}" in request.principal.attr.actionsHere'\n`).replace("open", action)}`;
  const two = policy(rule("open", "For everyone.") + rule("close", "For the office."));
  const [left] = changeDraft(
    files(two),
    { type: "remove", file: "application.yaml", index: 1 },
    catalog,
  );
  expect(left?.text).toContain("# For everyone.");
  expect(left?.text).not.toContain("# For the office.");

  const country = (code: string, note: string) =>
    `              # ${note}\n              - expr: '${S}.country.code == "${code}"'\n`;
  const notes = policy(
    ruleText(
      `      condition:\n        match:\n          all:\n            of:\n              - expr: ${GRANT}\n${country("SE", "About SE.")}${country("NO", "About NO.")}`,
    ),
  );
  // Both are gone and one is new, so nobody knows which note belongs to it.
  expect(() =>
    change(notes, (rules) => {
      const all = rules.flatMap(({ when }) => when);
      for (const [at, one] of all.entries())
        if (one.type === "condition") one.condition.values = [["DK", "FI"][at] ?? ""];
      expect(all).toHaveLength(2);
    }),
  ).toThrow("comment");
});

test("P2-3 a comment between two conditions stays when one of them goes", () => {
  const one = (code: string) => `              - expr: '${S}.country.code == "${code}"'\n`;
  const text = policy(
    ruleText(
      `      condition:\n        match:\n          all:\n            of:\n              - expr: ${GRANT}\n${one("SE")}\n              # About what follows.\n\n${one("NO")}`,
    ),
  );
  for (const at of [0, 1]) {
    const next = change(text, (rules) => {
      const all = rules.flatMap(({ when }) => when);
      rules.splice(0, rules.length, { place: {}, when: all.toSpliced(at, 1) });
    });
    expect(next).toContain("# About what follows.");
    expect(next).toContain(at === 0 ? '"NO"' : '"SE"');
  }
});

test("P2-3 whatever goes from a file with comments, only its own comments go with it", () => {
  let [changes, refusals] = [0, 0];
  for (let seed = 1; seed <= 400; seed++) {
    const { rules, below, pick } = makeUp(seed);
    const [file] = changeDraft([], set(rules("application")), catalog);
    if (!file) throw new Error("No file");
    let n = 0;
    const lines = file.text.split("\n").flatMap((line) => {
      const indent = /^ */.exec(line)?.[0] ?? "";
      const isItem = /^ +- (expr|any|all)/.test(line);
      const note = () => `${indent}# Note ${++n}.`;
      if (!isItem) return [line];
      return [
        ...(below(3) === 0 ? ["", note(), ""] : []),
        ...(below(3) === 0 ? [note()] : []),
        line,
      ];
    });
    const text = lines.join("\n");
    const before = rulesIn(files(text));
    const all = before.flatMap(({ place, when }) => when.map((one) => ({ place, when: [one] })));
    if (all.length < 2) continue;
    const left = all.toSpliced(all.indexOf(pick(all)), 1);
    let next: string;
    try {
      next = changeDraft(files(text), set(left), catalog)[0]?.text ?? "";
    } catch (error) {
      expect(error).toBeInstanceOf(NotChanged);
      refusals++;
      continue;
    }
    changes++;
    // A note set apart by empty lines belongs to no condition, unless it is inside one that goes.
    const apart = (given: string) =>
      [...given.matchAll(/\n\n {14}(# Note \d+\.)\n\n/g)].map(([, note = ""]) => note);
    for (const note of apart(text)) expect(next, `seed ${seed}`).toContain(note);
  }
  expect(changes).toBeGreaterThan(100);
  expect(refusals).toBeLessThan(changes);
});
