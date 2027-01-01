/// <reference lib="dom" />

import type { Step } from "../../../iam/src/policy-step.ts";
import { conditionWords, type Selector } from "../../../iam/src/selectors.ts";
import type { Checked, Compared } from "../check.ts";
import type { Block, Change, File } from "../draft.ts";
import type { OwnCase } from "../files.ts";
import { type Facts, questionFor, USUAL } from "../question.ts";
import type { Node as Part, Rule } from "../rules.ts";
import type { Answer } from "../simulate.ts";
import { button, el, field, select } from "./dom.ts";
import { chips, clock, DAYS, minutes, newRule, ruleEditor } from "./editor.ts";
import { zip } from "./zip.ts";

// The draft lives here and nowhere else. The server reads and changes files that this page sends.

interface Place {
  kind: string;
  application: string;
  key: string;
  actions: string[];
}
interface Catalog {
  applications: { clientId: string }[];
  selectors: Selector[];
  places: Place[];
  timeZone: string;
  digest: string;
  csrf: string;
}
interface Page {
  blocks: Block[];
  unread: string[];
  ranges: ([number, number] | null)[];
}
const byId = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const status = byId("status");
const dialog = byId<HTMLDialogElement>("dialog");
const EXPECTED: Record<Step, string> = {
  allow: "Allowed",
  step_up: "Asks for the passkey",
  deny: "Denied",
};
const WORDS: Record<Answer["service"], string> = {
  ...EXPECTED,
  none: "No answer, so it is refused",
};

let token = document.querySelector<HTMLMetaElement>('meta[name="csrf"]')?.content ?? "";
let catalog: Catalog;
let files: File[] = [];
let page: Page = { blocks: [], unread: [], ranges: [] };
let own: OwnCase[] = [];
let other: string[] = [];
let saved = "[]";
const before: File[][] = [];

class Failed extends Error {}
const SAID: Record<string, string> = {
  busy: "Others are trying policies right now. Try again in a moment.",
  too_large: "These files are too large.",
  invalid_request: "These files or values can't be used here. At most 60 files of 200 kB each.",
};
async function ask<T>(path: string, given?: object, isAgain = false): Promise<T> {
  const response = await fetch(path, {
    method: given ? "POST" : "GET",
    headers: { "content-type": "application/json", "x-csrf-token": token },
    ...(given ? { body: JSON.stringify(given) } : {}),
  }).catch(() => null);
  if (!response) throw new Failed("The workspace can't be reached. Your draft is still here.");
  const answer = await response.json().catch(() => ({}));
  byId("expired").hidden = response.status !== 401;
  if (response.status === 403 && !isAgain) {
    // Someone signed in again in another tab, so this page needs the token of that session.
    token = (await ask<Catalog>("/api/catalog", undefined, true)).csrf;
    return ask(path, given, true);
  }
  if (response.status === 401) throw new Failed("Your sign-in has ended.");
  if (!response.ok) throw new Failed(SAID[answer.error] ?? "Something went wrong. Try again.");
  if (answer.refused) throw new Failed(answer.refused);
  return answer;
}
/** What an answer says holds only for the draft and the question it was given for. */
let forgetAnswer = () => {};
let isBusy = false;
/** One at a time, also for buttons that appear meanwhile. A refusal says why. */
async function attempt(work: () => Promise<void>, where: HTMLElement = status): Promise<void> {
  if (isBusy) {
    where.className = "error";
    where.textContent = "Something else is still under way. Try again in a moment.";
    return;
  }
  isBusy = true;
  const buttons = [...document.querySelectorAll<HTMLButtonElement>("button:not(:disabled)")];
  const focused = document.activeElement as HTMLElement | null;
  for (const one of buttons) one.disabled = true;
  // What is typed into a dialog now would not be in what was sent.
  const fields = dialog.querySelector<HTMLElement>(".fields");
  if (fields) fields.inert = true;
  where.className = "";
  where.textContent = "";
  try {
    await work();
  } catch (error) {
    where.className = "error";
    where.textContent =
      error instanceof Failed ? error.message : "Something went wrong. Try again.";
  } finally {
    isBusy = false;
    for (const one of buttons) one.disabled = false;
    if (fields) fields.inert = false;
    if (focused?.isConnected && document.activeElement === document.body) focused.focus();
  }
}
const isChanged = () => JSON.stringify(files) !== saved;
addEventListener("beforeunload", (event) => {
  if (isChanged()) event.preventDefault();
});

interface Read {
  files: File[];
  page: Page;
}
async function take(next: Read, { isImport = false, isUndo = false } = {}) {
  const cases = await ask<{ own: OwnCase[]; other: string[] }>("/api/cases", { files: next.files });
  if (isImport) before.length = 0;
  else if (isUndo) before.pop();
  else if (JSON.stringify(next.files) !== JSON.stringify(files)) before.push(files);
  ({ files, page } = next);
  ({ own, other } = cases);
  if (isImport) saved = JSON.stringify(files);
  forgetAnswer();
  showRules();
  showCases();
}
/** The button that was pressed may be gone, so the focus goes to the heading above what changed. */
function changed(said: string) {
  // Nothing behind an open dialog can be focused or is read out.
  dialog.close();
  status.className = "";
  status.textContent = said;
  const heading = byId("rules-title");
  heading.tabIndex = -1;
  heading.focus();
}
async function change(wanted: Change) {
  await take(await ask<Read>("/api/change", { files, change: wanted }));
  changed("Changed in this page");
}

/* Dialogs */
/** Whether something would be lost by closing it with the Escape key. */
let keepOpen = () => false;
dialog.addEventListener("cancel", (event) => {
  if (isBusy) return event.preventDefault();
  if (!keepOpen()) return;
  event.preventDefault();
  const problem = dialog.querySelector('[role="alert"]');
  if (problem) problem.textContent = "Not saved yet. Press Cancel to drop it.";
});
function open(
  title: string,
  body: Node[],
  actions: { name: string; run: () => Promise<void> }[] = [],
) {
  keepOpen = () => false;
  const problem = el("p", { role: "alert" });
  dialog.replaceChildren(
    el("h2", { id: "dialog-title" }, title),
    el("div", { class: "fields" }, ...body),
    problem,
    el(
      "div",
      { class: "tools" },
      ...actions.map(({ name, run }) =>
        button(name, "main", () =>
          attempt(async () => {
            await run();
          }, problem),
        ),
      ),
      button(actions.length > 0 ? "Cancel" : "Close", "quiet", () => dialog.close()),
    ),
  );
  if (!dialog.open) dialog.showModal();
}

/* Rules */
const list = (names: readonly string[]) =>
  names.length < 2 ? (names[0] ?? "") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`;
function placeWords({ place: { applications, keys } }: Rule, kind: string): string {
  if (!applications) return kind === "application" ? "Every application" : `Every ${kind}`;
  if (applications.not) return `All applications except ${list(applications.values)}`;
  return keys ? `${list(applications.values)}, ${list(keys)}` : list(applications.values);
}
const partWords = (part: Part): HTMLElement =>
  part.type === "condition"
    ? el("li", {}, conditionWords(part.condition, catalog.selectors))
    : part.type === "source"
      ? el("li", {}, el("code", {}, part.expression))
      : el(
          "li",
          {},
          part.type === "any" ? "Any of" : "All of",
          el("ul", {}, ...part.of.map(partWords)),
        );

/** Every action there is, those without a rule too. */
function actionsOf(): { kind: string; action: string; block?: Block; at: number }[] {
  const shown = page.blocks.map((block, at) => ({
    kind: block.kind,
    action: block.actions.join(", "),
    block,
    at,
  }));
  const missing = new Map<string, { kind: string; action: string; at: number }>();
  for (const { kind, actions } of catalog.places)
    for (const action of actions)
      if (!page.blocks.some((block) => block.kind === kind && block.actions.includes(action)))
        missing.set(JSON.stringify([kind, action]), { kind, action, at: -1 });
  return [...shown, ...missing.values()];
}
function editRule(kind: string, action: string, rules: Rule[], at: number) {
  const rule = structuredClone(rules[at] ?? newRule(catalog.selectors));
  const editor = ruleEditor(rule, {
    selectors: catalog.selectors.filter(({ id }) => kind !== "application" || id !== "boundProof"),
    applications: [
      ...new Set(
        catalog.places.filter((one) => one.kind === kind).map(({ application }) => application),
      ),
    ],
    keys: (application) =>
      kind === "application"
        ? []
        : catalog.places
            .filter((one) => one.kind === kind && one.application === application)
            .map(({ key }) => key),
  });
  const was = JSON.stringify(rule);
  const save = async () => {
    const next = rules.toSpliced(at, 1, rule);
    await change({ type: "rules", kind, action, rules: next });
    dialog.close();
  };
  open(
    `${at < rules.length ? "Edit" : "New"} rule: ${action}, ${kind}`,
    [editor],
    [{ name: "Save rule", run: save }],
  );
  keepOpen = () => JSON.stringify(rule) !== was;
}
function blockCard({ kind, action, block, at }: ReturnType<typeof actionsOf>[number]): HTMLElement {
  const head = el("h3", {}, `${action}, ${kind}`);
  const about = `${action}, ${kind}`;
  const set = (rules: Rule[]) => attempt(() => change({ type: "rules", kind, action, rules }));
  if (!block)
    return el(
      "section",
      { class: "card" },
      head,
      el("p", {}, "No rule. Nobody can do it, whatever they were given."),
      button("Allow with a grant", "link", () => set([]), `Allow with a grant: ${about}`),
      button("Add rule", "link", () => editRule(kind, action, [], 0), `Add rule: ${about}`),
    );
  const range = page.ranges[at];
  const source = button(
    "Source",
    "link",
    () => showSource(block.file, range ?? undefined),
    `Source: ${about}`,
  );
  const drop = button(
    "Remove all",
    "quiet",
    () =>
      open(
        "Remove all rules?",
        [el("p", {}, `Nobody can do ${about} then.`)],
        [
          {
            name: "Remove",
            run: async () => {
              await change({ type: "remove", file: block.file, index: block.index });
              dialog.close();
            },
          },
        ],
      ),
    `Remove all: ${about}`,
  );
  if ("locked" in block)
    return el(
      "section",
      { class: "card locked" },
      head,
      el(
        "p",
        {},
        el("strong", {}, "Only its source can be shown. "),
        `${block.locked}. It may allow more than other rules here.`,
      ),
      source,
      drop,
    );
  const { rules } = block;
  return el(
    "section",
    { class: "card" },
    head,
    el(
      "p",
      { class: "about" },
      rules.length === 0
        ? "An existing grant is enough."
        : "An existing grant, and everything below that applies.",
    ),
    ...rules.map((rule, i) => {
      const where = placeWords(rule, kind);
      return el(
        "div",
        { class: "rule" },
        el("h4", {}, where),
        el("ul", {}, ...rule.when.map(partWords)),
        button("Edit", "link", () => editRule(kind, action, rules, i), `Edit: ${about}, ${where}`),
        button("Remove", "quiet", () => set(rules.toSpliced(i, 1)), `Remove: ${about}, ${where}`),
      );
    }),
    button(
      "Add rule",
      "link",
      () => editRule(kind, action, rules, rules.length),
      `Add rule: ${about}`,
    ),
    source,
    drop,
  );
}
function showRules() {
  const undo = button("Undo", "link", () =>
    attempt(async () => {
      const last = before.at(-1);
      if (!last) return;
      await take(await ask<Read>("/api/read", { files: last }), { isUndo: true });
      changed("Undone");
    }),
  );
  byId("rules").replaceChildren(
    ...(files.length === 0
      ? [el("p", {}, "Import your policy files, or start here without any.")]
      : []),
    ...(before.length > 0 ? [undo] : []),
    ...page.unread.map((name) =>
      el(
        "section",
        { class: "card locked" },
        el("h3", {}, name),
        el("p", {}, "This file can only be shown as it is."),
        button("Source", "link", () => showSource(name), `Source: ${name}`),
      ),
    ),
    ...actionsOf().map(blockCard),
  );
}

/* Source */
function showSource(name = files[0]?.name, range?: [number, number]) {
  const code = el("pre", { tabindex: "0", "aria-label": "Source" });
  const show = (chosen: string, [from, to]: [number, number] = [0, 0]) => {
    const text = files.find((file) => file.name === chosen)?.text ?? "";
    const mark = to > from ? el("mark", {}, text.slice(from, to)) : null;
    code.replaceChildren(text.slice(0, from), ...(mark ? [mark] : []), text.slice(to));
    requestAnimationFrame(() => mark?.scrollIntoView({ block: "center" }));
  };
  if (!name) return open("Source", [el("p", {}, "There are no files yet.")]);
  open("Source", [
    field(
      "File",
      select(
        files.map((file) => [file.name, file.name]),
        name,
        (chosen) => show(chosen),
      ),
      "To edit it by hand, export it, change it and import it again.",
    ),
    code,
  ]);
  show(name, range);
}

/* Try a request */
const facts: Facts = { ...USUAL };
let place: Place | undefined;
let action = "";
function showTry() {
  const { places, selectors, timeZone } = catalog;
  place ??= places[0];
  if (!place) return;
  if (!place.actions.includes(action)) action = place.actions[0] ?? "";
  const answer = el("div", { role: "status" });
  forgetAnswer = () => answer.replaceChildren();
  const now = () =>
    place
      ? questionFor(
          { kind: place.kind, application: place.application, key: place.key },
          action,
          facts,
        )
      : null;
  const box = (name: string, fact: string) => {
    const input = el("input", {
      type: "checkbox",
      checked: facts[fact] === true,
      change: () => {
        facts[fact] = input.checked;
      },
    });
    return el("label", { class: "check" }, input, name);
  };
  const ago = el("input", {
    type: "number",
    min: "0",
    value: String(Number(facts.age) / 60),
    input: () => {
      facts.age = Math.round(ago.valueAsNumber * 60);
    },
  });
  const time = el("input", {
    type: "time",
    value: clock(Number(facts.time)),
    input: () => {
      facts.time = time.value === "" ? Number.NaN : minutes(time.value);
    },
  });
  const signals = selectors.filter(({ provider }) => provider !== undefined).map(signalField);
  byId("try").replaceChildren(
    field(
      "Where",
      select(
        places.map((one, at) => [
          String(at),
          one.kind === "application"
            ? one.application
            : `${one.application}, ${one.kind} ${one.key}`,
        ]),
        String(places.indexOf(place)),
        (at) => {
          place = places[Number(at)];
          showTry();
        },
      ),
    ),
    field(
      "Action",
      select(
        place.actions.map((one) => [one, one]),
        action,
        (one) => {
          action = one;
        },
      ),
    ),
    box("Has the grant", "granted"),
    field(
      "Signed in with",
      select(
        [
          ["passkey", "Passkey"],
          ["password", "Password and code"],
        ],
        String(facts.method),
        (value) => {
          facts.method = value;
        },
      ),
    ),
    field("Minutes since then", ago),
    field(
      "Weekday",
      select(
        DAYS.map((day, at) => [String(at + 1), day]),
        String(facts.weekday),
        (value) => {
          facts.weekday = Number(value);
        },
      ),
    ),
    field(`Time, ${timeZone}`, time),
    (place.kind !== "application" && box("Confirmed exactly this with the passkey", "proof")) || "",
    ...signals,
    button("Try", "main", () =>
      attempt(async () => {
        if (Number.isNaN(facts.age) || Number.isNaN(facts.time))
          throw new Failed("Fill in the minutes and the time.");
        const question = now();
        if (!question) return;
        const { cerbos, service } = await ask<Answer>("/api/try", { files, question });
        // The fields stay open meanwhile.
        if (JSON.stringify(now()) !== JSON.stringify(question)) return;
        answer.replaceChildren(
          el("p", {}, "Cerbos: ", el("strong", {}, WORDS[cerbos])),
          el("p", {}, "Login service: ", el("strong", {}, WORDS[service])),
          button("Keep as a test case", "link", () =>
            keep(question, service === "none" ? "deny" : service),
          ),
        );
      }, answer),
    ),
    answer,
  );
}
function signalField({ id, name, kind, hint, values = {} }: Selector): HTMLElement {
  const about = [hint, "Empty means that nothing says it"].filter(Boolean).join(". ");
  if (kind === "boolean")
    return field(
      name,
      select(
        [
          ["", "Nothing says it"],
          ["true", "Yes"],
          ["false", "No"],
        ],
        String(facts[id] ?? ""),
        (value) => {
          facts[id] = value === "" ? undefined : value === "true";
        },
      ),
      hint,
    );
  if (kind === "texts") {
    const input = chips(
      [...((facts[id] as string[]) ?? [])],
      values,
      (next) => {
        facts[id] = next.length > 0 ? next : undefined;
        forgetAnswer();
      },
      name,
    );
    return el(
      "div",
      { class: "field", role: "group", "aria-label": name },
      el("span", {}, name),
      input,
      el("small", {}, about),
    );
  }
  const input = el("input", {
    type: kind === "number" ? "number" : "text",
    value: String(facts[id] ?? ""),
    autocomplete: "off",
    input: () => {
      facts[id] =
        input.value === "" ? undefined : kind === "number" ? input.valueAsNumber : input.value;
    },
  });
  const known = Object.entries(values)
    .slice(0, 4)
    .map(([value, text]) => `${value} for ${text}`)
    .join(", ");
  return field(name, input, known ? `${about}. Such as ${known}` : about);
}

/* Test cases */
const setCases = async (cases: OwnCase[]) =>
  take(await ask<Read>("/api/cases", { files, own: cases }));
function keep(question: OwnCase["question"], service: Step) {
  const name = el("input", { required: true, maxlength: "200", autocomplete: "off" });
  let expected = service;
  const choices = (Object.entries(EXPECTED) as [Step, string][]).map(
    ([value, text]) => [value, text] as const,
  );
  open(
    "Keep as a test case",
    [
      field("Name", name),
      field(
        "It should be",
        select(choices, service, (value) => {
          expected = value as Step;
        }),
      ),
    ],
    [
      {
        name: "Keep",
        run: async () => {
          if (!name.value.trim()) throw new Failed("Give it a name.");
          await setCases([...own, { name: name.value.trim(), question, expected }]);
          dialog.close();
        },
      },
    ],
  );
}
function showCases() {
  const result = el("div", { role: "status" });
  byId("cases").replaceChildren(
    el(
      "p",
      {},
      "Cases are made from the rules by themselves. Your own are kept in cases_test.yaml.",
    ),
    el(
      "ul",
      { class: "own" },
      ...own.map((one) =>
        el(
          "li",
          {},
          el("span", {}, one.name, el("small", {}, WORDS[one.expected])),
          button(
            "Remove",
            "quiet",
            () => attempt(() => setCases(own.filter((each) => each !== one))),
            `Remove ${one.name}`,
          ),
        ),
      ),
    ),
    other.length > 0 ? el("p", {}, `Also run: ${other.join(", ")}`) : "",
    button("Run all cases", "main", () =>
      attempt(async () => {
        result.replaceChildren(
          ...checked(await ask<Checked & { wrong: number }>("/api/check", { files })),
        );
      }, result),
    ),
    result,
  );
}
const some = (names: readonly string[], look: string) =>
  names.length === 0
    ? []
    : [
        el("ul", { class: look }, ...names.slice(0, 100).map((one) => el("li", {}, one))),
        ...(names.length > 100 ? [el("p", {}, `And ${names.length - 100} more`)] : []),
      ];
const checked = ({
  wrong,
  problems,
  warnings,
  ran,
  unsure,
}: Checked & { wrong: number }): HTMLElement[] => [
  el(
    "p",
    {},
    el("strong", {}, wrong > 0 ? `${wrong} wrong` : "Nothing wrong in the cases that were run"),
    `. ${ran.made} made cases and ${ran.own} of your own. Other requests may be decided differently.`,
  ),
  ...(unsure > 0
    ? [
        el(
          "p",
          {},
          `${unsure} more were run only to look for missing signals. Nobody here can say what they should give.`,
        ),
      ]
    : []),
  ...some(problems, "wrong"),
  ...some(warnings, "warnings"),
];

/* Files in and out */
const textsOf = (given: readonly globalThis.File[]) =>
  Promise.all(
    given.map(async (file) => {
      // What can't be kept byte for byte is refused, and not changed without a word.
      const text = await file
        .arrayBuffer()
        .then((bytes) => new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes))
        .catch(() => null);
      if (text === null) throw new Failed(`${file.name} is no text in UTF-8.`);
      return { name: file.name, text };
    }),
  );
function onFiles(id: string, use: (chosen: File[]) => Promise<void>) {
  const input = byId<HTMLInputElement>(id);
  input.addEventListener("change", () => {
    const given = [...(input.files ?? [])];
    // So that the same file can be chosen again.
    input.value = "";
    attempt(async () => {
      const chosen = await textsOf(given);
      if (chosen.length > 0) await use(chosen);
    });
  });
}
onFiles("files", async (chosen) => {
  const next = await ask<Read>("/api/read", { files: chosen });
  const use = () => take(next, { isImport: true });
  if (!isChanged()) return use();
  open(
    "Replace your draft?",
    [el("p", {}, "Changes that you have not exported are lost.")],
    [
      {
        name: "Replace",
        run: async () => {
          await use();
          dialog.close();
        },
      },
    ],
  );
});
onFiles("others", async (chosen) => {
  const { different, changed, ran, warnings } = await ask<Compared & { changed: number }>(
    "/api/compare",
    {
      before: chosen,
      after: files,
    },
  );
  open("Your draft, compared with these files", [
    el(
      "p",
      {},
      different.length === 0
        ? `No difference in the ${ran} cases that were run. Other requests may be decided differently.`
        : `${changed} of ${ran} cases are decided differently.`,
    ),
    ...some(
      different.map(
        ({ name, before, after }) =>
          `${name}: ${WORDS[before].toLowerCase()}, now ${WORDS[after].toLowerCase()}`,
      ),
      "different",
    ),
    ...some(warnings, "warnings"),
  ]);
});
function save(name: string, given: readonly File[]) {
  const url = URL.createObjectURL(new Blob([zip(given)], { type: "application/zip" }));
  const link = el("a", { href: url, download: `${name}.zip` });
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
  saved = JSON.stringify(files);
}
byId("export").addEventListener("click", () => {
  const name = el("input", { value: "office_1", maxlength: "60", autocomplete: "off" });
  const problems = el("div", {});
  open(
    "Export",
    [
      el(
        "p",
        {},
        "This downloads files. They change nothing until somebody reviews and deploys them.",
      ),
      field("Name of the version", name, "Letters, digits and _"),
      el("small", {}, `Made with the catalog ${catalog.digest.slice(0, 12)}`),
      button("Draft as it is", "link", () => {
        save("draft", files);
        dialog.close();
      }),
      problems,
    ],
    [
      {
        name: "Check and pack",
        run: async () => {
          const packed = await ask<{ files?: File[]; revision?: string; problems?: string[] }>(
            "/api/pack",
            { files, name: name.value },
          );
          problems.replaceChildren(...some(packed.problems ?? [], "wrong"));
          if (!packed.files)
            throw new Failed(
              "It can't be packed like this. The draft can still be exported as it is.",
            );
          save(packed.revision ?? "policies", packed.files);
          dialog.close();
        },
      },
    ],
  );
});
for (const type of ["input", "change"]) byId("try").addEventListener(type, () => forgetAnswer());
byId("import").addEventListener("click", () => byId("files").click());
byId("compare").addEventListener("click", () => byId("others").click());
byId("source").addEventListener("click", () => showSource());
byId("sign-out").addEventListener("click", () =>
  attempt(async () => {
    await ask("/auth/logout", {});
    location.reload();
  }),
);

attempt(async () => {
  catalog = await ask<Catalog>("/api/catalog");
  await take(await ask<Read>("/api/read", { files: [] }), { isImport: true });
  showTry();
});
