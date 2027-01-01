import type { Catalog } from "../../iam/src/policy-catalog.ts";
import type { Selector } from "../../iam/src/selectors.ts";
import { type Case, type MadeCases, makeCases, placesOf } from "./cases.ts";
import { type File, isTest, type Page, readPage } from "./draft.ts";
import { caseFile, GENERATED, OWN, type OwnCase, readCases } from "./files.ts";
import {
  type Answer,
  CERBOS,
  type Limits,
  NoAnswer,
  pack,
  type Question,
  runTests,
  simulate,
} from "./simulate.ts";

// What can be said about a draft before it is deployed. All of it says how many cases it rests on,
// because other requests may be decided differently.

export interface Checked {
  /** With any of these the draft can be exported, but not packed for a deployment. */
  problems: string[];
  warnings: string[];
  /** How many cases Cerbos decided, and how many of those were written by people. */
  ran: { made: number; own: number };
  /** Cases that nobody here can say the right answer for. Only missing signals were looked for. */
  unsure: number;
}

const BUILT_IN = ["now", "local", "signIn"];
/** The same without one source of signals or one optional fact, for each of them. */
function without(
  question: Question,
  selectors: readonly Selector[],
): { source: string; question: Question }[] {
  const facts = selectors.flatMap(({ id, optional }) => {
    const [source = "", fact = ""] = id.split(".");
    const { [fact]: value, ...rest } = (question.signals[source] ?? {}) as Record<string, string>;
    // IAM leaves out a source as a whole if a fact is missing that is not optional.
    if (!optional || value === undefined) return [];
    return [
      { source: id, question: { ...question, signals: { ...question.signals, [source]: rest } } },
    ];
  });
  const sources = Object.keys(question.signals)
    .filter((source) => !BUILT_IN.includes(source))
    .map((source) => {
      const { [source]: _, ...signals } = question.signals;
      return { source, question: { ...question, signals: signals as Question["signals"] } };
    });
  return [...sources, ...facts];
}
interface Cases {
  made: MadeCases;
  own: OwnCase[];
  /** Files with cases in another form, which only Cerbos itself can run. */
  other: string[];
}
function casesOf(files: readonly File[], page: Page, catalog: Catalog): Cases {
  const own: OwnCase[] = [];
  const other: string[] = [];
  for (const file of files) {
    if (!isTest(file) || file.name === GENERATED) continue;
    const cases = readCases(file);
    if (cases) own.push(...cases);
    else other.push(file.name);
  }
  return { made: makeCases(page.blocks, catalog, files), own, other };
}
/** The files with cases that fit the rules as they are now. */
export function withCases(files: readonly File[], catalog: Catalog): File[] {
  const { cases } = makeCases(readPage(files, catalog).blocks, catalog, files);
  const rest = files.filter(
    ({ name, text }) => name !== GENERATED && (name !== OWN || text !== ""),
  );
  return cases.length === 0 ? rest : [...rest, caseFile(GENERATED, cases, "draft_1")];
}

const LOCKED_BESIDE = "can only be read here, and may allow more than the rules on the page";
/** What the made-up cases say nothing about. */
const blindSpots = (page: Page, { left }: MadeCases): string[] => [
  ...page.unread.map((name) => `${name} can only be read here, and no case was made for it`),
  ...page.blocks.flatMap((block) =>
    "locked" in block
      ? [
          `${block.file}, ${block.kind} ${block.actions.join(", ")}: ${LOCKED_BESIDE}. ${block.locked}`,
        ]
      : [],
  ),
  ...left,
];
export async function checkDraft(
  files: readonly File[],
  catalog: Catalog,
  limits: Limits = CERBOS,
): Promise<Checked> {
  const problems: string[] = [];
  const warnings: string[] = [];
  const page = readPage(files, catalog);
  const { made, own, other } = casesOf(files, page, catalog);
  const ran = { made: 0, own: 0 };
  let unsure = 0;
  warnings.push(...blindSpots(page, made), ...uncovered(page, catalog));
  try {
    pack(files, catalog);
  } catch (error) {
    return { problems: [(error as Error).message], warnings, ran, unsure: 0 };
  }
  const all: (Case | OwnCase)[] = [...made.cases, ...own];
  const fewer = [...all, ...made.unsure].flatMap(({ name, question }, at) =>
    without(question, catalog.selectors).map((one) => ({ ...one, name, at })),
  );
  try {
    for (const { file, answers, error } of await runTests(
      files.filter(({ name, text }) => name !== GENERATED && !(isTest({ name }) && text === "")),
      catalog,
      limits,
    )) {
      if (error) problems.push(`${file}: ${error}`);
      if (other.includes(file)) ran.own += answers.filter(({ effect }) => effect).length;
      for (const { what, effect, isExpected } of answers)
        if (!effect) problems.push(`${file}, ${what}: was not run`);
        else if (!isExpected) problems.push(`${file}, ${what}: ${WORDS[effect]}`);
    }
    const answers = await simulateMany(
      [...all, ...made.unsure, ...fewer].map(({ question }) => question),
      files,
      catalog,
      limits,
    );
    all.forEach(({ name, expected }, at) => {
      const isOwn = at >= made.cases.length;
      const answer = answers[at] as Answer;
      // Without an answer the service refuses, and that is what somebody can expect.
      const service = answer.service === "none" ? "deny" : answer.service;
      const got = isOwn ? service : answer.cerbos;
      // Cerbos ran the own ones too, but knows nothing of being asked again.
      if (got === expected || (isOwn && problems.some((one) => one.includes(`: ${name}, `))))
        return;
      problems.push(`${name}: ${WORDS[got]}, and not ${WORDS[expected]}`);
    });
    ran.made = made.cases.length;
    unsure = made.unsure.length;
    ran.own += own.length;
    fewer.forEach(({ source, name, at }, i) => {
      const [before, after] = [
        answers[at] as Answer,
        answers[all.length + made.unsure.length + i] as Answer,
      ];
      if (before.cerbos === "deny" && after.cerbos === "allow")
        problems.push(`${name}: denied, but allowed when ${source} is missing`);
    });
  } catch (error) {
    if (!(error instanceof NoAnswer)) throw error;
    problems.push(error.message);
  }
  return { problems: [...new Set(problems)], warnings, ran, unsure };
}
export const WORDS: Record<Answer["service"], string> = {
  none: "no answer, so it is refused",
  allow: "allowed",
  step_up: "asked for the passkey",
  deny: "denied",
};
async function simulateMany(
  questions: Question[],
  files: readonly File[],
  catalog: Catalog,
  limits: Limits,
) {
  const answers: Answer[] = [];
  for (let at = 0; at === 0 || at < questions.length; at += 2000)
    answers.push(...(await simulate(files, questions.slice(at, at + 2000), catalog, limits)));
  return answers;
}

/** What exists in the installation and is refused, because nothing says who may do it. */
function uncovered({ blocks, unread }: Page, catalog: Catalog): string[] {
  if (unread.length > 0) return [];
  const actions = new Map<string, Set<string>>([["application", new Set(["open"])]]);
  for (const application of catalog.applications)
    for (const [kind, names] of Object.entries(application.actions))
      actions.set(kind, new Set([...(actions.get(kind) ?? []), ...names]));
  return [...actions].flatMap(([kind, names]) => {
    if (placesOf(kind, catalog).length === 0) return [];
    const known = new Set(blocks.filter((one) => one.kind === kind).flatMap((one) => one.actions));
    return [...names.difference(known)].map(
      (action) => `No rule is about ${kind} ${action}, so nobody can do it`,
    );
  });
}

type Decided = Answer["service"];
export interface Compared {
  /** Cases that the two decide differently. */
  different: { name: string; before: Decided; after: Decided }[];
  ran: number;
  /** What no case was about, in either of them. */
  warnings: string[];
}
/** Both decide every case that either of them leads to, and those that people wrote, in any form. */
export async function compareDrafts(
  before: readonly File[],
  after: readonly File[],
  catalog: Catalog,
  limits: Limits = CERBOS,
): Promise<Compared> {
  const warnings = new Set<string>();
  const cases = new Map<string, { name: string; question: Question }>();
  const foreign = new Map<string, File>();
  for (const files of [before, after]) {
    const page = readPage(files, catalog);
    const { made, own, other } = casesOf(files, page, catalog);
    for (const one of [...made.cases, ...made.unsure, ...own])
      cases.set(JSON.stringify(one.question), one);
    for (const one of blindSpots(page, made)) warnings.add(one);
    for (const file of files)
      if (other.includes(file.name)) foreign.set(file.name + file.text, file);
  }
  const asked = [...cases.values()];
  const questions = asked.map(({ question }) => question);
  const [old, now] = [
    await simulateMany(questions, before, catalog, limits),
    await simulateMany(questions, after, catalog, limits),
  ];
  const different: Compared["different"] = [];
  const add = (name: string, one: Decided = "none", other: Decided = "none") => {
    if (one !== other) different.push({ name, before: one, after: other });
  };
  asked.forEach(({ name }, at) => {
    add(name, old[at]?.service, now[at]?.service);
  });
  let ran = asked.length;
  for (const file of foreign.values()) {
    const [one, other] = await Promise.all(
      [before, after].map(async (files) => {
        const policies = files.filter((each) => !isTest(each));
        const [result] = await runTests([...policies, file], catalog, limits);
        if (!result || result.error) throw new NoAnswer(`${file.name}: ${result?.error}`);
        return result.answers;
      }),
    );
    one?.forEach(({ what, effect }, at) => {
      if (!effect) warnings.add(`${file.name}, ${what}: was not run`);
      else {
        ran++;
        add(`${file.name}, ${what}`, effect, other?.[at]?.effect ?? "none");
      }
    });
  }
  return { different, ran, warnings: [...warnings] };
}
