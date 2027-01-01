import type { Catalog } from "../../iam/src/policy-catalog.ts";
import type { Step } from "../../iam/src/policy-step.ts";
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
}

const BUILT_IN = ["now", "local", "signIn"];
/** The same without one source of signals, for each of them. */
function without(question: Question): { source: string; question: Question }[] {
  return Object.keys(question.signals)
    .filter((source) => !BUILT_IN.includes(source))
    .map((source) => {
      const { [source]: _, ...signals } = question.signals;
      return { source, question: { ...question, signals: signals as Question["signals"] } };
    });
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
    const cases = readCases(file.text);
    if (cases) own.push(...cases);
    else other.push(file.name);
  }
  return { made: makeCases(page.blocks, catalog), own, other };
}
/** The files with cases that fit the rules as they are now. */
export function withCases(files: readonly File[], catalog: Catalog): File[] {
  const { cases } = makeCases(readPage(files, catalog).blocks, catalog);
  const rest = files.filter(
    ({ name, text }) => name !== GENERATED && (name !== OWN || text !== ""),
  );
  return cases.length === 0 ? rest : [...rest, caseFile(GENERATED, cases, "draft_1")];
}

const LOCKED_BESIDE = "can only be read here, and may allow more than the rules on the page";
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
  for (const name of page.unread) warnings.push(`${name} can only be read here`);
  for (const block of page.blocks)
    if ("locked" in block)
      warnings.push(
        `${block.file}, ${block.kind} ${block.actions.join(", ")}: ${LOCKED_BESIDE}. ${block.locked}`,
      );
  warnings.push(...made.left.map((one) => `No cases for ${one}`), ...uncovered(page, catalog));
  try {
    pack(files, catalog);
  } catch (error) {
    return { problems: [(error as Error).message], warnings, ran };
  }
  const all: (Case | OwnCase)[] = [...made.cases, ...own];
  const fewer = [...all, ...made.unsure].flatMap(({ name, question }, at) =>
    without(question).map((one) => ({ ...one, name, at })),
  );
  try {
    for (const { file, count, failed } of await runTests(
      files.filter(({ name, text }) => name !== GENERATED && !(isTest({ name }) && text === "")),
      catalog,
      limits,
    )) {
      if (other.includes(file)) ran.own += count;
      problems.push(...failed.map((one) => `${file}, ${one}`));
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
      const got: Step = isOwn ? answer.service : answer.cerbos;
      // Cerbos ran the own ones too, but knows nothing of being asked again.
      if (got === expected || (isOwn && problems.some((one) => one.includes(`: ${name}, `))))
        return;
      problems.push(`${name}: ${WORDS[got]}, and not ${WORDS[expected]}`);
    });
    ran.made = made.cases.length + made.unsure.length;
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
  return { problems: [...new Set(problems)], warnings, ran };
}
export const WORDS: Record<Step, string> = {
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

export interface Compared {
  /** Cases that the two decide differently. */
  different: { name: string; before: Step; after: Step }[];
  ran: number;
  left: string[];
}
/** Both decide every case that either of them leads to, and those that people wrote. */
export async function compareDrafts(
  before: readonly File[],
  after: readonly File[],
  catalog: Catalog,
  limits: Limits = CERBOS,
): Promise<Compared> {
  const both = [before, after].map((files) => casesOf(files, readPage(files, catalog), catalog));
  const cases = new Map<string, { name: string; question: Question }>();
  for (const { made, own } of both)
    for (const one of [...made.cases, ...made.unsure, ...own])
      cases.set(JSON.stringify(one.question), one);
  const asked = [...cases.values()];
  const questions = asked.map(({ question }) => question);
  const [old, now] = [
    await simulateMany(questions, before, catalog, limits),
    await simulateMany(questions, after, catalog, limits),
  ];
  const different = asked.flatMap(({ name }, at) => {
    const [one, other] = [old[at]?.service ?? "deny", now[at]?.service ?? "deny"];
    return one === other ? [] : [{ name, before: one, after: other }];
  });
  return {
    different,
    ran: asked.length,
    left: [...new Set(both.flatMap(({ made }) => made.left))],
  };
}
